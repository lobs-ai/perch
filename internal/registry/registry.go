// Package registry is the durable store for registered apps and their service
// tokens. It is a thin, typed wrapper over a pure-Go SQLite database
// (modernc.org/sqlite — no cgo). The app record is api.App so the same shape
// flows from the database out to the CLI without remapping.
package registry

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver (pure Go, no cgo)

	"github.com/rafe/perch/internal/api"
)

// ErrNotFound is returned when an app (or token) does not exist.
var ErrNotFound = errors.New("not found")

// Valid app status values.
const (
	StatusStopped   = "stopped"
	StatusStarting  = "starting"
	StatusReady     = "ready"
	StatusUnhealthy = "unhealthy"
	StatusCrashed   = "crashed"
)

// Registry wraps the SQLite database.
type Registry struct {
	db *sql.DB
}

// Open opens (creating if needed) the registry at path and applies migrations.
func Open(path string) (*Registry, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open registry: %w", err)
	}
	// One writer at a time keeps SQLite simple and lock-free for a single
	// daemon process; queries are tiny so serialization is cheap.
	db.SetMaxOpenConns(1)
	r := &Registry{db: db}
	if err := r.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return r, nil
}

func (r *Registry) Close() error { return r.db.Close() }

func (r *Registry) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS apps (
  name            TEXT PRIMARY KEY,
  dir             TEXT NOT NULL,
  reach           TEXT NOT NULL,
  access          TEXT NOT NULL,
  allow_json      TEXT NOT NULL DEFAULT '[]',
  reauth          TEXT NOT NULL DEFAULT '',
  open_paths_json TEXT NOT NULL DEFAULT '[]',
  secrets_json    TEXT NOT NULL DEFAULT '[]',
  run             TEXT NOT NULL DEFAULT '',
  static          INTEGER NOT NULL DEFAULT 0,
  port            INTEGER NOT NULL DEFAULT 0,
  status          TEXT NOT NULL DEFAULT 'stopped',
  pid             INTEGER NOT NULL DEFAULT 0,
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL,
  bindings_json   TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS tokens (
  id           TEXT PRIMARY KEY,
  app          TEXT NOT NULL,
  hash         TEXT NOT NULL,
  label        TEXT NOT NULL DEFAULT '',
  created_at   TEXT NOT NULL,
  last_used_at TEXT NOT NULL DEFAULT '',
  revoked      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_tokens_app  ON tokens(app);
CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(hash);
`
	if _, err := r.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	// Upgrade older databases in place. SQLite has no "ADD COLUMN IF NOT EXISTS",
	// so we add and ignore the duplicate-column error.
	if _, err := r.db.Exec(`ALTER TABLE apps ADD COLUMN bindings_json TEXT NOT NULL DEFAULT '[]'`); err != nil &&
		!strings.Contains(err.Error(), "duplicate column") {
		return fmt.Errorf("migrate bindings: %w", err)
	}
	return nil
}

// --- apps ------------------------------------------------------------------

const appColumns = `name, dir, reach, access, allow_json, reauth, open_paths_json,
	secrets_json, run, static, port, status, pid, created_at, updated_at, bindings_json`

// Create inserts a new app. It fails if the name already exists.
func (r *Registry) Create(a api.App) error {
	now := time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	if a.Status == "" {
		a.Status = StatusStopped
	}
	_, err := r.db.Exec(`INSERT INTO apps (`+appColumns+`)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.Name, a.Dir, a.Reach, a.Access, jsonArr(a.Allow), a.Reauth,
		jsonArr(a.OpenPaths), jsonArr(a.Secrets), a.Run, b2i(a.Static),
		a.Port, a.Status, a.PID, ts(a.CreatedAt), ts(a.UpdatedAt), jsonArr(a.Bindings))
	if err != nil {
		return fmt.Errorf("create app %q: %w", a.Name, err)
	}
	return nil
}

// UpdatePolicy overwrites the declarative (policy) fields of an existing app,
// leaving runtime fields (status, pid, port) untouched.
func (r *Registry) UpdatePolicy(a api.App) error {
	res, err := r.db.Exec(`UPDATE apps SET
		dir=?, reach=?, access=?, allow_json=?, reauth=?, open_paths_json=?,
		secrets_json=?, run=?, static=?, bindings_json=?, updated_at=?
		WHERE name=?`,
		a.Dir, a.Reach, a.Access, jsonArr(a.Allow), a.Reauth, jsonArr(a.OpenPaths),
		jsonArr(a.Secrets), a.Run, b2i(a.Static), jsonArr(a.Bindings), ts(time.Now().UTC()), a.Name)
	if err != nil {
		return fmt.Errorf("update policy %q: %w", a.Name, err)
	}
	return mustAffect(res, a.Name)
}

// SetStatus updates an app's status and pid.
func (r *Registry) SetStatus(name, status string, pid int) error {
	res, err := r.db.Exec(`UPDATE apps SET status=?, pid=?, updated_at=? WHERE name=?`,
		status, pid, ts(time.Now().UTC()), name)
	if err != nil {
		return fmt.Errorf("set status %q: %w", name, err)
	}
	return mustAffect(res, name)
}

// SetPort records the assigned loopback port.
func (r *Registry) SetPort(name string, port int) error {
	res, err := r.db.Exec(`UPDATE apps SET port=?, updated_at=? WHERE name=?`,
		port, ts(time.Now().UTC()), name)
	if err != nil {
		return fmt.Errorf("set port %q: %w", name, err)
	}
	return mustAffect(res, name)
}

// Get returns one app by name.
func (r *Registry) Get(name string) (api.App, error) {
	row := r.db.QueryRow(`SELECT `+appColumns+` FROM apps WHERE name=?`, name)
	a, err := scanApp(row)
	if errors.Is(err, sql.ErrNoRows) {
		return api.App{}, ErrNotFound
	}
	return a, err
}

// Exists reports whether an app is registered.
func (r *Registry) Exists(name string) (bool, error) {
	var one int
	err := r.db.QueryRow(`SELECT 1 FROM apps WHERE name=?`, name).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// List returns all apps ordered by name.
func (r *Registry) List() ([]api.App, error) {
	rows, err := r.db.Query(`SELECT ` + appColumns + ` FROM apps ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list apps: %w", err)
	}
	defer rows.Close()
	var out []api.App
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Delete removes an app and its tokens.
func (r *Registry) Delete(name string) error {
	if _, err := r.db.Exec(`DELETE FROM tokens WHERE app=?`, name); err != nil {
		return fmt.Errorf("delete tokens for %q: %w", name, err)
	}
	res, err := r.db.Exec(`DELETE FROM apps WHERE name=?`, name)
	if err != nil {
		return fmt.Errorf("delete app %q: %w", name, err)
	}
	return mustAffect(res, name)
}

// scanner is satisfied by *sql.Row and *sql.Rows.
type scanner interface{ Scan(...any) error }

func scanApp(s scanner) (api.App, error) {
	var (
		a                                              api.App
		allowJSON, openJSON, secretsJSON, bindingsJSON string
		static                                         int
		createdAt, updatedAt                           string
	)
	err := s.Scan(&a.Name, &a.Dir, &a.Reach, &a.Access, &allowJSON, &a.Reauth,
		&openJSON, &secretsJSON, &a.Run, &static, &a.Port, &a.Status, &a.PID,
		&createdAt, &updatedAt, &bindingsJSON)
	if err != nil {
		return api.App{}, err
	}
	a.Allow = unjsonArr(allowJSON)
	a.OpenPaths = unjsonArr(openJSON)
	a.Secrets = unjsonArr(secretsJSON)
	a.Bindings = unjsonArr(bindingsJSON)
	a.Static = static != 0
	a.CreatedAt = parseTS(createdAt)
	a.UpdatedAt = parseTS(updatedAt)
	a.URL = "" // filled by the daemon (depends on reach + tailnet name)
	return a, nil
}

// --- helpers ---------------------------------------------------------------

func jsonArr(s []string) string {
	if len(s) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(s)
	return string(b)
}

func unjsonArr(s string) []string {
	if s == "" || s == "[]" {
		return nil
	}
	var out []string
	_ = json.Unmarshal([]byte(s), &out)
	return out
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTS(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func mustAffect(res sql.Result, name string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
