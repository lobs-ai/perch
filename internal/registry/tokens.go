package registry

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Token is a service token row. Only the hash is persisted; the plaintext is
// shown once at issue time and never stored (see internal/auth).
type Token struct {
	ID         string
	App        string
	Hash       string
	Label      string
	CreatedAt  time.Time
	LastUsedAt time.Time
	Revoked    bool
}

// CreateToken stores a new (already hashed) token.
func (r *Registry) CreateToken(t Token) error {
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	_, err := r.db.Exec(`INSERT INTO tokens (id, app, hash, label, created_at, last_used_at, revoked)
		VALUES (?,?,?,?,?,?,0)`,
		t.ID, t.App, t.Hash, t.Label, ts(t.CreatedAt), "")
	if err != nil {
		return fmt.Errorf("create token: %w", err)
	}
	return nil
}

// ListTokens returns an app's tokens (including revoked, newest first).
func (r *Registry) ListTokens(app string) ([]Token, error) {
	rows, err := r.db.Query(`SELECT id, app, hash, label, created_at, last_used_at, revoked
		FROM tokens WHERE app=? ORDER BY created_at DESC`, app)
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// FindTokenByHash looks up a non-revoked token by its hash (used by authz).
func (r *Registry) FindTokenByHash(hash string) (Token, error) {
	row := r.db.QueryRow(`SELECT id, app, hash, label, created_at, last_used_at, revoked
		FROM tokens WHERE hash=? AND revoked=0`, hash)
	t, err := scanToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Token{}, ErrNotFound
	}
	return t, err
}

// RevokeToken marks a token revoked.
func (r *Registry) RevokeToken(app, id string) error {
	res, err := r.db.Exec(`UPDATE tokens SET revoked=1 WHERE app=? AND id=?`, app, id)
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	return mustAffect(res, id)
}

// TouchToken records a token's last use.
func (r *Registry) TouchToken(id string, when time.Time) error {
	_, err := r.db.Exec(`UPDATE tokens SET last_used_at=? WHERE id=?`, ts(when), id)
	return err
}

func scanToken(s scanner) (Token, error) {
	var (
		t                   Token
		createdAt, lastUsed string
		revoked             int
	)
	if err := s.Scan(&t.ID, &t.App, &t.Hash, &t.Label, &createdAt, &lastUsed, &revoked); err != nil {
		return Token{}, err
	}
	t.CreatedAt = parseTS(createdAt)
	t.LastUsedAt = parseTS(lastUsed)
	t.Revoked = revoked != 0
	return t, nil
}
