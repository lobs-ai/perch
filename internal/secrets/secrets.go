// Package secrets is perch's keystore: per-scope environment values encrypted
// at rest with age (the same X25519 crypto core SOPS uses) and resolved to a
// plain map only at app-start, in memory. Files on disk are always ciphertext;
// values never appear in logs or errors. Encryption uses the vetted filippo.io/age
// library in-process — we do not shell out to `sops` or hand-roll crypto.
//
// Layout under ~/.perch:
//
//	age.key                       the X25519 identity (private key), 0600
//	secrets/<scope>.env.age       armored age ciphertext of a dotenv blob
//
// The implicit "global" scope is merged into every app's environment.
package secrets

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/rafe/perch/internal/api"
)

// GlobalScope is merged into every app's resolved environment.
const GlobalScope = "global"

var (
	scopeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	keyRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// Store is the encrypted keystore. It is safe for concurrent use.
type Store struct {
	dir       string
	identity  *age.X25519Identity
	recipient *age.X25519Recipient
	mu        sync.Mutex
}

// Open loads the age identity at keyPath (generating it on first run) and binds
// the store to the scope directory dir.
func Open(keyPath, dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("secrets dir: %w", err)
	}
	id, err := loadOrCreateIdentity(keyPath)
	if err != nil {
		return nil, err
	}
	return &Store{dir: dir, identity: id, recipient: id.Recipient()}, nil
}

func loadOrCreateIdentity(keyPath string) (*age.X25519Identity, error) {
	b, err := os.ReadFile(keyPath)
	if err == nil {
		id, perr := age.ParseX25519Identity(strings.TrimSpace(string(b)))
		if perr != nil {
			return nil, fmt.Errorf("parse age key: %w", perr)
		}
		return id, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read age key: %w", err)
	}
	// First run: generate and persist a fresh identity with private perms.
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, fmt.Errorf("generate age key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(id.String()+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write age key: %w", err)
	}
	return id, nil
}

// Set stores key=value in scope, creating the scope if needed.
func (s *Store) Set(scope, key, value string) error {
	if !scopeRe.MatchString(scope) {
		return fmt.Errorf("invalid scope %q (use lowercase letters, digits, dashes)", scope)
	}
	if !keyRe.MatchString(key) {
		return fmt.Errorf("invalid key %q (use an env-style NAME)", key)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	kv, err := s.read(scope)
	if err != nil {
		return err
	}
	kv[key] = value
	return s.write(scope, kv)
}

// Delete removes key from scope. Removing the last key removes the scope file.
func (s *Store) Delete(scope, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kv, err := s.read(scope)
	if err != nil {
		return err
	}
	if _, ok := kv[key]; !ok {
		return fmt.Errorf("no secret %q in scope %q", key, scope)
	}
	delete(kv, key)
	if len(kv) == 0 {
		return os.Remove(s.path(scope))
	}
	return s.write(scope, kv)
}

// List returns every (scope, key) pair across all scopes — names only, never
// values (GET /v1/secrets must not leak secret material).
func (s *Store) List() ([]api.SecretRef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var refs []api.SecretRef
	for _, e := range entries {
		scope := strings.TrimSuffix(e.Name(), ".env.age")
		if scope == e.Name() { // not a scope file
			continue
		}
		kv, err := s.read(scope)
		if err != nil {
			return nil, err
		}
		for k := range kv {
			refs = append(refs, api.SecretRef{Scope: scope, Key: k})
		}
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Scope != refs[j].Scope {
			return refs[i].Scope < refs[j].Scope
		}
		return refs[i].Key < refs[j].Key
	})
	return refs, nil
}

// Resolve merges the global scope and the named scopes into one env map. Named
// scopes override global; later scopes override earlier ones.
func (s *Store) Resolve(scopes []string) (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	for _, scope := range append([]string{GlobalScope}, scopes...) {
		kv, err := s.read(scope)
		if err != nil {
			return nil, err
		}
		for k, v := range kv {
			out[k] = v
		}
	}
	return out, nil
}

// --- encryption ------------------------------------------------------------

func (s *Store) path(scope string) string {
	return filepath.Join(s.dir, scope+".env.age")
}

// read decrypts a scope file into a map. A missing scope is an empty map.
func (s *Store) read(scope string) (map[string]string, error) {
	f, err := os.Open(s.path(scope))
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	defer f.Close()
	r, err := age.Decrypt(armor.NewReader(f), s.identity)
	if err != nil {
		return nil, fmt.Errorf("decrypt scope %q: %w", scope, err)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read scope %q: %w", scope, err)
	}
	return parseDotenv(data), nil
}

// write encrypts a map to the scope file (armored age, 0600).
func (s *Store) write(scope string, kv map[string]string) error {
	var plain bytes.Buffer
	for _, k := range sortedKeys(kv) {
		fmt.Fprintf(&plain, "%s=%s\n", k, kv[k])
	}
	f, err := os.OpenFile(s.path(scope), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	armorW := armor.NewWriter(f)
	w, err := age.Encrypt(armorW, s.recipient)
	if err != nil {
		return fmt.Errorf("encrypt scope %q: %w", scope, err)
	}
	if _, err := w.Write(plain.Bytes()); err != nil {
		return err
	}
	if err := w.Close(); err != nil { // flush the age stream
		return err
	}
	return armorW.Close() // flush the armor framing
}

func parseDotenv(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

func sortedKeys(kv map[string]string) []string {
	ks := make([]string, 0, len(kv))
	for k := range kv {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
