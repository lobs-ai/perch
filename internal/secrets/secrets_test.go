package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openTest(t *testing.T) (*Store, string) {
	t.Helper()
	home := t.TempDir()
	s, err := Open(filepath.Join(home, "age.key"), filepath.Join(home, "secrets"))
	if err != nil {
		t.Fatal(err)
	}
	return s, home
}

func TestSetGetRoundTrip(t *testing.T) {
	s, _ := openTest(t)
	if err := s.Set("openai", "OPENAI_API_KEY", "sk-secret-123"); err != nil {
		t.Fatal(err)
	}
	env, err := s.Resolve([]string{"openai"})
	if err != nil {
		t.Fatal(err)
	}
	if env["OPENAI_API_KEY"] != "sk-secret-123" {
		t.Fatalf("resolved value wrong: %v", env)
	}
}

func TestCiphertextAtRest(t *testing.T) {
	s, home := openTest(t)
	if err := s.Set("db", "DATABASE_URL", "postgres://u:p@host/db"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(home, "secrets", "db.env.age"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "postgres://") || strings.Contains(string(raw), "DATABASE_URL") {
		t.Fatalf("plaintext leaked to disk:\n%s", raw)
	}
	if !strings.Contains(string(raw), "AGE ENCRYPTED FILE") {
		t.Fatalf("expected armored age ciphertext, got:\n%s", raw)
	}
}

func TestKeyOnDiskIsPrivate(t *testing.T) {
	_, home := openTest(t)
	info, err := os.Stat(filepath.Join(home, "age.key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("age key perms = %o, want 600", info.Mode().Perm())
	}
}

func TestListNamesOnly(t *testing.T) {
	s, _ := openTest(t)
	s.Set("openai", "OPENAI_API_KEY", "a")
	s.Set("openai", "OPENAI_ORG", "b")
	s.Set("db", "DATABASE_URL", "c")
	refs, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 3 {
		t.Fatalf("want 3 refs, got %d: %+v", len(refs), refs)
	}
	// Sorted by scope then key; values are not part of SecretRef at all.
	if refs[0].Scope != "db" || refs[1].Scope != "openai" {
		t.Fatalf("refs not sorted by scope: %+v", refs)
	}
}

func TestGlobalMergedAndOverridden(t *testing.T) {
	s, _ := openTest(t)
	s.Set(GlobalScope, "SHARED", "from-global")
	s.Set(GlobalScope, "ONLY_GLOBAL", "g")
	s.Set("app", "SHARED", "from-app") // scope overrides global
	s.Set("app", "ONLY_APP", "a")

	env, err := s.Resolve([]string{"app"})
	if err != nil {
		t.Fatal(err)
	}
	if env["SHARED"] != "from-app" {
		t.Fatalf("scope should override global: %v", env["SHARED"])
	}
	if env["ONLY_GLOBAL"] != "g" || env["ONLY_APP"] != "a" {
		t.Fatalf("merge incomplete: %v", env)
	}
}

func TestDeleteRemovesScopeFileWhenEmpty(t *testing.T) {
	s, home := openTest(t)
	s.Set("tmp", "K", "v")
	if err := s.Delete("tmp", "K"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, "secrets", "tmp.env.age")); !os.IsNotExist(err) {
		t.Fatal("empty scope file should be removed")
	}
}

func TestPersistsAcrossReopen(t *testing.T) {
	home := t.TempDir()
	key := filepath.Join(home, "age.key")
	dir := filepath.Join(home, "secrets")
	s1, _ := Open(key, dir)
	s1.Set("svc", "TOKEN", "xyz")

	s2, err := Open(key, dir) // same identity file → can decrypt
	if err != nil {
		t.Fatal(err)
	}
	env, err := s2.Resolve([]string{"svc"})
	if err != nil {
		t.Fatal(err)
	}
	if env["TOKEN"] != "xyz" {
		t.Fatalf("did not persist/decrypt across reopen: %v", env)
	}
}

func TestInvalidNames(t *testing.T) {
	s, _ := openTest(t)
	if err := s.Set("Bad Scope", "K", "v"); err == nil {
		t.Fatal("expected invalid scope rejection")
	}
	if err := s.Set("ok", "bad-key", "v"); err == nil {
		t.Fatal("expected invalid key rejection")
	}
}
