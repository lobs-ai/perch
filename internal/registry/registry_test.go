package registry

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/rafe/perch/internal/api"
)

func openTemp(t *testing.T) *Registry {
	t.Helper()
	r, err := Open(filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func sampleApp() api.App {
	return api.App{
		Name:      "demo",
		Dir:       "/projects/demo",
		Reach:     "public",
		Access:    "allowlist",
		Allow:     []string{"amy@example.com", "bo@example.com"},
		OpenPaths: []string{"/webhooks/*"},
		Secrets:   []string{"openai"},
		Run:       "npm run dev",
		Port:      4321,
		Status:    StatusReady,
	}
}

func TestCreateGetList(t *testing.T) {
	r := openTemp(t)
	a := sampleApp()
	if err := r.Create(a); err != nil {
		t.Fatal(err)
	}
	got, err := r.Get("demo")
	if err != nil {
		t.Fatal(err)
	}
	if got.Reach != "public" || got.Access != "allowlist" {
		t.Fatalf("policy not round-tripped: %+v", got)
	}
	if len(got.Allow) != 2 || got.Allow[0] != "amy@example.com" {
		t.Fatalf("allow not round-tripped: %v", got.Allow)
	}
	if len(got.OpenPaths) != 1 || len(got.Secrets) != 1 {
		t.Fatalf("slices not round-tripped: %+v", got)
	}
	if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Fatal("timestamps not set")
	}
	apps, err := r.List()
	if err != nil || len(apps) != 1 {
		t.Fatalf("list: n=%d err=%v", len(apps), err)
	}
}

func TestDuplicateCreateFails(t *testing.T) {
	r := openTemp(t)
	a := sampleApp()
	if err := r.Create(a); err != nil {
		t.Fatal(err)
	}
	if err := r.Create(a); err == nil {
		t.Fatal("expected duplicate create to fail")
	}
}

func TestUpdateAndRuntime(t *testing.T) {
	r := openTemp(t)
	if err := r.Create(sampleApp()); err != nil {
		t.Fatal(err)
	}
	upd := sampleApp()
	upd.Reach = "private"
	upd.Access = "me"
	upd.Allow = nil
	if err := r.UpdatePolicy(upd); err != nil {
		t.Fatal(err)
	}
	if err := r.SetStatus("demo", StatusCrashed, 999); err != nil {
		t.Fatal(err)
	}
	if err := r.SetPort("demo", 5000); err != nil {
		t.Fatal(err)
	}
	got, _ := r.Get("demo")
	if got.Reach != "private" || got.Access != "me" || len(got.Allow) != 0 {
		t.Fatalf("policy update failed: %+v", got)
	}
	if got.Status != StatusCrashed || got.PID != 999 || got.Port != 5000 {
		t.Fatalf("runtime update failed: %+v", got)
	}
}

func TestNotFound(t *testing.T) {
	r := openTemp(t)
	if _, err := r.Get("ghost"); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if err := r.SetStatus("ghost", StatusReady, 1); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if err := r.Delete("ghost"); err != ErrNotFound {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestPersistenceAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "registry.db")
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Create(sampleApp()); err != nil {
		t.Fatal(err)
	}
	r.Close()

	r2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	got, err := r2.Get("demo")
	if err != nil {
		t.Fatalf("app did not survive reopen: %v", err)
	}
	if got.Name != "demo" {
		t.Fatalf("bad app after reopen: %+v", got)
	}
}

func TestTokens(t *testing.T) {
	r := openTemp(t)
	if err := r.Create(sampleApp()); err != nil {
		t.Fatal(err)
	}
	tok := Token{ID: "t1", App: "demo", Hash: "deadbeef", Label: "ci"}
	if err := r.CreateToken(tok); err != nil {
		t.Fatal(err)
	}
	found, err := r.FindTokenByHash("deadbeef")
	if err != nil || found.ID != "t1" {
		t.Fatalf("find by hash: %+v err=%v", found, err)
	}
	if err := r.TouchToken("t1", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := r.RevokeToken("demo", "t1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.FindTokenByHash("deadbeef"); err != ErrNotFound {
		t.Fatalf("revoked token should not be found, got %v", err)
	}
	// Deleting the app removes its tokens.
	if err := r.Delete("demo"); err != nil {
		t.Fatal(err)
	}
	toks, err := r.ListTokens("demo")
	if err != nil || len(toks) != 0 {
		t.Fatalf("tokens not cascaded: n=%d err=%v", len(toks), err)
	}
}
