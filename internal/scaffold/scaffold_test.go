package scaffold

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListHasCoreTemplates(t *testing.T) {
	names, err := List()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"node", "static", "go", "fastapi"} {
		if !contains(names, want) {
			t.Errorf("missing template %q in %v", want, names)
		}
	}
}

func TestCreateNodeSubstitutes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "myapp")
	err := Create("node", dir, Data{Name: "myapp", URL: "https://myapp.perch.test"})
	if err != nil {
		t.Fatal(err)
	}
	// perch.toml carries the name; server.js binds loopback and reads identity.
	toml := read(t, dir, "perch.toml")
	if !strings.Contains(toml, `name = "myapp"`) {
		t.Fatalf("perch.toml not substituted:\n%s", toml)
	}
	js := read(t, dir, "server.js")
	if !strings.Contains(js, `"127.0.0.1"`) {
		t.Fatal("node template must bind loopback only")
	}
	if !strings.Contains(js, "/health") {
		t.Fatal("node template must expose /health")
	}
	if !strings.Contains(js, "x-perch-email") {
		t.Fatal("node template should read the verified identity header")
	}
}

// The go template ships .tmpl-suffixed files so the repo build ignores them;
// Create must write them back as go.mod / main.go.
func TestCreateGoStripsTmplSuffix(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "svc")
	if err := Create("go", dir, Data{Name: "svc", URL: "https://svc.perch.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil {
		t.Fatal("expected go.mod (from go.mod.tmpl)")
	}
	if _, err := os.Stat(filepath.Join(dir, "main.go")); err != nil {
		t.Fatal("expected main.go (from main.go.tmpl)")
	}
	gomod := read(t, dir, "go.mod")
	if !strings.Contains(gomod, "module svc") {
		t.Fatalf("go.mod not substituted:\n%s", gomod)
	}
}

func TestCreateRefusesExisting(t *testing.T) {
	dir := t.TempDir() // already exists
	if err := Create("static", dir, Data{Name: "x"}); err == nil {
		t.Fatal("Create should refuse an existing destination")
	}
}

func TestCreateUnknownTemplate(t *testing.T) {
	if err := Create("rails", filepath.Join(t.TempDir(), "x"), Data{Name: "x"}); err == nil {
		t.Fatal("expected error for unknown template")
	}
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
