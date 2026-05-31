package detect

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDetectOverrideWins(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"scripts":{"dev":"vite"}}`)
	spec, err := Detect(dir, "node server.js")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Static || spec.Command != "node server.js" || spec.Stack != "custom" {
		t.Fatalf("override ignored: %+v", spec)
	}
}

func TestDetectNode(t *testing.T) {
	cases := []struct {
		name    string
		lock    string
		scripts string
		want    string
	}{
		{"npm-dev", "package-lock.json", `{"scripts":{"dev":"next dev","start":"next start"}}`, "npm run dev"},
		{"pnpm-start", "pnpm-lock.yaml", `{"scripts":{"start":"node ."}}`, "pnpm run start"},
		{"yarn-serve", "yarn.lock", `{"scripts":{"serve":"vite preview"}}`, "yarn run serve"},
		{"bun-default", "bun.lockb", `{"scripts":{}}`, "bun start"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, "package.json", tc.scripts)
			write(t, dir, tc.lock, "")
			spec, err := Detect(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			if spec.Command != tc.want {
				t.Fatalf("command = %q, want %q", spec.Command, tc.want)
			}
			if spec.Stack != "node" || spec.Static {
				t.Fatalf("unexpected spec: %+v", spec)
			}
		})
	}
}

func TestDetectGo(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "go.mod", "module x\n\ngo 1.25\n")
	spec, err := Detect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Command != "go run ." || spec.Stack != "go" {
		t.Fatalf("unexpected: %+v", spec)
	}
}

func TestDetectPython(t *testing.T) {
	t.Run("fastapi", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "requirements.txt", "fastapi\nuvicorn\n")
		write(t, dir, "main.py", "app = ...")
		spec, _ := Detect(dir, "")
		if spec.Command != "uvicorn main:app --host 127.0.0.1 --port $PORT" {
			t.Fatalf("got %q", spec.Command)
		}
	})
	t.Run("django", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "manage.py", "")
		spec, _ := Detect(dir, "")
		if spec.Stack != "django" || spec.Command != "python manage.py runserver 127.0.0.1:$PORT" {
			t.Fatalf("got %+v", spec)
		}
	})
	t.Run("plain", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "requirements.txt", "requests\n")
		write(t, dir, "app.py", "")
		spec, _ := Detect(dir, "")
		if spec.Command != "python app.py" {
			t.Fatalf("got %q", spec.Command)
		}
	})
}

func TestDetectStatic(t *testing.T) {
	t.Run("root", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "index.html", "<h1>hi</h1>")
		spec, err := Detect(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		if !spec.Static || spec.StaticRoot != dir {
			t.Fatalf("unexpected: %+v", spec)
		}
	})
	t.Run("dist", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "dist/index.html", "<h1>hi</h1>")
		spec, _ := Detect(dir, "")
		if !spec.Static || spec.StaticRoot != filepath.Join(dir, "dist") {
			t.Fatalf("unexpected: %+v", spec)
		}
	})
}

// A Node app that also ships a public/index.html must be detected as Node, not
// static — manifests win over loose index.html.
func TestManifestBeatsStatic(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "package.json", `{"scripts":{"dev":"vite"}}`)
	write(t, dir, "public/index.html", "<h1>hi</h1>")
	spec, _ := Detect(dir, "")
	if spec.Static || spec.Stack != "node" {
		t.Fatalf("expected node, got %+v", spec)
	}
}

func TestDetectDocker(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "Dockerfile", "FROM scratch\n")
	spec, _ := Detect(dir, "")
	if !spec.Docker || spec.Stack != "docker" {
		t.Fatalf("unexpected: %+v", spec)
	}
}

func TestDetectUnknown(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "README.md", "nothing runnable")
	if _, err := Detect(dir, ""); err == nil {
		t.Fatal("expected error for undetectable project")
	}
}
