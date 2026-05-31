// Package detect infers how to run a project from the files in its directory.
// It is pure (no process execution, no Caddy, no registry) so its heuristics
// are easy to golden-test. The result, a RunSpec, is consumed by
// internal/supervisor. Any detection can be overridden by an explicit run
// command (Policy.Run / `perch up --run`).
package detect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RunSpec describes how to bring a project online. Exactly one of two shapes:
//   - Static == true: no process; Caddy serves StaticRoot with file_server.
//   - Static == false: Command is a shell command line run in Dir. It may
//     reference $PORT (and other contract env vars), expanded by /bin/sh at
//     exec time, so a fixed port need not be known at detection time.
//
// Docker projects set Docker == true and leave Command empty; the supervisor
// builds the image and fills in the `docker run …` line once a port is chosen.
type RunSpec struct {
	Static     bool   // serve files, no process
	StaticRoot string // directory to serve when Static
	Command    string // shell command line when !Static && !Docker
	Dir        string // working directory for the command
	HealthPath string // HTTP path to probe once the port is open (default "/")
	Stack      string // human label: custom|static|docker|node|go|django|python
	Docker     bool   // build + run a container
}

// Detect inspects dir and returns a RunSpec. An explicit run override short-
// circuits all heuristics. Returns an error only when the project is non-static
// and no run strategy can be inferred — the caller should then ask the user for
// an explicit `run`.
func Detect(dir, run string) (RunSpec, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return RunSpec{}, fmt.Errorf("resolve dir: %w", err)
	}
	spec := RunSpec{Dir: abs, HealthPath: "/"}

	// 1. Explicit override always wins.
	if strings.TrimSpace(run) != "" {
		spec.Command = run
		spec.Stack = "custom"
		return spec, nil
	}

	// 2. Real application manifests take precedence over loose index.html so a
	//    Node/Go/Python app that happens to ship a public/ dir isn't mistaken
	//    for a static site.
	switch {
	case has(abs, "Dockerfile"):
		spec.Docker = true
		spec.Stack = "docker"
		return spec, nil
	case has(abs, "package.json"):
		spec.Command = nodeCommand(abs)
		spec.Stack = "node"
		return spec, nil
	case has(abs, "go.mod"):
		spec.Command = "go run ."
		spec.Stack = "go"
		return spec, nil
	case has(abs, "manage.py"):
		spec.Command = "python manage.py runserver 127.0.0.1:$PORT"
		spec.Stack = "django"
		return spec, nil
	case has(abs, "pyproject.toml") || has(abs, "requirements.txt"):
		spec.Command = pythonCommand(abs)
		spec.Stack = "python"
		return spec, nil
	}

	// 3. Fallback: a bare directory of files with an index.html is a static site.
	if root, ok := staticRoot(abs); ok {
		spec.Static = true
		spec.StaticRoot = root
		spec.Stack = "static"
		return spec, nil
	}

	return spec, fmt.Errorf("could not detect how to run %s; set `run` in perch.toml or pass --run", dir)
}

// staticRoot returns the directory holding index.html: the project root or a
// conventional build output dir.
func staticRoot(dir string) (string, bool) {
	if has(dir, "index.html") {
		return dir, true
	}
	for _, sub := range []string{"public", "dist", "build", "site", "_site"} {
		if has(filepath.Join(dir, sub), "index.html") {
			return filepath.Join(dir, sub), true
		}
	}
	return "", false
}

// nodeCommand picks a package manager from the lockfile and a script from
// package.json (dev > start > serve), defaulting to `<pm> start`.
func nodeCommand(dir string) string {
	pm := nodePM(dir)
	for _, script := range []string{"dev", "start", "serve"} {
		if hasScript(dir, script) {
			return pm + " run " + script
		}
	}
	// No recognised script: `npm start` is the conventional default and errors
	// loudly if absent, which surfaces in the app log.
	return pm + " start"
}

func nodePM(dir string) string {
	switch {
	case has(dir, "bun.lockb"), has(dir, "bun.lock"):
		return "bun"
	case has(dir, "pnpm-lock.yaml"):
		return "pnpm"
	case has(dir, "yarn.lock"):
		return "yarn"
	default:
		return "npm"
	}
}

func hasScript(dir, name string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return false
	}
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(b, &pkg); err != nil {
		return false
	}
	_, ok := pkg.Scripts[name]
	return ok
}

// pythonCommand inspects declared dependencies and project files to choose a
// server invocation. All forms bind 127.0.0.1:$PORT explicitly (invariant #1).
func pythonCommand(dir string) string {
	deps := pythonDeps(dir)
	module := pythonModule(dir)
	switch {
	case strings.Contains(deps, "fastapi"), strings.Contains(deps, "uvicorn"):
		return fmt.Sprintf("uvicorn %s:app --host 127.0.0.1 --port $PORT", module)
	case strings.Contains(deps, "flask"):
		return fmt.Sprintf("flask --app %s run --host 127.0.0.1 --port $PORT", module)
	}
	// Plain script: assume it reads PORT from the environment.
	if has(dir, "app.py") {
		return "python app.py"
	}
	return "python main.py"
}

// pythonModule returns the import name of the app's entrypoint file.
func pythonModule(dir string) string {
	for _, f := range []string{"main.py", "app.py", "asgi.py", "server.py"} {
		if has(dir, f) {
			return strings.TrimSuffix(f, ".py")
		}
	}
	return "main"
}

func pythonDeps(dir string) string {
	var b strings.Builder
	for _, f := range []string{"requirements.txt", "pyproject.toml", "Pipfile"} {
		if data, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
			b.Write(data)
			b.WriteByte('\n')
		}
	}
	return strings.ToLower(b.String())
}

func has(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}
