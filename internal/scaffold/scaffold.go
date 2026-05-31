// Package scaffold creates new, pre-wired perch projects from embedded
// templates. Every template binds $PORT on 127.0.0.1, reads the X-Perch-*
// identity headers, exposes /health, and ships a perch.toml — so `perch new`
// then `perch up` yields a working, authed app with zero manual wiring.
//
// Templates live under templates/<name>/ and are rendered through text/template
// with the project Data, so files can interpolate {{.Name}} / {{.URL}}.
package scaffold

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"
)

//go:embed all:templates
var templatesFS embed.FS

const root = "templates"

// Data is the substitution context exposed to template files.
type Data struct {
	Name string // project / app name (subdomain)
	URL  string // its private URL, https://<name>.perch.test
}

// List returns the available template names, sorted.
func List() ([]string, error) {
	entries, err := templatesFS.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// Exists reports whether a template name is known.
func Exists(name string) bool {
	names, err := List()
	if err != nil {
		return false
	}
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}

// Create renders template tmpl into destDir (which must not already exist),
// substituting data into every file.
func Create(tmpl, destDir string, data Data) error {
	if !Exists(tmpl) {
		names, _ := List()
		return fmt.Errorf("unknown template %q (have: %v)", tmpl, names)
	}
	if _, err := os.Stat(destDir); err == nil {
		return fmt.Errorf("%s already exists", destDir)
	}
	base := root + "/" + tmpl

	return fs.WalkDir(templatesFS, base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(base, p)
		if err != nil {
			return err
		}
		// Go source and go.mod are stored with a .tmpl suffix so `go build ./...`
		// doesn't compile the templates or treat them as a nested module; strip
		// it on the way out.
		target := filepath.Join(destDir, strings.TrimSuffix(rel, ".tmpl"))
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		raw, err := templatesFS.ReadFile(p)
		if err != nil {
			return err
		}
		out, err := render(rel, raw, data)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, out, 0o644)
	})
}

func render(name string, raw []byte, data Data) ([]byte, error) {
	t, err := template.New(name).Option("missingkey=error").Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("parse template %s: %w", name, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("render %s: %w", name, err)
	}
	return buf.Bytes(), nil
}
