package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/policy"
	"github.com/rafe/perch/internal/scaffold"
)

func init() {
	register(&command{
		name:    "new",
		summary: "scaffold a new pre-wired perch project",
		usage:   "new <name> [--template node|static|go|fastapi] [--list]",
		run:     cmdNew,
	})
}

func cmdNew(args []string) error {
	tmpl := "node"
	tmplSet := false
	var name string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--list":
			return listTemplates()
		case args[i] == "--template" || args[i] == "-t":
			if i+1 >= len(args) {
				return fmt.Errorf("--template needs a value")
			}
			tmpl, tmplSet = args[i+1], true
			i++
		case strings.HasPrefix(args[i], "--template="):
			tmpl, tmplSet = strings.TrimPrefix(args[i], "--template="), true
		case name == "":
			name = args[i]
		default:
			return fmt.Errorf("unexpected argument %q", args[i])
		}
	}
	if name == "" {
		return fmt.Errorf("usage: perch new <name> [--template node|static|go|fastapi]")
	}
	// On a terminal, offer the template list instead of silently defaulting.
	if !tmplSet && isInteractive() {
		tmpl = pickTemplate(tmpl)
	}
	clean := policy.SanitizeName(name)
	if clean == "" {
		return fmt.Errorf("invalid project name %q", name)
	}
	if !scaffold.Exists(tmpl) {
		return listTemplatesErr(tmpl)
	}

	dest := clean
	url := "https://" + clean + "." + policyPrivateTLD()
	if err := scaffold.Create(tmpl, dest, scaffold.Data{Name: clean, URL: url}); err != nil {
		return err
	}
	fmt.Printf("created ./%s from the %q template\n", dest, tmpl)

	// Try to register + start right away so it's online with zero extra steps.
	abs, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	app, err := client().Up(api.UpRequest{Dir: abs, Name: clean})
	if err != nil {
		fmt.Printf("\nnot registered (%v)\nnext: cd %s && perch up\n", err, dest)
		return nil
	}
	fmt.Println()
	printApp(app)
	return nil
}

func listTemplates() error {
	names, err := scaffold.List()
	if err != nil {
		return err
	}
	fmt.Println("templates:")
	for _, n := range names {
		fmt.Printf("  %s\n", n)
	}
	return nil
}

func listTemplatesErr(bad string) error {
	names, _ := scaffold.List()
	return fmt.Errorf("unknown template %q (have: %s)", bad, strings.Join(names, ", "))
}

// pickTemplate prompts for a template from the available set, falling back to
// def if the listing fails or the choice is empty.
func pickTemplate(def string) string {
	names, err := scaffold.List()
	if err != nil || len(names) == 0 {
		return def
	}
	if i := choose("Template:", names); i >= 0 {
		return names[i]
	}
	return def
}

// policyPrivateTLD returns the private TLD for display in scaffolded URLs.
func policyPrivateTLD() string { return "perch.test" }
