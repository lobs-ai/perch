package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rafe/perch/internal/api"
)

func init() {
	register(&command{
		name:    "up",
		summary: "register a project and bring it online",
		usage:   "up [dir] [--name n --reach r --access a --run cmd --port p --no-start]",
		run:     cmdUp,
	})
}

func cmdUp(args []string) error {
	// Allow an optional leading directory positional: `perch up ./app --reach public`.
	dir := "."
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		dir, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	var (
		name    = fs.String("name", "", "app name (subdomain); default = dir name")
		reach   = fs.String("reach", "", "private | tailnet | public")
		access  = fs.String("access", "", "me | allowlist | tailnet | service-token | open")
		run     = fs.String("run", "", "start command (overrides autodetect)")
		port    = fs.Int("port", 0, "fixed loopback port (0 = auto)")
		noStart = fs.Bool("no-start", false, "register without starting")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(abs); err != nil {
		return fmt.Errorf("project dir %q: %w", dir, err)
	}

	app, err := client().Up(api.UpRequest{
		Dir:     abs,
		Name:    *name,
		Reach:   *reach,
		Access:  *access,
		Run:     *run,
		Port:    *port,
		NoStart: *noStart,
	})
	if err != nil {
		return err
	}
	printApp(app)
	return nil
}

func printApp(a *api.App) {
	fmt.Printf("%s  →  %s\n", a.Name, a.URL)
	fmt.Printf("  reach=%s  access=%s  status=%s", a.Reach, a.Access, a.Status)
	if a.Port != 0 {
		fmt.Printf("  port=%d", a.Port)
	}
	fmt.Println()
}
