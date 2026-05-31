package cli

import (
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/rafe/perch/internal/api"
)

func init() {
	register(&command{
		name:    "ls",
		summary: "list registered apps",
		usage:   "ls",
		run:     cmdLs,
	})
}

func cmdLs(args []string) error {
	apps, err := client().Apps()
	if err != nil {
		return err
	}
	if len(apps) == 0 {
		fmt.Println("no apps registered — `perch up` in a project to add one")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tREACH\tACCESS\tSTATUS\tURL")
	for _, a := range apps {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", a.Name, a.Reach, a.Access, statusGlyph(a), a.URL)
	}
	return w.Flush()
}

// statusGlyph renders status with a small marker for quick scanning.
func statusGlyph(a api.App) string {
	switch a.Status {
	case "ready":
		return "● ready"
	case "starting":
		return "◌ starting"
	case "unhealthy":
		return "▲ unhealthy"
	case "crashed":
		return "✕ crashed"
	default:
		return "○ stopped"
	}
}
