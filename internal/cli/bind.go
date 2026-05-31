package cli

import (
	"fmt"

	"github.com/rafe/perch/internal/api"
)

func init() {
	register(&command{
		name:    "bind",
		summary: "serve an app on multiple reaches at once",
		usage:   "bind <name> <reach...>   (e.g. bind app private tailnet)",
		run:     cmdBind,
	})
}

func cmdBind(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: perch bind <name> <reach...>  (e.g. perch bind app private tailnet)")
	}
	name, reaches := args[0], args[1:]
	app, err := client().PatchPolicy(name, api.PolicyPatch{Bindings: reaches})
	if err != nil {
		return err
	}
	printApp(app)
	if len(app.Bindings) > 0 {
		fmt.Printf("  bindings: %v\n", app.Bindings)
	}
	return nil
}
