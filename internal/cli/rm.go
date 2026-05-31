package cli

import (
	"fmt"
)

func init() {
	register(&command{
		name:    "rm",
		summary: "stop and unregister an app",
		usage:   "rm <name>",
		run:     cmdRm,
	})
}

func cmdRm(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: perch rm <name>")
	}
	if err := client().DeleteApp(args[0]); err != nil {
		return err
	}
	fmt.Printf("removed %s\n", args[0])
	return nil
}
