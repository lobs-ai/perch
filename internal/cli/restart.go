package cli

import "fmt"

func init() {
	register(&command{
		name:    "restart",
		summary: "restart an app's process",
		usage:   "restart <name>",
		run:     cmdRestart,
	})
}

func cmdRestart(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: perch restart <name>")
	}
	app, err := client().AppAction(args[0], "restart")
	if err != nil {
		return err
	}
	printApp(app)
	return nil
}
