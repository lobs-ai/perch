package cli

import "fmt"

func init() {
	register(&command{
		name:    "down",
		summary: "stop an app's process (keeps it registered)",
		usage:   "down <name>",
		run:     cmdDown,
	})
}

func cmdDown(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: perch down <name>")
	}
	app, err := client().AppAction(args[0], "down")
	if err != nil {
		return err
	}
	printApp(app)
	return nil
}
