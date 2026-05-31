package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func init() {
	register(&command{
		name:    "logs",
		summary: "show an app's captured output",
		usage:   "logs [-f] <name>",
		run:     cmdLogs,
	})
}

func cmdLogs(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	follow := fs.Bool("f", false, "follow output (stream new lines)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: perch logs [-f] <name>")
	}
	rc, err := client().Logs(fs.Arg(0), *follow)
	if err != nil {
		return err
	}
	defer rc.Close()
	if _, err := io.Copy(os.Stdout, rc); err != nil {
		return err
	}
	return nil
}
