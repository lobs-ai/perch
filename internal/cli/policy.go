package cli

import (
	"fmt"
	"strings"

	"github.com/rafe/perch/internal/api"
)

func init() {
	register(&command{
		name:    "publish",
		summary: "change an app's reach (default public)",
		usage:   "publish <name> [--reach public|tailnet]",
		run:     cmdPublish,
	})
	register(&command{
		name:    "share",
		summary: "allow specific people (sets access=allowlist)",
		usage:   "share <name> --with a@x.com[,b@y.com]",
		run:     cmdShare,
	})
	register(&command{
		name:    "private",
		summary: "pull an app back to private reach",
		usage:   "private <name>",
		run:     cmdPrivate,
	})
}

func cmdPublish(args []string) error {
	reach := "public"
	var name string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--reach":
			if i+1 >= len(args) {
				return fmt.Errorf("--reach needs a value")
			}
			reach = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--reach="):
			reach = strings.TrimPrefix(args[i], "--reach=")
		case name == "":
			name = args[i]
		default:
			return fmt.Errorf("unexpected argument %q", args[i])
		}
	}
	if name == "" {
		return fmt.Errorf("usage: perch publish <name> [--reach public|tailnet]")
	}
	return patch(name, api.PolicyPatch{Reach: &reach})
}

func cmdShare(args []string) error {
	var name, with string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--with":
			if i+1 >= len(args) {
				return fmt.Errorf("--with needs an email list")
			}
			with = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--with="):
			with = strings.TrimPrefix(args[i], "--with=")
		case name == "":
			name = args[i]
		default:
			return fmt.Errorf("unexpected argument %q", args[i])
		}
	}
	if name == "" || with == "" {
		return fmt.Errorf("usage: perch share <name> --with a@x.com[,b@y.com]")
	}
	access := "allowlist"
	var emails []string
	for _, e := range strings.Split(with, ",") {
		if e = strings.TrimSpace(e); e != "" {
			emails = append(emails, e)
		}
	}
	return patch(name, api.PolicyPatch{Access: &access, AddAllow: emails})
}

func cmdPrivate(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: perch private <name>")
	}
	reach := "private"
	return patch(args[0], api.PolicyPatch{Reach: &reach})
}

func patch(name string, p api.PolicyPatch) error {
	app, err := client().PatchPolicy(name, p)
	if err != nil {
		return err
	}
	printApp(app)
	return nil
}
