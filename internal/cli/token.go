package cli

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
)

func init() {
	register(&command{
		name:    "token",
		summary: "manage service tokens (issue/ls/revoke)",
		usage:   "token <issue APP [--label l] | ls APP | revoke APP ID>",
		run:     cmdToken,
	})
}

func cmdToken(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: perch token <issue APP [--label l] | ls APP | revoke APP ID>")
	}
	switch args[0] {
	case "issue", "new":
		return tokenIssue(args[1:])
	case "ls", "list":
		return tokenList(args[1:])
	case "revoke", "rm":
		return tokenRevoke(args[1:])
	default:
		return fmt.Errorf("unknown token subcommand %q", args[0])
	}
}

func tokenIssue(args []string) error {
	var app, label string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--label" || args[i] == "-label":
			if i+1 >= len(args) {
				return fmt.Errorf("--label needs a value")
			}
			label = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--label="):
			label = strings.TrimPrefix(args[i], "--label=")
		case app == "":
			app = args[i]
		default:
			return fmt.Errorf("unexpected argument %q", args[i])
		}
	}
	if app == "" {
		return fmt.Errorf("usage: perch token issue APP [--label l]")
	}
	t, err := client().IssueToken(app, label)
	if err != nil {
		return err
	}
	fmt.Printf("token issued for %s (id %s)\n\n", app, t.ID)
	fmt.Printf("  %s\n\n", t.Secret)
	fmt.Println("This is the only time the token is shown. Use it as:")
	fmt.Printf("  curl -H 'Authorization: Bearer %s' <app-url>\n", t.Secret)
	return nil
}

func tokenList(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: perch token ls APP")
	}
	toks, err := client().ListTokens(args[0])
	if err != nil {
		return err
	}
	if len(toks) == 0 {
		fmt.Printf("no tokens for %s — `perch token issue %s`\n", args[0], args[0])
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tLABEL\tCREATED\tSTATUS")
	for _, t := range toks {
		status := "active"
		if t.Revoked {
			status = "revoked"
		}
		label := t.Label
		if label == "" {
			label = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", t.ID, label, t.CreatedAt.Format("2006-01-02"), status)
	}
	return w.Flush()
}

func tokenRevoke(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: perch token revoke APP ID")
	}
	if err := client().RevokeToken(args[0], args[1]); err != nil {
		return err
	}
	fmt.Printf("revoked token %s for %s\n", args[1], args[0])
	return nil
}
