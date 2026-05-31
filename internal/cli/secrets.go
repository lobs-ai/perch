package cli

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
)

func init() {
	register(&command{
		name:    "secrets",
		summary: "manage the encrypted keystore (set/ls/rm)",
		usage:   "secrets <ls | set KEY=VALUE | rm KEY> [--scope s]",
		run:     cmdSecrets,
	})
}

func cmdSecrets(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: perch secrets <ls | set KEY=VALUE | rm KEY> [--scope s]")
	}
	switch args[0] {
	case "ls", "list":
		return secretsList()
	case "set":
		return secretsSet(args[1:])
	case "rm", "remove", "del":
		return secretsRm(args[1:])
	default:
		return fmt.Errorf("unknown secrets subcommand %q", args[0])
	}
}

func secretsList() error {
	refs, err := client().Secrets()
	if err != nil {
		return err
	}
	if len(refs) == 0 {
		fmt.Println("no secrets set — `perch secrets set KEY=VALUE --scope <scope>`")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SCOPE\tKEY")
	for _, r := range refs {
		fmt.Fprintf(w, "%s\t%s\n", r.Scope, r.Key)
	}
	return w.Flush()
}

func secretsSet(args []string) error {
	scope, rest, err := takeScope(args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return fmt.Errorf("usage: perch secrets set KEY=VALUE [--scope s]")
	}
	key, val, ok := strings.Cut(rest[0], "=")
	if !ok {
		return fmt.Errorf("expected KEY=VALUE, got %q", rest[0])
	}
	if err := client().SetSecret(scope, key, val); err != nil {
		return err
	}
	fmt.Printf("set %s in scope %s\n", key, scope)
	return nil
}

func secretsRm(args []string) error {
	scope, rest, err := takeScope(args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return fmt.Errorf("usage: perch secrets rm KEY [--scope s]")
	}
	if err := client().DelSecret(scope, rest[0]); err != nil {
		return err
	}
	fmt.Printf("removed %s from scope %s\n", rest[0], scope)
	return nil
}

// takeScope pulls an optional --scope/-scope flag (in any position) out of args,
// defaulting to "global", and returns the remaining positionals. KEY=VALUE may
// thus appear before or after the flag, unlike with the stdlib flag package.
func takeScope(args []string) (scope string, rest []string, err error) {
	scope = "global"
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--scope" || a == "-scope":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("--scope needs a value")
			}
			scope = args[i+1]
			i++
		case strings.HasPrefix(a, "--scope="):
			scope = strings.TrimPrefix(a, "--scope=")
		case strings.HasPrefix(a, "-scope="):
			scope = strings.TrimPrefix(a, "-scope=")
		default:
			rest = append(rest, a)
		}
	}
	return scope, rest, nil
}
