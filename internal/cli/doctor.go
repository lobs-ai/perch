package cli

import (
	"fmt"
	"os"
	"text/tabwriter"
)

func init() {
	register(&command{
		name:    "doctor",
		summary: "check the local environment (DNS, certs, ports) and suggest fixes",
		usage:   "doctor",
		run:     cmdDoctor,
	})
}

func cmdDoctor(args []string) error {
	rep, err := client().Doctor()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	failed := 0
	for _, c := range rep.Checks {
		mark := "✅"
		if !c.OK {
			mark = "❌"
			failed++
		}
		fmt.Fprintf(w, "%s  %s\t%s\n", mark, c.Name, c.Detail)
	}
	w.Flush()

	if failed == 0 {
		fmt.Println("\nall checks passed.")
		return nil
	}
	// Print the fix commands separately so they're easy to copy.
	fmt.Printf("\n%d check(s) need attention:\n", failed)
	for _, c := range rep.Checks {
		if !c.OK && c.Fix != "" {
			fmt.Printf("  • %s:\n      %s\n", c.Name, c.Fix)
		}
	}
	fmt.Println("\nReview each command before running; steps marked sudo change system state.")
	return errSilent
}
