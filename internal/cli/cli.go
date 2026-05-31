// Package cli implements the perch command-line interface: a thin client that
// talks to perchd over the unix socket. The daemon lifecycle verbs
// (start/stop/restart) live in bin/perch; everything else is dispatched here.
package cli

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"text/tabwriter"

	"github.com/rafe/perch/internal/api"
	"github.com/rafe/perch/internal/config"
)

// errSilent signals a non-zero exit whose message was already printed.
var errSilent = errors.New("")

type command struct {
	name    string
	summary string
	usage   string
	run     func(args []string) error
}

// commands is the dispatch table, populated by each command file's init().
var commands = map[string]*command{}

func register(c *command) { commands[c.name] = c }

// Run dispatches argv (without the program name) and returns a process exit
// code.
func Run(args []string) int {
	if len(args) == 0 {
		// On a terminal, bare `perch` drops into the interactive menu; piped or
		// scripted, it prints help (so `perch | …` stays predictable).
		if isInteractive() {
			return runCmd(commands["i"], nil)
		}
		printHelp()
		return 0
	}
	switch args[0] {
	case "-h", "--help", "help":
		printHelp()
		return 0
	case "-v", "--version", "version":
		fmt.Println("perch", version)
		return 0
	}
	c, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(os.Stderr, "perch: unknown command %q\n\n", args[0])
		printHelp()
		return 2
	}
	return runCmd(c, args[1:])
}

// runCmd runs one command, printing its error (unless already printed) and
// mapping success/failure to an exit code.
func runCmd(c *command, args []string) int {
	if err := c.run(args); err != nil {
		if !errors.Is(err, errSilent) {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		return 1
	}
	return 0
}

var version = "0.1.0-dev"

// client returns an API client bound to the daemon socket.
func client() *api.Client { return api.NewClient(config.Socket()) }

func printHelp() {
	fmt.Print("perch — local-first hosting control plane\n\n")
	fmt.Print("Usage: perch <command> [args]\n\n")
	fmt.Println("Daemon lifecycle (via bin/perch):")
	fmt.Println("  start [--build] | stop | restart | status")
	fmt.Println("\nCommands:")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, n := range names {
		fmt.Fprintf(w, "  %s\t%s\n", commands[n].usage, commands[n].summary)
	}
	w.Flush()
	fmt.Println("\nNew here? Run `perch i` for an interactive menu.")
	fmt.Println("The web dashboard URL is shown by `perch status`.")
}

// dashboardURL is the owner-only home page URL, carrying the edge HTTPS port
// when it isn't the standard 443 (dev mode).
func dashboardURL(httpsPort int) string {
	u := "https://home." + config.PrivateTLD
	if httpsPort != 0 && httpsPort != 443 {
		u += ":" + strconv.Itoa(httpsPort)
	}
	return u
}
