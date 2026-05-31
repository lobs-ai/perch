package cli

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// stdin is a single shared buffered reader so consecutive prompts in an
// interactive session don't drop buffered input.
var stdin = bufio.NewReader(os.Stdin)

// isInteractive reports whether we're attached to a terminal on both ends, so
// it's safe to drive a menu / prompt for input.
func isInteractive() bool {
	return isTTY(os.Stdin) && isTTY(os.Stdout)
}

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// ask prints label and returns a trimmed line of input.
func ask(label string) string {
	fmt.Print(label)
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return "" // EOF (e.g. piped/closed stdin) — treat as empty
	}
	return strings.TrimSpace(line)
}

// askDefault returns the input, or def if the user just hits enter.
func askDefault(label, def string) string {
	if v := ask(fmt.Sprintf("%s [%s]: ", label, def)); v != "" {
		return v
	}
	return def
}

// confirm asks a yes/no question, defaulting to no.
func confirm(label string) bool {
	v := strings.ToLower(ask(label + " [y/N]: "))
	return v == "y" || v == "yes"
}

// choose prints a numbered menu and returns the chosen 0-based index, or -1 if
// the input is empty/invalid (caller decides what that means).
func choose(label string, opts []string) int {
	fmt.Println(label)
	for i, o := range opts {
		fmt.Printf("  %d) %s\n", i+1, o)
	}
	v := ask("> ")
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > len(opts) {
		return -1
	}
	return n - 1
}
