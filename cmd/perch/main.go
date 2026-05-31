// Command perch is the perch CLI: a thin client to the perchd daemon.
package main

import (
	"os"

	"github.com/rafe/perch/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
