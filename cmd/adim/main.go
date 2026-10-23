// Command adim is the PO command-line client.
package main

import (
	"os"

	"github.com/lawi22/adim/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
