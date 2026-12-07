// Command probe runs inside an agent sandbox for the conformance suite;
// see package conformance. It is test tooling and never released.
package main

import (
	"os"

	"github.com/lawi22/adim/internal/runtime/conformance"
)

func main() { os.Exit(conformance.Main(os.Getenv)) }
