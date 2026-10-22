// Command adim-proxy is the model API proxy.
package main

import (
	"flag"
	"fmt"

	"github.com/lawi22/adim/internal/version"
)

func main() {
	flag.Bool("version", false, "print version and exit")
	flag.Parse()
	// M0: nothing else to do yet, so always print the version.
	fmt.Println(version.String("adim-proxy"))
}
