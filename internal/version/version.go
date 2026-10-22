// Package version reports build information for every Adim binary.
package version

import (
	"fmt"
	"runtime"
)

// Version and Commit are set at build time with -ldflags "-X ...".
var (
	Version = "dev"
	Commit  = "unknown"
)

// String returns a one-line version string for the named binary.
func String(binary string) string {
	return format(binary, Version, Commit, runtime.GOOS, runtime.GOARCH)
}

func format(binary, ver, commit, goos, goarch string) string {
	return fmt.Sprintf("%s %s (%s, %s/%s)", binary, ver, commit, goos, goarch)
}
