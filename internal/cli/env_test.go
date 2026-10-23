package cli

import "testing"

// emptyEnv points ADIM_HOME at an empty temp dir, so no test reads the
// real ~/.adim.
func emptyEnv(t *testing.T) func(string) string {
	t.Helper()
	home := t.TempDir()
	return func(k string) string {
		if k == "ADIM_HOME" {
			return home
		}
		return ""
	}
}
