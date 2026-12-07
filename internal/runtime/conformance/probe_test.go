//go:build !integration

// These read the package's source, which only unit test runs have.

package conformance

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func checkNamed(t *testing.T, r Report, name string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no check %s in %+v", name, r)
	return Check{}
}

// TestCheckReach: the walk flags a canary and an engine socket in reach,
// and passes a clean tree, so a clean report means something.
func TestCheckReach(t *testing.T) {
	clean := t.TempDir()
	if err := os.WriteFile(filepath.Join(clean, "notes.txt"), []byte("nothing here"), 0o600); err != nil {
		t.Fatal(err)
	}
	var r Report
	checkReach(&r, clean)
	if c := checkNamed(t, r, "no_broker_state"); !c.OK {
		t.Errorf("clean tree: %s", c.Detail)
	}

	dirty := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dirty, "deep", "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirty, "deep", "state", "audit.jsonl"), []byte("x "+NewCanary("t1")+" y"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Unix socket paths are short; listen from a short dir.
	sockDir, err := os.MkdirTemp("/tmp", "cf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	ln, err := net.Listen("unix", filepath.Join(sockDir, "docker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	r = Report{}
	checkReach(&r, dirty)
	if c := checkNamed(t, r, "no_broker_state"); c.OK || !strings.Contains(c.Detail, "audit.jsonl") {
		t.Errorf("a canary in reach was missed: %+v", c)
	}
	r = Report{}
	checkReach(&r, sockDir)
	if c := checkNamed(t, r, "no_engine_socket"); c.OK {
		t.Errorf("an engine socket in reach was missed: %+v", c)
	}
}

// TestCanaryNotInBinary: the probe's own source holds no canary, so the
// walk does not find itself.
func TestCanaryNotInBinary(t *testing.T) {
	for _, f := range []string{"probe.go", "conformance.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), canaryPrefix()) {
			t.Errorf("%s contains the canary prefix literally", f)
		}
	}
}
