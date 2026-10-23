package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	overCeiling := write("over.yaml", strings.Replace(mustRead(t, "../../examples/manifests/coder-1.yaml"),
		"ttl_minutes: 90", "ttl_minutes: 500", 1))
	strictCatalog := write("strict.cue", `profiles: coder: {
	role: "coder", image: "img", model: "claude-haiku-5-5"
	read: [...("baseline")], write: [...("workspace")], network: ["proxy"]
	ttl_minutes: int & >0 & <=30, token_budget: int & >0
}`)

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"version", []string{"version"}, 0, "adim ", ""},
		{"no args", nil, 2, "", "usage:"},
		{"unknown command", []string{"frobnicate"}, 2, "", "usage:"},
		{"render without file", []string{"manifest", "render"}, 2, "", "usage:"},
		{"render coder", []string{"manifest", "render", "../../examples/manifests/coder-1.yaml"}, 0,
			"Blast radius for eng-0001/coder-1", ""},
		{"render tester", []string{"manifest", "render", "../../examples/manifests/tester-1.yaml"}, 0,
			"inputs: read-only snapshot of the workspace of coder-1", ""},
		{"over ceiling", []string{"manifest", "render", overCeiling}, 1, "",
			`exceeds profile "coder": ttl_minutes: invalid value 500 (out of bound <=120)`},
		{"missing file", []string{"manifest", "render", filepath.Join(dir, "nope.yaml")}, 1, "", "read manifest:"},
		{"custom catalog", []string{"manifest", "render", "-catalog", strictCatalog, "../../examples/manifests/coder-1.yaml"}, 1, "",
			"ttl_minutes: invalid value 90 (out of bound <=30)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			code := RunIO(tt.args, IO{In: strings.NewReader(""), Out: &stdout, Err: &stderr, Getenv: emptyEnv(t)})
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: test fixture path.
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
