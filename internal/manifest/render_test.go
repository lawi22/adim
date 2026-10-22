package manifest

import (
	"strings"
	"testing"
)

func TestRenderBlastRadius(t *testing.T) {
	c := defaultCatalog(t)
	tests := []struct {
		name string
		src  string
		want string
	}{
		{"coder", coderYAML, `Blast radius for eng-0001/coder-1

  Role:     coder
  Model:    claude-sonnet-5-5
  Image:    adim/agent-go:dev (from the catalog)
  Purpose:  Fix the off-by-one in pagination and add a regression test
            (written by the PM; it does not grant anything)

Reads (everything here is disclosed to the model provider):
  - baseline: a read-only copy of the target repo at the engagement's base commit

Writes:
  - workspace: this worker's own sandbox copy of the repo; nothing leaves it unless you promote it

Network:
  - proxy: model API calls through adim-proxy only; no other network access

Limits (the worker is suspended when either runs out):
  - time:   90 minutes of wall-clock time
  - tokens: 300,000 model tokens

Manifest SHA-256: c6114dc26f4e50c6d8d9a18743101e0304f8672315e85f576af696ded9f61686
`},
		{"tester", testerYAML, `Blast radius for eng-0001/tester-1

  Role:     tester
  Model:    claude-haiku-5-5
  Image:    adim/agent-go:dev (from the catalog)
  Tests:    go test ./... (from the catalog)
  Purpose:  Run the tests against coder-1's change
            (written by the PM; it does not grant anything)

Reads (everything here is disclosed to the model provider):
  - baseline: a read-only copy of the target repo at the engagement's base commit
  - inputs: read-only snapshot of the workspace of coder-1

Writes:
  - nothing

Network:
  - proxy: model API calls through adim-proxy only; no other network access

Limits (the worker is suspended when either runs out):
  - time:   30 minutes of wall-clock time
  - tokens: 100,000 model tokens

Manifest SHA-256: `},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := load(c, tt.src)
			if err != nil {
				t.Fatal(err)
			}
			var b strings.Builder
			if err := RenderBlastRadius(&b, r); err != nil {
				t.Fatal(err)
			}
			want := tt.want
			if strings.HasSuffix(want, "SHA-256: ") {
				want += r.Hash + "\n"
			}
			if b.String() != want {
				t.Errorf("RenderBlastRadius() =\n%s\nwant\n%s", b.String(), want)
			}
		})
	}
}

func TestGroupDigits(t *testing.T) {
	tests := []struct {
		in   int
		want string
	}{
		{0, "0"}, {999, "999"}, {1000, "1,000"}, {300000, "300,000"}, {1234567, "1,234,567"}, {-1000, "-1,000"},
	}
	for _, tt := range tests {
		if got := groupDigits(tt.in); got != tt.want {
			t.Errorf("groupDigits(%d) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
