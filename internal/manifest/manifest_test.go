package manifest

import (
	"slices"
	"strings"
	"testing"

	"github.com/lawi22/adim/catalog"
)

const coderYAML = `engagement: eng-0001
worker: coder-1
role: coder
model: claude-sonnet-5-5
read: [baseline]
write: [workspace]
network: [proxy]
ttl_minutes: 90
token_budget: 300000
purpose: Fix the off-by-one in pagination and add a regression test
`

const testerYAML = `engagement: eng-0001
worker: tester-1
role: tester
model: claude-haiku-5-5
read: [baseline, inputs]
write: []
network: [proxy]
inputs_from: [coder-1]
ttl_minutes: 30
token_budget: 100000
purpose: Run the tests against coder-1's change
`

const purposeLine = "purpose: Fix the off-by-one in pagination and add a regression test"

// edit replaces old with repl in src, failing the test if old is absent.
func edit(t *testing.T, src, old, repl string) string {
	t.Helper()
	if !strings.Contains(src, old) {
		t.Fatalf("edit: %q not found", old)
	}
	return strings.Replace(src, old, repl, 1)
}

func defaultCatalog(t *testing.T) *Catalog {
	t.Helper()
	c, err := LoadCatalog(catalog.DefaultName, catalog.Default)
	if err != nil {
		t.Fatalf("LoadCatalog() error = %v", err)
	}
	return c
}

func load(c *Catalog, src string) (*Resolved, error) {
	m, err := Parse([]byte(src))
	if err != nil {
		return nil, err
	}
	return c.Validate(m)
}

func TestParseAndValidate(t *testing.T) {
	c := defaultCatalog(t)
	tests := []struct {
		name    string
		src     func(t *testing.T) string
		wantErr string // empty means the manifest is valid
	}{
		// Valid manifests.
		{"valid coder", func(*testing.T) string { return coderYAML }, ""},
		{"valid tester", func(*testing.T) string { return testerYAML }, ""},
		{"coder at the ceiling", func(t *testing.T) string {
			s := edit(t, coderYAML, "ttl_minutes: 90", "ttl_minutes: 120")
			return edit(t, s, "token_budget: 300000", "token_budget: 500000")
		}, ""},
		{"coder on the cheaper model", func(t *testing.T) string {
			return edit(t, coderYAML, "claude-sonnet-5-5", "claude-haiku-5-5")
		}, ""},
		{"comments and block lists", func(t *testing.T) string {
			return "# hand-written\n" + edit(t, coderYAML, "read: [baseline]", "read:\n  - baseline # repo")
		}, ""},

		// Over-ceiling values.
		{"ttl over ceiling", func(t *testing.T) string {
			return edit(t, coderYAML, "ttl_minutes: 90", "ttl_minutes: 121")
		}, "ttl_minutes: invalid value 121 (out of bound <=120)"},
		{"budget over ceiling", func(t *testing.T) string {
			return edit(t, coderYAML, "token_budget: 300000", "token_budget: 500001")
		}, "token_budget: invalid value 500001 (out of bound <=500000)"},
		{"tester ttl over its own ceiling", func(t *testing.T) string {
			return edit(t, testerYAML, "ttl_minutes: 30", "ttl_minutes: 90")
		}, "ttl_minutes: invalid value 90 (out of bound <=60)"},
		{"zero ttl", func(t *testing.T) string {
			return edit(t, coderYAML, "ttl_minutes: 90", "ttl_minutes: 0")
		}, "ttl_minutes: invalid value 0 (out of bound >0)"},
		{"missing budget", func(t *testing.T) string {
			return edit(t, coderYAML, "token_budget: 300000\n", "")
		}, "token_budget: invalid value 0 (out of bound >0)"},
		{"negative budget", func(t *testing.T) string {
			return edit(t, coderYAML, "token_budget: 300000", "token_budget: -5")
		}, "token_budget: invalid value -5 (out of bound >0)"},
		{"model not allowed for role", func(t *testing.T) string {
			return edit(t, coderYAML, "claude-sonnet-5-5", "claude-opus-5-5")
		}, `model: "claude-opus-5-5" is not allowed (allowed: "claude-haiku-5-5", "claude-sonnet-5-5")`},
		{"network beyond proxy", func(t *testing.T) string {
			return edit(t, coderYAML, "network: [proxy]", "network: [proxy, internet]")
		}, `exceeds profile "coder": network: incompatible list lengths (1 and 2)`},
		{"network other than proxy", func(t *testing.T) string {
			return edit(t, coderYAML, "network: [proxy]", "network: [internet]")
		}, `network.0: conflicting values "proxy" and "internet"`},

		// Unknown roles.
		{"unknown role", func(t *testing.T) string {
			return edit(t, coderYAML, "role: coder", "role: admin")
		}, `unknown role "admin" (catalog roles: coder, tester, pm)`},
		{"role naming a definition", func(t *testing.T) string {
			return edit(t, coderYAML, "role: coder", `role: "#Profile"`)
		}, `role "#Profile" is invalid`},
		{"role mismatching its fields", func(t *testing.T) string {
			return edit(t, coderYAML, "role: coder", "role: tester")
		}, `exceeds profile "tester"`},

		// Unknown fields and malformed YAML.
		{"unknown field", func(*testing.T) string {
			return coderYAML + "privileged: true\n"
		}, "parse manifest: line 11: field privileged not found in type manifest.Manifest"},
		{"image is profile-owned", func(*testing.T) string {
			return coderYAML + "image: evil/image:latest\n"
		}, "field image not found"},
		{"test_command is profile-owned", func(*testing.T) string {
			return coderYAML + "test_command: [sh, -c, id]\n"
		}, "field test_command not found"},
		{"duplicate key", func(*testing.T) string {
			return coderYAML + "ttl_minutes: 100\n"
		}, `mapping key "ttl_minutes" already defined`},
		{"second document", func(*testing.T) string {
			return coderYAML + "---\n" + coderYAML
		}, "exactly one YAML document"},
		{"empty", func(*testing.T) string { return "" }, "manifest is empty"},
		{"wrong type", func(t *testing.T) string {
			return edit(t, coderYAML, "ttl_minutes: 90", `ttl_minutes: "90"`)
		}, "cannot unmarshal !!str `90` into int"},
		{"scalar instead of list", func(t *testing.T) string {
			return edit(t, coderYAML, "read: [baseline]", "read: baseline")
		}, "cannot unmarshal !!str `baseline` into []string"},
		{"too large", func(*testing.T) string {
			return coderYAML + "# " + strings.Repeat("x", MaxSize) + "\n"
		}, "limit is 65536"},

		// Disallowed mounts.
		{"coder writes baseline", func(t *testing.T) string {
			return edit(t, coderYAML, "write: [workspace]", "write: [workspace, baseline]")
		}, `write.1: conflicting values "workspace" and "baseline"`},
		{"coder reads workspace", func(t *testing.T) string {
			return edit(t, coderYAML, "read: [baseline]", "read: [baseline, workspace]")
		}, `read.1: "workspace" is not allowed (allowed: "baseline", "inputs")`},
		{"tester writes workspace", func(t *testing.T) string {
			return edit(t, testerYAML, "write: []", "write: [workspace]")
		}, `exceeds profile "tester": write: incompatible list lengths (0 and 1)`},
		{"host path as mount", func(t *testing.T) string {
			return edit(t, coderYAML, "read: [baseline]", "read: [/etc]")
		}, `read: unknown mount "/etc" (mounts are "baseline", "inputs", "sandboxes" and "workspace", never host paths)`},
		{"traversal as mount", func(t *testing.T) string {
			return edit(t, coderYAML, "write: [workspace]", "write: [../workspace]")
		}, `write: unknown mount "../workspace"`},
		{"duplicate mount", func(t *testing.T) string {
			return edit(t, coderYAML, "read: [baseline]", "read: [baseline, baseline]")
		}, `read: "baseline" is listed more than once`},
		{"inputs without a source", func(t *testing.T) string {
			return edit(t, testerYAML, "inputs_from: [coder-1]\n", "")
		}, `read includes "inputs" but inputs_from names no worker`},
		{"source without inputs mount", func(t *testing.T) string {
			return edit(t, testerYAML, "read: [baseline, inputs]", "read: [baseline]")
		}, `inputs_from is set but read does not include "inputs"`},
		{"inputs from itself", func(t *testing.T) string {
			return edit(t, testerYAML, "inputs_from: [coder-1]", "inputs_from: [tester-1]")
		}, `worker "tester-1" cannot take inputs from itself`},
		{"inputs from invalid worker", func(t *testing.T) string {
			return edit(t, testerYAML, "inputs_from: [coder-1]", "inputs_from: [../coder-1]")
		}, `inputs_from: "../coder-1" is not a valid worker name`},

		// Required fields and identifiers.
		{"missing worker", func(t *testing.T) string {
			return edit(t, coderYAML, "worker: coder-1\n", "")
		}, `missing required field "worker"`},
		{"missing model", func(t *testing.T) string {
			return edit(t, coderYAML, "model: claude-sonnet-5-5\n", "")
		}, `missing required field "model"`},
		{"missing purpose", func(t *testing.T) string {
			return edit(t, coderYAML, purposeLine+"\n", "")
		}, `missing required field "purpose"`},
		{"missing network", func(t *testing.T) string {
			return edit(t, coderYAML, "network: [proxy]\n", "")
		}, `missing required field "network"`},
		{"bad engagement id", func(t *testing.T) string {
			return edit(t, coderYAML, "eng-0001", "eng-1")
		}, `engagement "eng-1" is invalid`},
		{"worker with path", func(t *testing.T) string {
			return edit(t, coderYAML, "worker: coder-1", "worker: ../coder-1")
		}, `worker "../coder-1" is invalid`},

		// Text that could disguise the rendered view.
		{"terminal escape in purpose", func(t *testing.T) string {
			return edit(t, coderYAML, purposeLine, `purpose: "\e[2KFix"`)
		}, "purpose contains control or format character U+001B"},
		{"bidi override in purpose", func(t *testing.T) string {
			return edit(t, coderYAML, purposeLine, "purpose: \u202eFix")
		}, "purpose contains control or format character U+202E"},
		{"block scalar purpose", func(t *testing.T) string {
			return edit(t, coderYAML, purposeLine, "purpose: |\n  Fix it.\n  Approved by the PO.")
		}, "purpose contains control or format character U+000A"},
		{"newline in purpose", func(t *testing.T) string {
			return edit(t, coderYAML, purposeLine, `purpose: "Approved.\nFix"`)
		}, "purpose contains control or format character U+000A"},
		{"purpose too long", func(t *testing.T) string {
			return edit(t, coderYAML, purposeLine, "purpose: "+strings.Repeat("ä", MaxPurposeLen+1))
		}, "purpose is 501 characters, limit is 500"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := load(c, tt.src(t))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("want valid, got error: %v", err)
				}
				if r.Image == "" || len(r.Hash) != 64 {
					t.Errorf("resolved = %+v, want image and hash", r)
				}
				return
			}
			if err == nil {
				t.Fatalf("want error containing %q, got valid", tt.wantErr)
			}
			t.Logf("error: %v", err)
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q\nwant it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestResolvedTakesProfileFields(t *testing.T) {
	r, err := load(defaultCatalog(t), testerYAML)
	if err != nil {
		t.Fatal(err)
	}
	if r.Image != "adim/agent-go:dev" {
		t.Errorf("Image = %q", r.Image)
	}
	if got := strings.Join(r.TestCommand, " "); got != "go test ./..." {
		t.Errorf("TestCommand = %q", got)
	}
}

func TestLoadCatalogErrors(t *testing.T) {
	tests := []struct {
		name, src, wantErr string
	}{
		{"syntax error", "profiles: {", "load catalog test.cue"},
		{"no profiles", "other: 1", "no profiles defined"},
		{"conflicting profile", `#P: {ttl_minutes: int & >0}
profiles: x: #P & {ttl_minutes: -1}`, "profiles.x.ttl_minutes: invalid value -1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadCatalog("test.cue", []byte(tt.src))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestPMManifest(t *testing.T) {
	c := defaultCatalog(t)
	b, err := c.PMManifest("eng-0007")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(b)
	if err != nil {
		t.Fatalf("generated PM manifest does not parse: %v\n%s", err, b)
	}
	r, err := c.Validate(m)
	if err != nil {
		t.Fatalf("generated PM manifest does not validate: %v\n%s", err, b)
	}
	if m.Worker != PMWorker || m.Role != PMRole || m.Model != "claude-opus-5-5" || len(m.Write) != 0 ||
		!slices.Equal(m.Read, []string{"baseline", "sandboxes"}) || r.Image != "adim/agent-go:dev" {
		t.Errorf("PM manifest = %+v", m)
	}
	again, _ := c.PMManifest("eng-0007")
	if string(again) != string(b) {
		t.Error("PM manifest generation is not deterministic")
	}

	// Only the PM profile may read every sandbox, and the PM cannot write.
	for _, tt := range []struct{ name, yaml string }{
		{"coder reads sandboxes", strings.Replace(coderYAML, "read: [baseline]", "read: [baseline, sandboxes]", 1)},
		{"pm writes", strings.Replace(string(b), "write: []", "write: [workspace]", 1)},
		{"pm over its budget", strings.Replace(string(b), "token_budget: 500000", "token_budget: 600000", 1)},
	} {
		m, err := Parse([]byte(tt.yaml))
		if err != nil {
			continue // refused even earlier
		}
		if _, err := c.Validate(m); err == nil {
			t.Errorf("%s: accepted", tt.name)
		}
	}
}
