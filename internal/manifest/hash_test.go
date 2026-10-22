package manifest

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func mustParse(t *testing.T, src string) *Manifest {
	t.Helper()
	m, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	return m
}

func mustHash(t *testing.T, src string) string {
	t.Helper()
	h, err := mustParse(t, src).Hash()
	if err != nil {
		t.Fatalf("Hash() error = %v", err)
	}
	return h
}

func TestCanonical(t *testing.T) {
	const want = `{"engagement":"eng-0001","inputs_from":[],"model":"claude-sonnet-5-5",` +
		`"network":["proxy"],"purpose":"Fix the off-by-one in pagination and add a regression test",` +
		`"read":["baseline"],"role":"coder","token_budget":300000,"ttl_minutes":90,` +
		`"worker":"coder-1","write":["workspace"]}`
	got, err := mustParse(t, coderYAML).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("Canonical() =\n%s\nwant\n%s", got, want)
	}
	sum := sha256.Sum256([]byte(want))
	if h := mustHash(t, coderYAML); h != hex.EncodeToString(sum[:]) {
		t.Errorf("Hash() = %s, want SHA-256 of the canonical form", h)
	}
}

func TestHashIgnoresFormatting(t *testing.T) {
	base := mustHash(t, coderYAML)
	tests := []struct {
		name string
		src  string
	}{
		{"comments and blank lines", "# comment\n\n" + coderYAML + "\n# trailing\n"},
		{"block lists", edit(t, edit(t, coderYAML, "read: [baseline]", "read:\n  - baseline"), "network: [proxy]", "network:\n- proxy")},
		{"reordered keys", "purpose: Fix the off-by-one in pagination and add a regression test\n" + edit(t, coderYAML, purposeLine+"\n", "")},
		{"quoted strings", edit(t, coderYAML, "worker: coder-1", `worker: "coder-1"`)},
		{"explicit empty inputs_from", coderYAML + "inputs_from: []\n"},
		{"document marker", "---\n" + coderYAML},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if h := mustHash(t, tt.src); h != base {
				t.Errorf("hash changed: %s != %s", h, base)
			}
		})
	}
}

func TestHashChangesWithEveryField(t *testing.T) {
	base := mustHash(t, coderYAML)
	edits := []struct{ old, new string }{
		{"eng-0001", "eng-0002"},
		{"worker: coder-1", "worker: coder-2"},
		{"model: claude-sonnet-5-5", "model: claude-haiku-5-5"},
		{"read: [baseline]", "read: []"},
		{"write: [workspace]", "write: []"},
		{"ttl_minutes: 90", "ttl_minutes: 91"},
		{"token_budget: 300000", "token_budget: 300001"},
		{"regression test", "regression test."},
	}
	for _, e := range edits {
		t.Run(e.new, func(t *testing.T) {
			if h := mustHash(t, edit(t, coderYAML, e.old, e.new)); h == base {
				t.Errorf("hash did not change after %q -> %q", e.old, e.new)
			}
		})
	}
	t.Run("inputs_from", func(t *testing.T) {
		a := mustHash(t, testerYAML)
		if b := mustHash(t, edit(t, testerYAML, "[coder-1]", "[coder-2]")); a == b {
			t.Error("hash did not change with inputs_from")
		}
	})
	t.Run("role", func(t *testing.T) {
		if h := mustHash(t, edit(t, coderYAML, "role: coder", "role: tester")); h == base {
			t.Error("hash did not change with role")
		}
	})
	t.Run("list order", func(t *testing.T) {
		a := mustHash(t, testerYAML)
		if b := mustHash(t, edit(t, testerYAML, "[baseline, inputs]", "[inputs, baseline]")); a == b {
			t.Error("hash did not change with list order")
		}
	})
}
