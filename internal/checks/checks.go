// Package checks runs the broker's deterministic checks on a worker's
// changes. They are evidence for the PO: they inform the decision to
// promote, and never clear taint by themselves.
//
// Nothing here executes sandbox content in the broker. Content is only
// hashed and compared; secret scans and test reruns happen in fresh,
// offline check containers.
package checks

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lawi22/adim/internal/sandbox"
)

// Status is a check's outcome.
type Status string

// Check outcomes.
const (
	Pass    Status = "pass"
	Fail    Status = "fail"
	Skipped Status = "skipped"
)

// Check names.
const (
	PathPolicy = "path_policy"
	DiffSize   = "diff_size"
	Secrets    = "secrets"
	Tests      = "tests"
)

// Overridable reports whether the PO may promote despite a failure of the
// named check. Path policy guards what can be promoted at all, so it never
// is.
func Overridable(name string) bool {
	return name != PathPolicy
}

// Finding is one thing a check flagged.
type Finding struct {
	Path   string `json:"path,omitempty"`
	Line   int    `json:"line,omitempty"`
	Rule   string `json:"rule"`
	Detail string `json:"detail,omitempty"`
}

// Result is one check's outcome.
type Result struct {
	Name     string    `json:"name"`
	Status   Status    `json:"status"`
	Summary  string    `json:"summary"`
	Findings []Finding `json:"findings,omitempty"`
	// Output is what a check container printed, cleaned for display. It
	// can contain text from the sandbox, so it is tainted.
	Output string `json:"output,omitempty"`
}

// PathInput is what the path policy needs.
type PathInput struct {
	// BaselineWant is the baseline's tree hash when the engagement was
	// created; BaselineGot is its hash now.
	BaselineWant, BaselineGot string
	// Snapshots maps each inputs snapshot to its recorded and current
	// tree hashes.
	Snapshots map[string][2]string
	// Issues lists each worker's paths that may not be promoted.
	Issues map[string][]sandbox.Issue
	// Conflicts are paths changed differently by two workers.
	Conflicts []sandbox.Issue
}

// CheckPaths runs the path policy: only workspaces changed, and every
// change is a plain file or a symlink that stays inside the tree.
func CheckPaths(in PathInput) Result {
	r := Result{Name: PathPolicy}
	if in.BaselineGot != in.BaselineWant {
		r.Findings = append(r.Findings, Finding{Rule: "baseline_changed", Detail: "the read-only baseline no longer matches the exported commit"})
	}
	for _, name := range sortedKeys(in.Snapshots) {
		if h := in.Snapshots[name]; h[0] != h[1] {
			r.Findings = append(r.Findings, Finding{Path: name, Rule: "snapshot_changed", Detail: "an inputs snapshot changed after it was taken"})
		}
	}
	for _, w := range sortedKeys(in.Issues) {
		for _, is := range in.Issues[w] {
			r.Findings = append(r.Findings, Finding{Path: is.Path, Rule: "forbidden_path", Detail: w + ": " + is.Problem})
		}
	}
	for _, c := range in.Conflicts {
		r.Findings = append(r.Findings, Finding{Path: c.Path, Rule: "conflict", Detail: c.Problem})
	}
	if len(r.Findings) > 0 {
		r.Status, r.Summary = Fail, fmt.Sprintf("%d path policy violation(s)", len(r.Findings))
		return r
	}
	r.Status, r.Summary = Pass, "only workspaces changed; every change is promotable"
	return r
}

// SizeLimits bound a promotion.
type SizeLimits struct {
	Files int
	Bytes int64
}

// DefaultSizeLimits are used unless adimd is configured otherwise.
var DefaultSizeLimits = SizeLimits{Files: 200, Bytes: 2 << 20}

// CheckSize checks the merged changes against the size limits.
func CheckSize(changes []sandbox.Sourced, l SizeLimits) Result {
	var n int64
	for _, c := range changes {
		if c.New != nil {
			n += c.New.Size
		}
	}
	r := Result{Name: DiffSize, Summary: fmt.Sprintf("%d file(s) changed, %d bytes added or modified (limits %d files, %d bytes)",
		len(changes), n, l.Files, l.Bytes)}
	r.Status = Pass
	if len(changes) > l.Files {
		r.Status = Fail
		r.Findings = append(r.Findings, Finding{Rule: "too_many_files", Detail: fmt.Sprintf("%d files changed, limit %d", len(changes), l.Files)})
	}
	if n > l.Bytes {
		r.Status = Fail
		r.Findings = append(r.Findings, Finding{Rule: "too_many_bytes", Detail: fmt.Sprintf("%d bytes changed, limit %d", n, l.Bytes)})
	}
	return r
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

// Clean makes text from a check container safe to store and show: valid
// UTF-8 with no control or format characters except newlines and tabs.
func Clean(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}
