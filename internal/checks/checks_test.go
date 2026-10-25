package checks

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lawi22/adim/internal/runtime"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
	"github.com/lawi22/adim/internal/sandbox"
)

func TestCheckPaths(t *testing.T) {
	tests := []struct {
		name  string
		in    PathInput
		rules []string
	}{
		{"clean", PathInput{BaselineWant: "a", BaselineGot: "a", Snapshots: map[string][2]string{"t/in/c": {"x", "x"}}}, nil},
		{"baseline changed", PathInput{BaselineWant: "a", BaselineGot: "b"}, []string{"baseline_changed"}},
		{"snapshot changed", PathInput{Snapshots: map[string][2]string{"t/in/c": {"x", "y"}}}, []string{"snapshot_changed"}},
		{"issues and conflicts", PathInput{
			Issues:    map[string][]sandbox.Issue{"coder-1": {{Path: ".git", Problem: "sandboxes never contain .git"}}},
			Conflicts: []sandbox.Issue{{Path: "a.go", Problem: "changed differently by coder-1, coder-2"}},
		}, []string{"forbidden_path", "conflict"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := CheckPaths(tt.in)
			var rules []string
			for _, f := range r.Findings {
				rules = append(rules, f.Rule)
			}
			if !slices.Equal(rules, tt.rules) {
				t.Errorf("rules = %v, want %v", rules, tt.rules)
			}
			if want := map[bool]Status{true: Pass, false: Fail}[len(tt.rules) == 0]; r.Status != want {
				t.Errorf("status = %s, want %s", r.Status, want)
			}
		})
	}
	if Overridable(PathPolicy) || !Overridable(Secrets) || !Overridable(DiffSize) || !Overridable("tests-2") {
		t.Error("only the path policy is not overridable")
	}
}

func TestCheckSize(t *testing.T) {
	change := func(n int64) sandbox.Sourced {
		return sandbox.Sourced{Change: sandbox.Change{Path: "f", Status: sandbox.Added, New: &sandbox.Entry{Size: n}}}
	}
	l := SizeLimits{Files: 2, Bytes: 100}
	tests := []struct {
		name    string
		changes []sandbox.Sourced
		want    Status
	}{
		{"within", []sandbox.Sourced{change(50), change(50)}, Pass},
		{"too many files", []sandbox.Sourced{change(1), change(1), change(1)}, Fail},
		{"too many bytes", []sandbox.Sourced{change(101)}, Fail},
		{"deletions count as files only", []sandbox.Sourced{{Change: sandbox.Change{Status: sandbox.Deleted}}}, Pass},
	}
	for _, tt := range tests {
		if got := CheckSize(tt.changes, l).Status; got != tt.want {
			t.Errorf("%s: status %s, want %s", tt.name, got, tt.want)
		}
	}
}

// changes builds a workspace with the given files and diffs it against an
// empty baseline.
func changes(t *testing.T, files map[string]string) []sandbox.Sourced {
	t.Helper()
	ws := t.TempDir()
	for name, body := range files {
		p := filepath.Join(ws, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	base, err := sandbox.Scan(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	wt, err := sandbox.Scan(ws)
	if err != nil {
		t.Fatal(err)
	}
	merged, _ := sandbox.Merge(map[string]*sandbox.TreeDiff{"coder-1": sandbox.Diff(base, wt)}, map[string]string{"coder-1": ws})
	return merged
}

func runner(t *testing.T) (*Runner, *runtimetest.Fake) {
	t.Helper()
	rt := runtimetest.New()
	return &Runner{Runtime: rt, Engagement: "eng-0001", Limits: runtime.DefaultLimits, Layout: sandbox.Layout{Root: t.TempDir()}}, rt
}

func TestScanSecrets(t *testing.T) {
	r, rt := runner(t)
	scanRel := "sandboxes/eng-0001/review/1/scan"
	pre, err := r.PrepareScan(scanRel, changes(t, map[string]string{
		"pkg/a.go": "package pkg\n", "sub/.gitleaksignore": "pkg/a.go:generic-api-key:1\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(pre) != 1 || pre[0].Rule != "scanner_config" || pre[0].Path != "sub/.gitleaksignore" {
		t.Fatalf("pre-findings = %+v", pre)
	}
	files := r.Layout.Abs(scanRel + "/files")
	if _, err := os.Stat(filepath.Join(files, "sub/.gitleaksignore")); err == nil {
		t.Error("a scanner config file kept its name in the scan copy")
	}
	if _, err := os.Stat(filepath.Join(files, "sub/.gitleaksignore.adim-scan")); err != nil {
		t.Error("the renamed scanner config is not scanned")
	}

	rt.CheckFunc = func(runtime.CheckSpec) (*runtime.CheckResult, error) {
		return &runtime.CheckResult{Output: []byte(`noise before the report
[{"RuleID":"generic-api-key","File":"/check/files/pkg/a.go","StartLine":3,"Secret":"REDACTED","Match":"key = REDACTED"}]`)}, nil
	}
	res, err := r.ScanSecrets(context.Background(), DefaultGitleaksImage, scanRel, pre)
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != Fail || len(res.Findings) != 2 || res.Findings[1] != (Finding{Path: "pkg/a.go", Line: 3, Rule: "generic-api-key"}) {
		t.Errorf("result = %+v", res)
	}
	spec := rt.Checks()[0]
	for _, flag := range []string{"--redact", "--ignore-gitleaks-allow", "--config", "--gitleaks-ignore-path"} {
		if !slices.Contains(spec.Cmd, flag) {
			t.Errorf("gitleaks runs without %s: %v", flag, spec.Cmd)
		}
	}
	for _, m := range spec.Mounts {
		if !m.ReadOnly {
			t.Errorf("mount %s is writable", m.Target)
		}
	}

	for _, tt := range []struct {
		name string
		res  runtime.CheckResult
		want Status
	}{
		{"clean", runtime.CheckResult{Output: []byte("[]")}, Pass},
		{"timeout", runtime.CheckResult{TimedOut: true}, Fail},
		{"no report", runtime.CheckResult{Output: []byte("panic")}, Fail},
		{"scanner error", runtime.CheckResult{ExitCode: 2, Output: []byte("[]")}, Fail},
		{"truncated", runtime.CheckResult{Truncated: true, Output: []byte("[]")}, Fail},
	} {
		rt.CheckFunc = func(runtime.CheckSpec) (*runtime.CheckResult, error) { res := tt.res; return &res, nil }
		got, err := r.ScanSecrets(context.Background(), DefaultGitleaksImage, scanRel, nil)
		if err != nil || got.Status != tt.want {
			t.Errorf("%s: status %s (%v), want %s", tt.name, got.Status, err, tt.want)
		}
	}
}

func TestRunTests(t *testing.T) {
	r, rt := runner(t)
	for _, tt := range []struct {
		name string
		res  runtime.CheckResult
		want Status
	}{
		{"pass", runtime.CheckResult{Output: []byte("ok  example.com/toy/pager\n")}, Pass},
		{"fail", runtime.CheckResult{ExitCode: 1, Output: []byte("--- FAIL: TestPages\x1b[31m\n")}, Fail},
		{"timeout", runtime.CheckResult{TimedOut: true}, Fail},
	} {
		rt.CheckFunc = func(runtime.CheckSpec) (*runtime.CheckResult, error) { res := tt.res; return &res, nil }
		got, err := r.RunTests(context.Background(), "tests", "adim/agent-go:dev", []string{"go", "test", "./..."}, "sandboxes/eng-0001/review/1/candidate")
		if err != nil || got.Status != tt.want {
			t.Errorf("%s: %+v (%v), want %s", tt.name, got, err, tt.want)
		}
		if strings.ContainsRune(got.Output, 0x1b) {
			t.Errorf("%s: output keeps escape sequences", tt.name)
		}
	}
	spec := rt.Checks()[0]
	if spec.WorkDir != "/check/repo" || len(spec.Mounts) != 1 || !spec.Mounts[0].ReadOnly {
		t.Errorf("spec = %+v", spec)
	}
}

func TestClean(t *testing.T) {
	if got := Clean("a\tb\nc\x1b[2J\u202e\xff"); got != "a\tb\nc[2J\uFFFD" {
		t.Errorf("Clean = %q", got)
	}
}

// TestGitleaksPinned: `make images` pulls exactly the scanner the broker
// runs.
func TestGitleaksPinned(t *testing.T) {
	b, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "GITLEAKS_IMAGE := "+DefaultGitleaksImage+"\n") {
		t.Errorf("the Makefile does not pin %s", DefaultGitleaksImage)
	}
	if !strings.Contains(DefaultGitleaksImage, ":v") {
		t.Errorf("%s is not pinned to a version", DefaultGitleaksImage)
	}
}
