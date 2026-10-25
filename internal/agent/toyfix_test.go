package agent

import (
	"context"
	"io/fs"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"

	"github.com/lawi22/adim/internal/proxy"
	"github.com/lawi22/adim/internal/proxyapi"
)

// broker grants every call and records what the proxy reports.
type broker struct {
	mu      sync.Mutex
	denials []proxyapi.Denial
	calls   []proxyapi.RecordRequest
	policy  []string
}

func (b *broker) Authorize(_ context.Context, req proxyapi.AuthorizeRequest) (*proxyapi.Grant, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.denials = append(b.denials, req.Denials...)
	if req.PolicyError != "" {
		b.policy = append(b.policy, req.PolicyError)
		return nil, &proxyapi.APIError{Status: 403, Message: req.PolicyError}
	}
	return &proxyapi.Grant{Engagement: "eng-0001", Worker: "coder-1", Model: req.Model, Remaining: 300000}, nil
}

func (b *broker) Record(_ context.Context, req proxyapi.RecordRequest) (*proxyapi.RecordResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, req)
	return &proxyapi.RecordResult{}, nil
}

// copyTree copies the toy repo, as the broker's baseline export would.
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestScriptedToyFix is the scripted-model version of M5's done-when: the
// real agent, the real SDK and the real proxy replay a coder fixing the
// seeded bug in examples/toy-repo. A check the coder never saw then runs
// against its workspace.
func TestScriptedToyFix(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed")
	}
	root := t.TempDir()
	ws, base := filepath.Join(root, "workspace"), filepath.Join(root, "baseline")
	copyTree(t, "../../examples/toy-repo", base)
	copyTree(t, "../../examples/toy-repo", ws)

	up, err := proxy.NewScripted("../../examples/scripts/toy-fix")
	if err != nil {
		t.Fatal(err)
	}
	b := &broker{}
	px := httptest.NewServer(proxy.NewServer(b, up, nil).Handler())
	defer px.Close()
	client := anthropic.NewClient(option.WithBaseURL(px.URL), option.WithAPIKey("adim_toyfix"), option.WithMaxRetries(0))

	tools := &Tools{
		Mounts: []Mount{{Path: "/workspace", Dir: ws, Writable: true}, {Path: "/baseline", Dir: base}},
		Env:    append(os.Environ(), "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local"),
	}
	task := Task{Engagement: "eng-0001", Worker: "coder-1", Role: "coder", Model: "claude-sonnet-5-5",
		Brief: "Users lose the last page of results.", Purpose: "Fix the off-by-one in pagination and add a regression test"}
	out, err := Run(context.Background(), &client.Messages, tools, task, Config{})
	if err != nil {
		t.Fatalf("Run() error = %v, outcome %+v", err, out)
	}
	if !strings.Contains(out.Summary, "rounds up") || out.Turns != 9 || out.Denials != 1 {
		t.Errorf("outcome = %+v", out)
	}

	// The proxy accepted every SDK request, reported the one denial, and
	// recorded every call.
	if len(b.policy) != 0 {
		t.Errorf("the proxy refused SDK requests: %v", b.policy)
	}
	if len(b.denials) != 1 || b.denials[0].Tool != "write_file" || b.denials[0].Resource != "/baseline/pager/pager.go" ||
		!strings.Contains(b.denials[0].Reason, "read-only") {
		t.Errorf("denials = %+v", b.denials)
	}
	if len(b.calls) != 9 {
		t.Errorf("recorded %d calls, want 9", len(b.calls))
	}

	// The baseline is untouched; the workspace has the fix and a test.
	orig, _ := os.ReadFile("../../examples/toy-repo/pager/pager.go")
	if got, _ := os.ReadFile(filepath.Join(base, "pager/pager.go")); string(got) != string(orig) {
		t.Error("baseline changed")
	}
	if _, err := os.Stat(filepath.Join(ws, "pager/pager_regression_test.go")); err != nil {
		t.Error("no regression test in the workspace")
	}
	check, err := os.ReadFile("../../examples/testdata/toy-check/pager_check_test.go")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pager/pager_check_test.go"), check, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(gobin, "test", "./...")
	cmd.Dir = ws
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod")
	if outb, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("hidden check fails on the workspace: %v\n%s", err, outb)
	}
}
