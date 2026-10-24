package engagement

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/lawi22/adim/catalog"
	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/runtime"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
	"github.com/lawi22/adim/internal/sandbox"
)

// makeRepo creates a git repo called name under root with one commit.
func makeRepo(t *testing.T, root, name string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Join(repo, "pager"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"go.mod":         "module toy\n\ngo 1.26\n",
		"pager/pager.go": "package pager\n\n// Pages returns the number of pages.\nfunc Pages(n, size int) int { return n / size }\n",
		"README.md":      "toy repo\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"commit", "-q", "-m", "initial"}} {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

func coderManifest(eng, worker string) []byte {
	return fmt.Appendf(nil, `engagement: %s
worker: %s
role: coder
model: claude-sonnet-5-5
read: [baseline]
write: [workspace]
network: [proxy]
ttl_minutes: 90
token_budget: 300000
purpose: Fix the off-by-one in pagination
`, eng, worker)
}

type env struct {
	svc     *Service
	rt      runtime.Runtime
	fake    *runtimetest.Fake
	state   string
	logPath string
	log     *audit.Log
	cfg     Config
}

func newEnv(t *testing.T, rt runtime.Runtime, stateDir string) *env {
	t.Helper()
	return newEnvWith(t, rt, stateDir, nil)
}

// newEnvWith is newEnv with a chance to change the config first.
func newEnvWith(t *testing.T, rt runtime.Runtime, stateDir string, edit func(*Config)) *env {
	t.Helper()
	if stateDir == "" {
		stateDir = t.TempDir()
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	repos := t.TempDir()
	makeRepo(t, repos, "toy")
	cat, err := manifest.LoadCatalog(catalog.DefaultName, catalog.Default)
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(stateDir, "audit.jsonl")
	log, err := audit.Open(logPath, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fake, _ := rt.(*runtimetest.Fake)
	e := &env{rt: rt, fake: fake, state: stateDir, logPath: logPath, log: log}
	e.cfg = Config{
		StateDir: stateDir, Repos: sandbox.Repos{Root: repos}, Catalog: cat, Runtime: rt,
		Audit: log, AuditPath: logPath, UIDMin: 70000, UIDMax: 70009,
		NoChown: os.Geteuid() != 0,
	}
	if edit != nil {
		edit(&e.cfg)
	}
	e.svc, err = New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		e.svc.Shutdown()
		_ = e.log.Close()
		// Invariant 4: every test ends with a verified audit log.
		if _, err := audit.ReadFile(logPath, nil); err != nil {
			t.Errorf("audit verify after test: %v", err)
		}
		// Archives are read-only; without root, t.TempDir cannot remove them.
		_ = filepath.WalkDir(stateDir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	return e
}

// draft creates an engagement on the toy repo with a brief.
func (e *env) draft(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	en, err := e.svc.Create(ctx, "toy", "HEAD")
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := e.svc.SetBrief(ctx, en.ID, "Fix the off-by-one in pagination"); err != nil {
		t.Fatalf("SetBrief() error = %v", err)
	}
	return en.ID
}

// proposed creates an engagement with a proposal of the named coders.
func (e *env) proposed(t *testing.T, workers ...string) (string, string) {
	t.Helper()
	id := e.draft(t)
	var ms [][]byte
	for _, w := range workers {
		ms = append(ms, coderManifest(id, w))
	}
	en, err := e.svc.Propose(context.Background(), id, audit.ActorPO, ms, "one coder is enough")
	if err != nil {
		t.Fatalf("Propose() error = %v", err)
	}
	return id, en.Proposal.Hash
}

// events returns "actor event" for every audit entry of engagement id.
func (e *env) events(t *testing.T, id string) []string {
	t.Helper()
	var out []string
	if _, err := audit.ReadFile(e.logPath, func(en audit.Entry) error {
		if en.Engagement == id {
			out = append(out, en.Actor+" "+en.Event)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *env) stateOf(t *testing.T, id string) State {
	t.Helper()
	en, err := e.svc.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return en.State
}
