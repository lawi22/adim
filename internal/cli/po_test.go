package cli

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lawi22/adim/catalog"
	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/engagement"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/poapi"
	"github.com/lawi22/adim/internal/runtime"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
	"github.com/lawi22/adim/internal/sandbox"
)

type harness struct {
	t     *testing.T
	env   map[string]string
	fake  *runtimetest.Fake
	svc   *engagement.Service
	state string
	repos string
}

// newHarness starts an in-process adimd with a fake runtime and runs
// `adim init` against it.
func newHarness(t *testing.T) *harness {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	state, repos := t.TempDir(), t.TempDir()
	repo := filepath.Join(repos, "toy")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "."}, {"commit", "-q", "-m", "x"}} {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git: %v %s", err, out)
		}
	}
	cat, err := manifest.LoadCatalog(catalog.DefaultName, catalog.Default)
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(state, "audit.jsonl")
	alog, err := audit.Open(logPath, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	fake := runtimetest.New()
	// A clean secret scan and passing tests.
	fake.CheckFunc = func(c runtime.CheckSpec) (*runtime.CheckResult, error) {
		if c.Name == "secrets" {
			return &runtime.CheckResult{Output: []byte("[]")}, nil
		}
		return &runtime.CheckResult{Output: []byte("ok\n")}, nil
	}
	svc, err := engagement.New(engagement.Config{
		StateDir: state, Repos: sandbox.Repos{Root: repos}, Catalog: cat, Runtime: fake,
		Audit: alog, AuditPath: logPath, UIDMin: 70000, UIDMax: 70099, NoChown: os.Geteuid() != 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, env: map[string]string{"ADIM_HOME": t.TempDir()}, fake: fake, svc: svc, state: state, repos: repos}
	if code, out, errOut := h.run("", "init"); code != 0 {
		t.Fatalf("init: %d %s %s", code, out, errOut)
	}
	hash, err := os.ReadFile(filepath.Join(h.env["ADIM_HOME"], "po_token.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	api, err := poapi.NewServer(svc, string(hash), logPath, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.Handler())
	h.env["ADIM_ADDR"] = srv.URL
	t.Cleanup(func() {
		srv.Close()
		svc.Shutdown()
		_ = alog.Close()
		_ = filepath.WalkDir(state, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	return h
}

func (h *harness) run(stdin string, args ...string) (int, string, string) {
	var out, errOut strings.Builder
	code := RunIO(args, IO{In: strings.NewReader(stdin), Out: &out, Err: &errOut, Getenv: func(k string) string { return h.env[k] }})
	return code, out.String(), errOut.String()
}

func (h *harness) must(stdin string, args ...string) string {
	h.t.Helper()
	code, out, errOut := h.run(stdin, args...)
	if code != 0 {
		h.t.Fatalf("adim %s: exit %d\n%s%s", strings.Join(args, " "), code, out, errOut)
	}
	return out
}

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const coderYAML = `engagement: eng-0001
worker: coder-1
role: coder
model: claude-sonnet-5-5
read: [baseline]
write: [workspace]
network: [proxy]
ttl_minutes: 90
token_budget: 300000
purpose: Fix the off-by-one in pagination
`

func TestPOFlow(t *testing.T) {
	h := newHarness(t)
	contains := func(out, want string) {
		t.Helper()
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}

	contains(h.must("", "engagement", "new", "-repo", "toy"), "eng-0001 created on toy at ")
	contains(h.must("", "brief", "eng-0001", "Fix", "the", "off-by-one"), "brief set on eng-0001")
	m := writeFile(t, "coder-1.yaml", coderYAML)
	contains(h.must("", "propose", "eng-0001", m, "-rationale", "one coder"), "proposal #1 submitted on eng-0001: coder-1")

	// Anything but "yes" leaves the proposal unapproved.
	code, out, errOut := h.run("y\n", "approve", "eng-0001")
	if code != 1 || !strings.Contains(errOut, "not approved") {
		t.Errorf("approve with 'y': %d %s", code, errOut)
	}
	contains(out, "Blast radius for eng-0001/coder-1")
	contains(out, "Rationale (written by the proposer; it grants nothing):\n  one coder")
	contains(out, "Proposal SHA-256: ")
	if len(h.fake.Created()) != 0 {
		t.Fatal("containers created without approval")
	}

	contains(h.must("yes\n", "approve", "eng-0001"), "approved; eng-0001 is running with 1 worker(s)")
	show := h.must("", "engagement", "show", "eng-0001")
	contains(show, "State:")
	contains(show, "running")
	contains(show, "coder-1  coder  70000  running")
	contains(h.must("", "engagement", "list"), "eng-0001    running")

	contains(h.must("", "suspend", "eng-0001", "coder-1"), "eng-0001/coder-1 is suspended")
	contains(h.must("", "terminate", "eng-0001", "coder-1"), "eng-0001/coder-1 is terminated; eng-0001 is in_review")
	h.reviewed("eng-0001")
	contains(h.must("", "close", "eng-0001"), "eng-0001 closed; sandboxes archived read-only until ")

	// Ten lifecycle entries and the four check results.
	contains(h.must("", "audit", "verify"), "audit log OK: 14 entries")
	auditOut := h.must("", "audit", "show", "-worker", "coder-1")
	for _, ev := range []string{"proposal.submitted", "manifest.approved", "worker.provisioned", "worker.suspended", "worker.terminated"} {
		contains(auditOut, ev)
	}
}

func TestPOErrors(t *testing.T) {
	h := newHarness(t)
	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{"unknown engagement", []string{"engagement", "show", "eng-0042"}, 1, "eng-0042: not found"},
		{"bad repo", []string{"engagement", "new", "-repo", "../etc"}, 1, "invalid"},
		{"missing repo flag", []string{"engagement", "new"}, 2, "usage:"},
		{"approve nothing", []string{"approve", "eng-0001", "-yes"}, 1, "not found"},
		{"deny without reason", []string{"deny", "eng-0001"}, 2, "usage:"},
		{"brief text and file", []string{"brief", "eng-0001", "x", "-f", "y"}, 2, "usage:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, errOut := h.run("", tt.args...)
			if code != tt.wantCode || !strings.Contains(errOut, tt.wantErr) {
				t.Errorf("exit %d, stderr %q; want %d and %q", code, errOut, tt.wantCode, tt.wantErr)
			}
		})
	}
}

func TestApproveRefusesChangedProposal(t *testing.T) {
	h := newHarness(t)
	h.must("", "engagement", "new", "-repo", "toy")
	h.must("", "brief", "eng-0001", "x")
	h.must("", "propose", "eng-0001", writeFile(t, "c.yaml", coderYAML))
	// Deny and re-propose a different manifest between viewing and approving:
	// the CLI must approve only the hash it showed, so a stale approval fails.
	c, err := newClient(IO{Getenv: func(k string) string { return h.env[k] }})
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.Proposal(t.Context(), "eng-0001")
	if err != nil {
		t.Fatal(err)
	}
	h.must("", "deny", "eng-0001", "-reason", "use haiku")
	h.must("", "propose", "eng-0001", writeFile(t, "c.yaml", strings.Replace(coderYAML, "claude-sonnet-5-5", "claude-haiku-5-5", 1)))
	if _, err := c.Approve(t.Context(), "eng-0001", v.Hash); err == nil || !strings.Contains(err.Error(), "review it again") {
		t.Errorf("stale approval error = %v", err)
	}
	if len(h.fake.Created()) != 0 {
		t.Error("containers created from a stale approval")
	}
}

func TestInitAndToken(t *testing.T) {
	env := emptyEnv(t)
	rio := func() (IO, *strings.Builder) {
		var out strings.Builder
		return IO{In: strings.NewReader(""), Out: &out, Err: &out, Getenv: env}, &out
	}
	r, out := rio()
	if code := RunIO([]string{"init"}, r); code != 0 {
		t.Fatalf("init: %s", out)
	}
	tokenPath := filepath.Join(env("ADIM_HOME"), "token")
	fi, err := os.Stat(tokenPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("token mode = %v, %v", fi, err)
	}
	token, err := readToken(IO{Getenv: env})
	if err != nil || len(token) != 64 {
		t.Errorf("readToken() = %q, %v", token, err)
	}
	hash, _ := os.ReadFile(filepath.Join(env("ADIM_HOME"), "po_token.sha256"))
	if strings.TrimSpace(string(hash)) != poapi.HashToken(token) {
		t.Error("hash file does not match the token")
	}
	r, out = rio()
	if code := RunIO([]string{"init"}, r); code != 1 || !strings.Contains(out.String(), "already exists") {
		t.Errorf("second init: %d %s", code, out)
	}
	if err := os.Chmod(tokenPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readToken(IO{Getenv: env}); err == nil || !strings.Contains(err.Error(), "must not be readable by others") {
		t.Errorf("readToken() with mode 644 error = %v", err)
	}
	r, out = rio()
	if code := RunIO([]string{"init", "-force"}, r); code != 0 {
		t.Errorf("init -force: %s", out)
	}
	if fi, _ := os.Stat(tokenPath); fi.Mode().Perm() != 0o600 {
		t.Errorf("token mode after -force = %v", fi.Mode().Perm())
	}
}

// reviewed waits until the checks of an engagement have finished.
func (h *harness) reviewed(id string) {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		e, err := h.svc.Get(id)
		if err == nil && e.Review != nil && e.Review.State != engagement.ReviewChecking {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("checks of %s did not finish", id)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// exit makes a worker's container exit and waits for the broker to see it.
func (h *harness) exit(id, worker string) {
	h.t.Helper()
	e, err := h.svc.Get(id)
	if err != nil {
		h.t.Fatal(err)
	}
	cid := e.Workers[worker].Handle.ContainerID
	h.fake.Exit(cid, 0)
	deadline := time.Now().Add(10 * time.Second)
	for {
		e, err := h.svc.Get(id)
		if err == nil && e.Workers[worker].Handle.ContainerID == cid && e.Workers[worker].State == engagement.WorkerExited {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("%s did not exit", worker)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestReviewPromoteFlow(t *testing.T) {
	h := newHarness(t)
	contains := func(out, want string) {
		t.Helper()
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	h.must("", "engagement", "new", "-repo", "toy")
	h.must("", "brief", "eng-0001", "Make main print hello")
	h.must("", "propose", "eng-0001", writeFile(t, "coder-1.yaml", coderYAML))
	h.must("yes\n", "approve", "eng-0001")
	ws := filepath.Join(h.state, "sandboxes/eng-0001/workers/coder-1/workspace")
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n\nfunc main() { println(\"hello\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.exit("eng-0001", "coder-1")
	h.reviewed("eng-0001")

	out := h.must("", "review", "eng-0001")
	contains(out, "Review of eng-0001, iteration 1 (in_review)")
	contains(out, "path_policy  only workspaces changed")
	contains(out, "SKIPPED  tests")
	contains(out, "modified main.go (coder-1)")
	contains(out, `+func main() { println("hello") }`)
	contains(out, "Denied attempts")

	code, out, errOut := h.run("no\n", "promote", "eng-0001")
	if code != 1 || !strings.Contains(errOut, "not promoted") {
		t.Errorf("promote answered no: %d %s", code, errOut)
	}
	contains(out, "This creates branch adim/eng-0001")

	contains(h.must("", "reject", "eng-0001", "-feedback", "Also say goodbye"), "rejected; eng-0001 is running, iteration 2")
	h.exit("eng-0001", "coder-1")
	h.reviewed("eng-0001")
	contains(h.must("", "review", "eng-0001"), "Your feedback on the previous iteration:\n  Also say goodbye")
	contains(h.must("promote\n", "promote", "eng-0001"), "promoted eng-0001 to branch adim/eng-0001 (commit ")
	contains(h.must("", "audit", "verify"), "audit log OK")

	branch, err := exec.Command("git", "-C", filepath.Join(h.repos, "toy"), "log", "-1", "--format=%s%n%(trailers:only)", "adim/eng-0001").Output()
	if err != nil {
		t.Fatal(err)
	}
	contains(string(branch), "Make main print hello")
	contains(string(branch), "Adim-Approved-By: po")
}

func TestAmendFlow(t *testing.T) {
	h := newHarness(t)
	h.must("", "engagement", "new", "-repo", "toy")
	h.must("", "brief", "eng-0001", "Fix it")
	h.must("", "propose", "eng-0001", writeFile(t, "coder-1.yaml", coderYAML))
	h.must("yes\n", "approve", "eng-0001")
	longer := strings.Replace(coderYAML, "ttl_minutes: 90", "ttl_minutes: 120", 1)
	out := h.must("", "amend", "eng-0001", writeFile(t, "coder-1b.yaml", longer), "-rationale", "it needs longer")
	if !strings.Contains(out, "amendment #1 submitted for eng-0001/coder-1") {
		t.Errorf("amend: %s", out)
	}
	code, out, _ := h.run("n\n", "approve", "eng-0001")
	if code != 1 || !strings.Contains(out, "ttl_minutes: 90 -> 120") || !strings.Contains(out, "Rationale (written by the proposer") {
		t.Errorf("approve amendment, answered n: %d\n%s", code, out)
	}
	if out := h.must("yes\n", "approve", "eng-0001"); !strings.Contains(out, "amendment approved; eng-0001/coder-1 is running") {
		t.Errorf("approve amendment: %s", out)
	}
	h.must("", "amend", "eng-0001", writeFile(t, "coder-1c.yaml", strings.Replace(coderYAML, "ttl_minutes: 90", "ttl_minutes: 100", 1)))
	if out := h.must("", "deny", "eng-0001", "-reason", "no"); !strings.Contains(out, "amendment #2 denied") {
		t.Errorf("deny amendment: %s", out)
	}
}

// TestReposAndAuditFilter covers the two calls the GUI adds to adimd: the
// repos it can start an engagement on, and one engagement's entries.
func TestReposAndAuditFilter(t *testing.T) {
	h := newHarness(t)
	if err := os.MkdirAll(filepath.Join(h.repos, "not-a-repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(filepath.Join(h.env["ADIM_HOME"], "token"))
	if err != nil {
		t.Fatal(err)
	}
	c := poapi.NewClient(h.env["ADIM_ADDR"], strings.TrimSpace(string(token)))
	repos, err := c.Repos(context.Background())
	if err != nil || strings.Join(repos, ",") != "toy" {
		t.Errorf("repos = %v, %v", repos, err)
	}
	h.must("", "engagement", "new", "-repo", "toy")
	h.must("", "engagement", "new", "-repo", "toy")
	h.must("", "brief", "eng-0002", "Second")
	req, _ := http.NewRequest("GET", h.env["ADIM_ADDR"]+"/v1/audit?engagement=eng-0002", nil)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || strings.Contains(string(b), `"eng-0001"`) || !strings.Contains(lines[1], "brief.set") {
		t.Errorf("filtered audit:\n%s", b)
	}
}

// TestEventStream: GET /v1/events streams an engagement's entries as
// server-sent events and resumes after Last-Event-ID.
func TestEventStream(t *testing.T) {
	h := newHarness(t)
	h.must("", "engagement", "new", "-repo", "toy")
	h.must("", "engagement", "new", "-repo", "toy")
	h.must("", "brief", "eng-0001", "First")
	token, _ := os.ReadFile(filepath.Join(h.env["ADIM_HOME"], "token"))
	read := func(lastID string, want int) []string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", h.env["ADIM_ADDR"]+"/v1/events?engagement=eng-0001", nil)
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
		if lastID != "" {
			req.Header.Set("Last-Event-ID", lastID)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
			t.Fatalf("content type %q", ct)
		}
		var ids []string
		sc := bufio.NewScanner(resp.Body)
		for len(ids) < want && sc.Scan() {
			if id, ok := strings.CutPrefix(sc.Text(), "id: "); ok {
				ids = append(ids, id)
			}
		}
		return ids
	}
	if ids := read("", 2); strings.Join(ids, ",") != "1,3" {
		t.Errorf("event ids = %v, want 1,3 (eng-0002's entry is #2)", ids)
	}
	if ids := read("1", 1); strings.Join(ids, ",") != "3" {
		t.Errorf("after Last-Event-ID 1: %v, want 3", ids)
	}
}
