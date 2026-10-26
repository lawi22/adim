package engagement

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/checks"
	"github.com/lawi22/adim/internal/runtime"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
)

// planted marks a fake secret the fake scanner reports; it is not a
// credential.
const planted = "FAKE-SECRET-FOR-TESTS"

func testerManifest(eng string) []byte {
	return fmt.Appendf(nil, `engagement: %s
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
`, eng)
}

// fakeChecks answers check containers the way gitleaks and go test
// would: the scanner flags files containing planted, and tests fail if
// the candidate holds a file named FAIL.
func fakeChecks(state string) func(runtime.CheckSpec) (*runtime.CheckResult, error) {
	return func(c runtime.CheckSpec) (*runtime.CheckResult, error) {
		dir := filepath.Join(state, c.Mounts[0].Subpath)
		if c.Name == "secrets" {
			var report []string
			err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				b, err := os.ReadFile(p)
				if err == nil && bytes.Contains(b, []byte(planted)) {
					rel, _ := filepath.Rel(dir, p)
					report = append(report, fmt.Sprintf(`{"RuleID":"generic-api-key","File":"/check/files/%s","StartLine":1,"Secret":"REDACTED"}`, rel))
				}
				return err
			})
			return &runtime.CheckResult{Output: []byte("[" + strings.Join(report, ",") + "]")}, err
		}
		if _, err := os.Stat(filepath.Join(dir, "FAIL")); err == nil {
			return &runtime.CheckResult{ExitCode: 1, Output: []byte("--- FAIL: TestPages\n")}, nil
		}
		return &runtime.CheckResult{Output: []byte("ok  toy/pager\n")}, nil
	}
}

// approved proposes the given manifests and approves them.
func (e *env) approved(t *testing.T, manifests func(id string) [][]byte) (string, *Engagement) {
	t.Helper()
	id := e.draft(t)
	p, err := e.svc.Propose(context.Background(), id, audit.ActorPO, manifests(id), "")
	if err != nil {
		t.Fatal(err)
	}
	en, err := e.svc.Approve(context.Background(), id, p.Proposal.Hash)
	if err != nil {
		t.Fatal(err)
	}
	return id, en
}

func (e *env) workspace(id, worker string) string {
	return e.svc.layout.Abs(e.svc.layout.WorkspaceRel(id, worker))
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// exit makes a worker's current container exit and waits until the
// broker has seen it.
func (e *env) exit(t *testing.T, id, worker string, code int) {
	t.Helper()
	en, err := e.svc.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	w := en.Workers[worker]
	if w.State != WorkerRunning {
		t.Fatalf("%s is %s, not running", worker, w.State)
	}
	e.fake.Exit(w.Handle.ContainerID, code)
	waitFor(t, worker+" to exit", func() bool {
		en, err := e.svc.Get(id)
		return err == nil && en.Workers[worker].Handle.ContainerID == w.Handle.ContainerID && en.Workers[worker].State == WorkerExited
	})
}

// reviewed waits for the checks of the current iteration.
func (e *env) reviewed(t *testing.T, id string) *ReviewView {
	t.Helper()
	waitFor(t, "checks", func() bool {
		en, err := e.svc.Get(id)
		return err == nil && en.Review != nil && en.Review.State != ReviewChecking
	})
	v, err := e.svc.Review(id)
	if err != nil {
		t.Fatal(err)
	}
	if v.Checks.State != ReviewDone {
		t.Fatalf("checks ended in %s: %s", v.Checks.State, v.Checks.Error)
	}
	return v
}

func statuses(v *ReviewView) map[string]checks.Status {
	out := map[string]checks.Status{}
	for _, r := range v.Results {
		out[r.Name] = r.Status
	}
	return out
}

func gitOut(t *testing.T, repo string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestReviewRejectPromote is the demo flow on the fake runtime: a coder
// hands off to a tester, the review flags a planted secret, the PO
// rejects, the next iteration removes it, and the PO promotes.
func TestReviewRejectPromote(t *testing.T) {
	ctx := context.Background()
	fake := runtimetest.New()
	e := newEnv(t, fake, "")
	fake.CheckFunc = fakeChecks(e.state)
	id, en := e.approved(t, func(id string) [][]byte { return [][]byte{coderManifest(id, "coder-1"), testerManifest(id)} })
	coder, tester := en.Workers["coder-1"], en.Workers["tester-1"]
	if coder.State != WorkerRunning || tester.State != WorkerPending || en.Iteration != 1 {
		t.Fatalf("coder %s, tester %s, iteration %d", coder.State, tester.State, en.Iteration)
	}

	// Iteration 1: the fix, plus a planted secret.
	fix := "package pager\n\n// Pages returns the number of pages.\nfunc Pages(n, size int) int { return (n + size - 1) / size }\n"
	writeFiles(t, e.workspace(id, "coder-1"), map[string]string{
		"pager/pager.go": fix, "pager/config.go": "package pager\n\nconst apiKey = \"" + planted + "\"\n",
	})
	e.exit(t, id, "coder-1", 0)
	en, _ = e.svc.Get(id)
	tester = en.Workers["tester-1"]
	if tester.State != WorkerRunning {
		t.Fatalf("tester is %s after the coder finished", tester.State)
	}
	spec := fake.Get(tester.Handle.ContainerID).Spec
	if !slices.ContainsFunc(spec.Mounts, func(m runtime.Mount) bool { return m.Target == runtime.TargetInputs && m.ReadOnly }) {
		t.Errorf("tester mounts = %+v, want read-only /inputs", spec.Mounts)
	}
	inputs := e.svc.layout.Abs(e.svc.layout.InputsRel(id, "tester-1"))
	if b, _ := os.ReadFile(filepath.Join(inputs, "coder-1/pager/pager.go")); string(b) != fix {
		t.Errorf("tester's snapshot of pager.go = %q", b)
	}
	e.exit(t, id, "tester-1", 0)

	v := e.reviewed(t, id)
	want := map[string]checks.Status{checks.PathPolicy: checks.Pass, checks.DiffSize: checks.Pass, checks.Secrets: checks.Fail, checks.Tests: checks.Pass}
	if got := statuses(v); !mapsEqual(got, want) {
		t.Errorf("iteration 1 checks = %v, want %v", got, want)
	}
	var paths []string
	for _, f := range v.Files {
		paths = append(paths, string(f.Status)+" "+f.Path)
	}
	if !slices.Equal(paths, []string{"added pager/config.go", "modified pager/pager.go"}) {
		t.Errorf("files = %v", paths)
	}
	if !strings.Contains(v.Files[1].Diff, "+func Pages(n, size int) int { return (n + size - 1) / size }") {
		t.Errorf("pager.go diff:\n%s", v.Files[1].Diff)
	}

	// Promotion is refused past the failed secret scan, and for a review
	// other than the one shown.
	req := PromoteRequest{Iteration: v.Iteration, ChecksHash: v.Checks.ChecksHash}
	if _, err := e.svc.Promote(ctx, id, req); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "secrets") {
		t.Errorf("Promote() past a failed check: %v", err)
	}
	if _, err := e.svc.Promote(ctx, id, PromoteRequest{Iteration: 1, ChecksHash: "stale", Overrides: []string{"secrets"}}); !errors.Is(err, ErrState) {
		t.Errorf("Promote() with a stale hash: %v", err)
	}
	if _, err := e.svc.Promote(ctx, id, PromoteRequest{Iteration: 1, ChecksHash: v.Checks.ChecksHash, Overrides: []string{"tests"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Promote() overriding a passed check: %v", err)
	}

	// Iteration 2.
	en, err := e.svc.Reject(ctx, id, "Remove the hard-coded API key.")
	if err != nil {
		t.Fatal(err)
	}
	coder2 := en.Workers["coder-1"]
	if en.Iteration != 2 || en.State != Running || coder2.State != WorkerRunning || en.Workers["tester-1"].State != WorkerPending {
		t.Fatalf("after reject: iteration %d, %s, coder %s, tester %s", en.Iteration, en.State, coder2.State, en.Workers["tester-1"].State)
	}
	if coder2.UID != coder.UID || coder2.Handle.ContainerID == coder.Handle.ContainerID || coder2.TokenHash == coder.TokenHash {
		t.Errorf("restarted coder: uid %d (was %d), container %s, new token %v", coder2.UID, coder.UID, coder2.Handle.ContainerID, coder2.TokenHash != coder.TokenHash)
	}
	env := fake.Get(coder2.Handle.ContainerID).Spec.Env
	if env["ADIM_FEEDBACK"] != "Remove the hard-coded API key." || env["ADIM_ITERATION"] != "2" {
		t.Errorf("restarted coder env: feedback %q, iteration %q", env["ADIM_FEEDBACK"], env["ADIM_ITERATION"])
	}
	if b, _ := os.ReadFile(filepath.Join(e.workspace(id, "coder-1"), "pager/pager.go")); string(b) != fix {
		t.Error("the workspace did not survive the rejection")
	}
	if err := os.Remove(filepath.Join(e.workspace(id, "coder-1"), "pager/config.go")); err != nil {
		t.Fatal(err)
	}
	e.exit(t, id, "coder-1", 0)
	if _, err := os.Stat(filepath.Join(inputs, "coder-1/pager/config.go")); err == nil {
		t.Error("the tester's snapshot was not refreshed")
	}
	e.exit(t, id, "tester-1", 0)
	v = e.reviewed(t, id)
	for name, st := range statuses(v) {
		if st != checks.Pass {
			t.Errorf("iteration 2: %s is %s", name, st)
		}
	}

	en, err = e.svc.Promote(ctx, id, PromoteRequest{Iteration: 2, ChecksHash: v.Checks.ChecksHash})
	if err != nil {
		t.Fatal(err)
	}
	if en.State != Closed || en.Promotion == nil || en.Promotion.Branch != "adim/"+id {
		t.Fatalf("after promote: %s, %+v", en.State, en.Promotion)
	}
	repo := filepath.Join(e.cfg.Repos.Root, "toy")
	if got := gitOut(t, repo, "show", "adim/"+id+":pager/pager.go"); got+"\n" != fix {
		t.Errorf("promoted pager.go = %q", got)
	}
	if out := gitOut(t, repo, "ls-tree", "-r", "--name-only", "adim/"+id); strings.Contains(out, "config.go") {
		t.Error("the secret from iteration 1 was promoted")
	}
	trailers := gitOut(t, repo, "log", "-1", "--format=%(trailers:only,unfold)", "adim/"+id)
	if !strings.Contains(trailers, "Adim-Engagement: "+id) || !strings.Contains(trailers, "Adim-Workers: coder-1, tester-1") ||
		!strings.Contains(trailers, "Adim-Audit-Head: "+en.Promotion.AuditHead) {
		t.Errorf("trailers:\n%s", trailers)
	}
	events := strings.Join(e.events(t, id), "\n")
	for _, ev := range []string{"broker inputs.snapshot", "broker check.result", "po iteration.rejected", "po engagement.promoted", "broker engagement.closed"} {
		if !strings.Contains(events, ev) {
			t.Errorf("no %q in the audit log", ev)
		}
	}
}

func mapsEqual[K comparable, V comparable](a, b map[K]V) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func TestOverridesAndRecheck(t *testing.T) {
	ctx := context.Background()
	fake := runtimetest.New()
	e := newEnv(t, fake, "")
	var broken atomic.Bool
	broken.Store(true)
	fake.CheckFunc = func(c runtime.CheckSpec) (*runtime.CheckResult, error) {
		if broken.Load() {
			return nil, errors.New("image not found")
		}
		return fakeChecks(e.state)(c)
	}
	// The tester's profile brings the test command.
	id, _ := e.approved(t, func(id string) [][]byte { return [][]byte{coderManifest(id, "coder-1"), testerManifest(id)} })
	writeFiles(t, e.workspace(id, "coder-1"), map[string]string{"FAIL": "x\n"})
	e.exit(t, id, "coder-1", 0)
	e.exit(t, id, "tester-1", 0)

	// A check that cannot run leaves the review in error; nothing is
	// promotable until the checks run again.
	waitFor(t, "checks", func() bool { en, _ := e.svc.Get(id); return en.Review.State == ReviewError })
	if _, err := e.svc.Promote(ctx, id, PromoteRequest{Iteration: 1}); !errors.Is(err, ErrState) {
		t.Errorf("Promote() after a check error: %v", err)
	}
	broken.Store(false)
	if _, err := e.svc.Recheck(ctx, id); err != nil {
		t.Fatal(err)
	}
	v := e.reviewed(t, id)
	if statuses(v)[checks.Tests] != checks.Fail {
		t.Fatalf("checks = %v", statuses(v))
	}
	en, err := e.svc.Promote(ctx, id, PromoteRequest{Iteration: 1, ChecksHash: v.Checks.ChecksHash, Overrides: []string{"tests"}})
	if err != nil {
		t.Fatal(err)
	}
	if en.State != Closed {
		t.Errorf("state = %s", en.State)
	}
}

func TestPendingWorkerTerminated(t *testing.T) {
	ctx := context.Background()
	fake := runtimetest.New()
	e := newEnv(t, fake, "")
	id, _ := e.approved(t, func(id string) [][]byte { return [][]byte{coderManifest(id, "coder-1"), testerManifest(id)} })
	// The PO cancels the tester before it starts, then the coder ends:
	// the engagement goes to review without it.
	if _, err := e.svc.Terminate(ctx, id, "tester-1", audit.ActorPO); err != nil {
		t.Fatal(err)
	}
	e.exit(t, id, "coder-1", 0)
	waitFor(t, "review", func() bool { return e.stateOf(t, id) == InReview })
	en, _ := e.svc.Get(id)
	if en.Workers["tester-1"].State != WorkerTerminated || en.Workers["tester-1"].Handle.ContainerID != "" {
		t.Errorf("tester = %+v", en.Workers["tester-1"])
	}
}

// TestOnClose: adimd anchors the audit log once an engagement closes,
// promoted or not.
func TestOnClose(t *testing.T) {
	closed := make(chan string, 2)
	fake := runtimetest.New()
	e := newEnvWith(t, fake, "", func(c *Config) { c.OnClose = func(id string) { closed <- id } })
	fake.CheckFunc = fakeChecks(e.state)
	id := e.draft(t)
	if _, err := e.svc.Close(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	id2, _ := e.approved(t, func(id string) [][]byte { return [][]byte{coderManifest(id, "coder-1")} })
	writeFiles(t, e.workspace(id2, "coder-1"), map[string]string{"x.txt": "x\n"})
	e.exit(t, id2, "coder-1", 0)
	v := e.reviewed(t, id2)
	if _, err := e.svc.Promote(context.Background(), id2, PromoteRequest{Iteration: 1, ChecksHash: v.Checks.ChecksHash}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{id, id2} {
		select {
		case got := <-closed:
			if got != want {
				t.Errorf("OnClose(%s), want %s", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no OnClose for %s", want)
		}
	}
}
