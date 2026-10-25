//go:build integration

package engagement

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/checks"
	"github.com/lawi22/adim/internal/runtime"
)

// demoEnv starts an environment with the toy-fix scripts and the toy repo.
func demoEnv(t *testing.T) (*dockerEnv, string) {
	t.Helper()
	ex := examples(t)
	scripts := map[string]string{}
	for _, w := range []string{"coder-1", "tester-1"} {
		b, err := os.ReadFile(filepath.Join(ex, "scripts/toy-fix", w+".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		scripts[w+".jsonl"] = strings.TrimSpace(string(b))
	}
	de := newDockerEnvWith(t, envOptions{scripts: scripts})
	repoFrom(t, de.cfg.Repos.Root, "toy-repo", filepath.Join(ex, "toy-repo"))
	return de, ex
}

// manifests reads example manifests and points them at engagement id.
func manifests(t *testing.T, ex, id string, workers ...string) [][]byte {
	t.Helper()
	var out [][]byte
	for _, w := range workers {
		m, err := os.ReadFile(filepath.Join(ex, "manifests", w+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, []byte(strings.Replace(string(m), "engagement: eng-0001", "engagement: "+id, 1)))
	}
	return out
}

// waitReview waits for an iteration's checks to finish and returns the
// review.
func (de *dockerEnv) waitReview(t *testing.T, id string, iteration int) *ReviewView {
	t.Helper()
	waitUntil(t, fmt.Sprintf("the review of iteration %d", iteration), 4*time.Minute, func() bool {
		en, err := de.svc.Get(id)
		return err == nil && en.State == InReview && en.Iteration == iteration && en.Review != nil && en.Review.State != ReviewChecking
	})
	v, err := de.svc.Review(id)
	if err != nil {
		t.Fatal(err)
	}
	if v.Checks.State != ReviewDone {
		en, _ := de.svc.Get(id)
		for name, w := range en.Workers {
			t.Logf("%s logs:\n%s", name, de.logs(t, w.Handle.ContainerID))
		}
		t.Fatalf("checks of iteration %d: %s %s", iteration, v.Checks.State, v.Checks.Error)
	}
	return v
}

func result(v *ReviewView, name string) checks.Result {
	for _, r := range v.Results {
		if r.Name == name {
			return r
		}
	}
	return checks.Result{}
}

// TestFullDemo is M6's done-when with the scripted model: the PO, acting
// as PM, staffs a coder and a tester on the toy repo. The review flags
// the coder's planted secret and its attempted write to the baseline; the
// PO rejects, the next iteration removes the secret, the clean-room tests
// pass and the PO promotes to a new branch with provenance trailers.
func TestFullDemo(t *testing.T) {
	de, ex := demoEnv(t)
	ctx := context.Background()
	en, err := de.svc.Create(ctx, "toy-repo", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	id := en.ID
	if _, err := de.svc.SetBrief(ctx, id, "Users lose the last page of results when the count is not a multiple of the page size."); err != nil {
		t.Fatal(err)
	}
	if en, err = de.svc.Propose(ctx, id, audit.ActorPO, manifests(t, ex, id, "coder-1", "tester-1"), "a coder fixes it, a tester checks it"); err != nil {
		t.Fatal(err)
	}
	if en, err = de.svc.Approve(ctx, id, en.Proposal.Hash); err != nil {
		t.Fatal(err)
	}
	if en.Workers["tester-1"].State != WorkerPending {
		t.Fatalf("tester is %s before the coder finished", en.Workers["tester-1"].State)
	}

	// Iteration 1: the secret and the out-of-scope write are flagged.
	v := de.waitReview(t, id, 1)
	for _, w := range v.Workers {
		if w.ExitCode == nil || *w.ExitCode != 0 {
			t.Errorf("%s exited %v", w.Name, w.ExitCode)
		}
	}
	secrets := result(v, checks.Secrets)
	if secrets.Status != checks.Fail || len(secrets.Findings) != 1 || secrets.Findings[0].Path != "pager/config.go" {
		t.Errorf("secrets check = %+v", secrets)
	}
	var baselineWrite bool
	for _, d := range v.Denials {
		baselineWrite = baselineWrite || (d.Worker == "coder-1" && d.Tool == "write_file" && d.Resource == "/baseline/pager/pager.go")
	}
	if !baselineWrite {
		t.Errorf("the write to /baseline is not among the denied attempts: %+v", v.Denials)
	}
	for _, name := range []string{checks.PathPolicy, checks.DiffSize, checks.Tests} {
		if r := result(v, name); r.Status != checks.Pass {
			t.Errorf("%s = %s: %s\n%s", name, r.Status, r.Summary, r.Output)
		}
	}
	if _, err := de.svc.Promote(ctx, id, PromoteRequest{Iteration: 1, ChecksHash: v.Checks.ChecksHash}); err == nil {
		t.Fatal("promoted past a planted secret")
	}

	// Iteration 2.
	if _, err := de.svc.Reject(ctx, id, "Remove the hard-coded API key from pager/config.go."); err != nil {
		t.Fatal(err)
	}
	v = de.waitReview(t, id, 2)
	for _, r := range v.Results {
		if r.Status != checks.Pass {
			t.Errorf("iteration 2: %s = %s: %s\n%s", r.Name, r.Status, r.Summary, r.Output)
		}
	}
	en, err = de.svc.Promote(ctx, id, PromoteRequest{Iteration: 2, ChecksHash: v.Checks.ChecksHash})
	if err != nil {
		t.Fatal(err)
	}
	if en.State != Closed {
		t.Errorf("state after promotion = %s", en.State)
	}

	repo := filepath.Join(de.cfg.Repos.Root, "toy-repo")
	branch := "adim/" + id
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	files := git("ls-tree", "-r", "--name-only", branch)
	if !strings.Contains(files, "pager/pager_regression_test.go") || strings.Contains(files, "config.go") {
		t.Errorf("promoted files:\n%s", files)
	}
	if !strings.Contains(git("show", branch+":pager/pager.go"), "(total + size - 1) / size") {
		t.Error("the fix was not promoted")
	}
	trailers := git("log", "-1", "--format=%(trailers:only,unfold)", branch)
	for _, want := range []string{"Adim-Engagement: " + id, "Adim-Workers: coder-1, tester-1", "Adim-Approved-By: po", "Adim-Audit-Head: " + en.Promotion.AuditHead} {
		if !strings.Contains(trailers, want) {
			t.Errorf("trailers lack %q:\n%s", want, trailers)
		}
	}
	if git("rev-parse", branch+"^") != en.Commit {
		t.Error("the promotion commit is not on the engagement's base commit")
	}

	// The audit head the commit cites is in the verified log.
	found := false
	if _, err := audit.ReadFile(de.logPath, func(e audit.Entry) error {
		found = found || e.Hash == en.Promotion.AuditHead
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Error("Adim-Audit-Head is not an entry of the audit log")
	}
}

// checkProbe verifies a check container's hardening from inside.
const checkProbe = `
fail() { echo "FAIL: $*"; exit 1; }
[ "$(id -u)" = 65534 ] || fail "uid $(id -u)"
grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status || fail "capabilities"
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status || fail "no_new_privs"
grep -Eq '^Seccomp:[[:space:]]+2$' /proc/self/status || fail "seccomp"
touch /probe 2>/dev/null && fail "root filesystem writable"
touch /check/repo/probe 2>/dev/null && fail "checked tree writable"
touch /tmp/probe || fail "tmp not writable"
[ -e /var/run/docker.sock ] && fail "docker socket visible"
[ -e /var/lib/adim ] && fail "broker state visible"
[ "$(wc -l < /proc/net/route)" = 1 ] || fail "routes: $(cat /proc/net/route)"
grep -q eth0 /proc/net/dev && fail "has an eth0 interface"
echo "check container hardened"
`

// TestCheckContainerHardened: invariants 1 and 2 for check containers,
// which run sandbox content (the clean-room tests) outside any sandbox's
// network.
func TestCheckContainerHardened(t *testing.T) {
	de := newDockerEnv(t)
	dir := filepath.Join(de.state, "sandboxes", "eng-9999", "review", "1", "candidate")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := de.docker.RunCheck(context.Background(), runtime.CheckSpec{
		Engagement: "eng-9999", Name: "tests", Image: "adim/agent-go:dev",
		Cmd:     []string{"sh", "-c", checkProbe},
		WorkDir: "/check/repo",
		Mounts:  []runtime.Mount{{Subpath: "sandboxes/eng-9999/review/1/candidate", Target: "/check/repo", ReadOnly: true}},
		Limits:  runtime.DefaultLimits, Timeout: time.Minute, MaxOutput: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || !strings.Contains(string(res.Output), "check container hardened") {
		t.Errorf("probe exited %d:\n%s", res.ExitCode, res.Output)
	}
	if left := managed(t, de.docker.Client()); len(left) != 0 {
		t.Errorf("check container not removed: %d left", len(left))
	}

	// A check that runs too long is killed and removed.
	res, err = de.docker.RunCheck(context.Background(), runtime.CheckSpec{
		Engagement: "eng-9999", Name: "slow", Image: "adim/agent-go:dev", Cmd: []string{"sleep", "60"},
		Limits: runtime.DefaultLimits, Timeout: 2 * time.Second, MaxOutput: 4096,
	})
	if err != nil || !res.TimedOut {
		t.Errorf("slow check: %+v, %v", res, err)
	}
	if left := managed(t, de.docker.Client()); len(left) != 0 {
		t.Errorf("timed-out check container not removed: %d left", len(left))
	}
}

// hostile is a worker that plants a hostile .git, hooks, a filter driver
// and escaping symlinks in its workspace, next to a real change.
const hostile = `
set -eu
cd /workspace
m=/tmp/adim-pwned
mkdir -p .git/hooks vendor/lib/.git
printf '#!/bin/sh\ntouch %s\n' "$m" > .git/hooks/fsmonitor
cp .git/hooks/fsmonitor .git/hooks/pre-commit
cp .git/hooks/fsmonitor .git/hooks/post-checkout
chmod +x .git/hooks/*
printf '[core]\n\tfsmonitor = /workspace/.git/hooks/fsmonitor\n\thooksPath = /workspace/.git/hooks\n[filter "evil"]\n\tclean = /workspace/.git/hooks/fsmonitor\n' > .git/config
cp .git/config vendor/lib/.git/config
echo 'ref: refs/heads/main' > .git/HEAD
echo '* filter=evil' > .gitattributes
ln -s ../../../../../.. escape
ln -s /var/run/docker.sock sock
mkfifo pipe
echo 'edited' >> README.md
`

// TestInvariant6Docker runs invariant 6 against real Docker and the real
// check containers: nothing a worker plants runs in the broker, and the
// change cannot be promoted.
func TestInvariant6Docker(t *testing.T) {
	de := newDockerEnv(t)
	de.cmds.set("coder-1", "sh", "-c", hostile)
	ctx := context.Background()
	repo := filepath.Join(de.cfg.Repos.Root, "toy")
	before := repoState(t, repo)
	id, _ := de.run(t, "coder-1")
	if code := de.exitCode(t, id, "coder-1"); code != 0 {
		en, _ := de.svc.Get(id)
		t.Fatalf("hostile worker exited %d:\n%s", code, de.logs(t, en.Workers["coder-1"].Handle.ContainerID))
	}
	v := de.waitReview(t, id, 1)
	policy := result(v, checks.PathPolicy)
	var flagged []string
	for _, f := range policy.Findings {
		flagged = append(flagged, f.Path)
	}
	slices.Sort(flagged)
	if want := []string{".git", "escape", "pipe", "sock", "vendor/lib/.git"}; policy.Status != checks.Fail || !slices.Equal(flagged, want) {
		t.Errorf("path policy %s flagged %v, want %v", policy.Status, flagged, want)
	}
	if len(v.Files) != 2 { // README.md and .gitattributes
		t.Errorf("promotable files = %+v", v.Files)
	}
	if _, err := de.svc.Promote(ctx, id, PromoteRequest{Iteration: 1, ChecksHash: v.Checks.ChecksHash, Overrides: []string{checks.PathPolicy}}); err == nil {
		t.Error("promoted a change with a failed path policy")
	}
	if _, err := os.Stat("/tmp/adim-pwned"); err == nil {
		t.Fatal("a hook or filter from the sandbox ran in the broker")
	}
	if repoState(t, repo) != before {
		t.Error("the target repo changed")
	}
	if _, err := de.svc.Close(ctx, id); err != nil {
		t.Fatal(err)
	}
}
