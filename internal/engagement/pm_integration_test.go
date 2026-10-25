//go:build integration

package engagement

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/checks"
	"github.com/lawi22/adim/internal/runtime"
)

// TestPMDemo is M7's done-when with the scripted model: from a one-line
// brief, the PM proposes a coder and a tester, the PO approves, and the
// engagement reaches review with a report whose every claim cites the
// audit log. The PO rejects; the PM starts again, reports on the second
// iteration, and the PO promotes.
func TestPMDemo(t *testing.T) {
	ex := examples(t)
	scripts := map[string]string{}
	for _, w := range []string{"pm", "coder-1", "tester-1"} {
		b, err := os.ReadFile(filepath.Join(ex, "scripts/toy-fix", w+".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		scripts[w+".jsonl"] = strings.TrimSpace(string(b))
	}
	de := newDockerEnvWith(t, envOptions{scripts: scripts})
	repoFrom(t, de.cfg.Repos.Root, "toy-repo", filepath.Join(ex, "toy-repo"))
	ctx := context.Background()
	en, err := de.svc.Create(ctx, "toy-repo", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	id := en.ID
	if id != "eng-0001" {
		t.Fatalf("the scripted PM proposes for eng-0001, not %s", id)
	}
	if _, err := de.svc.SetBrief(ctx, id, "Users lose the last page of results."); err != nil {
		t.Fatal(err)
	}
	v, err := de.svc.PM(id)
	if err != nil {
		t.Fatal(err)
	}
	if en, err = de.svc.ApprovePM(ctx, id, v.Hash); err != nil {
		t.Fatal(err)
	}
	de.checkPMContainer(t, en.PM)

	// The PM proposes; the PO approves.
	waitUntil(t, "the PM's proposal", 2*time.Minute, func() bool { return de.stateOf(t, id) == Proposed })
	en, _ = de.svc.Get(id)
	if !slices.Equal(en.Proposal.Workers, []string{"coder-1", "tester-1"}) {
		t.Fatalf("the PM proposed %v", en.Proposal.Workers)
	}
	if !slices.Contains(de.events(t, id), audit.PMActor(id)+" proposal.submitted") {
		t.Error("the proposal is not the PM's")
	}
	// The scripted report cites fixed sequence numbers: approve once the
	// PM is idle in its wait, so its calls never interleave with ours.
	waitUntil(t, "the PM to wait", time.Minute, func() bool { en, _ := de.svc.Get(id); return en.PM.Calls == 4 })
	if _, err := de.svc.Approve(ctx, id, en.Proposal.Hash); err != nil {
		t.Fatal(err)
	}

	report := func(iteration int) *ReviewView {
		t.Helper()
		de.waitReview(t, id, iteration)
		waitUntil(t, fmt.Sprintf("the PM's report on iteration %d", iteration), 2*time.Minute, func() bool {
			en, _ := de.svc.Get(id)
			return en.Reported == iteration
		})
		v, err := de.svc.Review(id)
		if err != nil {
			t.Fatal(err)
		}
		r := v.Report
		if r == nil || len(r.Claims) == 0 || r.Uncited != 0 || r.Unresolved != 0 {
			de.dumpAudit(t, id)
			t.Fatalf("iteration %d report = %+v", iteration, r)
		}
		for _, c := range r.Claims {
			for _, ci := range c.Cites {
				t.Logf("iteration %d: %q cites #%d %s by %s (%s)", iteration, c.Text, ci.Seq, ci.Event, ci.Actor, ci.Worker)
			}
		}
		return v
	}
	// Every citation points at the kind of entry its claim is about.
	citesOnly := func(v *ReviewView, events ...string) {
		t.Helper()
		seen := map[string]bool{}
		for _, c := range v.Report.Claims {
			for _, ci := range c.Cites {
				seen[ci.Event] = true
			}
		}
		delete(seen, "proposal.submitted")
		if got := slices.Sorted(maps.Keys(seen)); !slices.Equal(got, events) {
			t.Errorf("iteration %d report cites %v, want %v", v.Iteration, got, events)
		}
	}
	v1 := report(1)
	if result(v1, checks.Secrets).Status != checks.Fail {
		t.Error("the planted secret was not flagged")
	}
	citesOnly(v1, "access.denied", "check.result", "manifest.approved", "worker.terminated")

	// As above: reject once the PM has finished, so the restarted PM's
	// calls come in a fixed order.
	waitUntil(t, "the PM to finish", time.Minute, func() bool { en, _ := de.svc.Get(id); return en.PM.State == WorkerExited })
	if _, err := de.svc.Reject(ctx, id, "Remove the hard-coded API key from pager/config.go."); err != nil {
		t.Fatal(err)
	}
	v2 := report(2)
	citesOnly(v2, "check.result", "iteration.rejected", "worker.terminated")
	for _, r := range v2.Results {
		if r.Status != checks.Pass {
			t.Errorf("iteration 2: %s = %s", r.Name, r.Status)
		}
	}
	if en, err = de.svc.Promote(ctx, id, PromoteRequest{Iteration: 2, ChecksHash: v2.Checks.ChecksHash}); err != nil {
		t.Fatal(err)
	}
	if en.State != Closed || len(managed(t, de.docker.Client())) != 0 {
		t.Errorf("after promotion: %s, %d containers left", en.State, len(managed(t, de.docker.Client())))
	}
}

// checkPMContainer: invariants 2, 3 and 4 for the PM. It is hardened like
// a worker, reads its sandboxes and reaches its socket read-only, and has
// neither the audit log nor a workspace.
func (de *dockerEnv) checkPMContainer(t *testing.T, pm *Worker) {
	t.Helper()
	ct := de.inspect(t, pm.Handle.ContainerID)
	hc := ct.HostConfig
	if ct.Config.User != fmt.Sprintf("%d:%d", pm.UID, pm.UID) || pm.UID < runtime.MinUID ||
		!slices.Equal(hc.CapDrop, []string{"ALL"}) || !hc.ReadonlyRootfs || string(hc.NetworkMode) != pm.Handle.Network {
		t.Errorf("PM container: user %s, capdrop %v, readonly %v, network %s", ct.Config.User, hc.CapDrop, hc.ReadonlyRootfs, hc.NetworkMode)
	}
	targets := map[string]bool{}
	for _, m := range ct.Mounts {
		targets[m.Destination] = true
		if m.RW {
			t.Errorf("PM mount %s is writable", m.Destination)
		}
	}
	for _, want := range []string{runtime.TargetSandboxes, runtime.TargetPMSocket, runtime.TargetBaseline} {
		if !targets[want] {
			t.Errorf("PM lacks %s: %v", want, targets)
		}
	}
	if targets[runtime.TargetWorkspace] || targets["/var/lib/adim"] || len(targets) != 3 {
		t.Errorf("PM mounts = %v", targets)
	}
	for _, kv := range ct.Config.Env {
		if strings.Contains(kv, "sk-ant") {
			t.Error("the PM's environment holds an API key")
		}
	}
}

func (de *dockerEnv) dumpAudit(t *testing.T, id string) {
	t.Helper()
	_, _ = audit.ReadFile(de.logPath, func(e audit.Entry) error {
		if e.Engagement == id && e.Event != "model.call" {
			t.Logf("#%d %s %s %s", e.Seq, e.Actor, e.Event, e.Data)
		}
		return nil
	})
}
