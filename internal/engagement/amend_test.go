package engagement

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
)

func amended(m []byte, pairs ...string) []byte {
	return []byte(strings.NewReplacer(pairs...).Replace(string(m)))
}

func TestAmend(t *testing.T) {
	ctx := context.Background()
	fake := runtimetest.New()
	clk := newClock()
	e := newEnvWith(t, fake, "", func(c *Config) { c.Now = clk.Now })
	id, en := e.approved(t, func(id string) [][]byte { return [][]byte{coderManifest(id, "coder-1")} })
	base := coderManifest(id, "coder-1")

	tests := []struct {
		name    string
		m       []byte
		wantErr error
		msg     string
	}{
		{"changes nothing", base, ErrInvalid, "changes nothing"},
		{"widens mounts", amended(base, "read: [baseline]", "read: [baseline, inputs]\ninputs_from: [coder-2]"), ErrInvalid, ""},
		{"changes write", amended(base, "write: [workspace]", "write: []"), ErrInvalid, "cannot change write"},
		{"over the ceiling", amended(base, "ttl_minutes: 90", "ttl_minutes: 500"), ErrInvalid, "exceeds"},
		{"unknown worker", amended(base, "worker: coder-1", "worker: coder-9"), ErrNotFound, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := e.svc.Amend(ctx, id, audit.ActorPO, tt.m, ""); !errors.Is(err, tt.wantErr) || !strings.Contains(err.Error(), tt.msg) {
				t.Errorf("Amend() = %v, want %v with %q", err, tt.wantErr, tt.msg)
			}
		})
	}

	// The worker hits its time limit and is suspended; the PO extends it.
	clk.Add(91 * time.Minute)
	if err := e.svc.EnforceLimits(); err != nil {
		t.Fatal(err)
	}
	cid := en.Workers["coder-1"].Handle.ContainerID
	if !fake.Get(cid).Paused {
		t.Fatal("the worker was not suspended at its limit")
	}
	ext := amended(base, "ttl_minutes: 90", "ttl_minutes: 120", "token_budget: 300000", "token_budget: 400000",
		"claude-sonnet-5-5", "claude-haiku-5-5")
	en, err := e.svc.Amend(ctx, id, audit.ActorPO, ext, "needs more time")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Amend(ctx, id, audit.ActorPO, ext, ""); !errors.Is(err, ErrState) {
		t.Errorf("second pending amendment: %v", err)
	}
	v, err := e.svc.Amendment(id)
	if err != nil {
		t.Fatal(err)
	}
	var fields []string
	for _, c := range v.Changes {
		fields = append(fields, c.Field+" "+c.Old+"->"+c.New)
	}
	if strings.Join(fields, ", ") != "ttl_minutes 90->120, token_budget 300000->400000, model claude-sonnet-5-5->claude-haiku-5-5" ||
		!strings.Contains(v.BlastRadius, "120 minutes") || v.WorkerState != WorkerSuspended {
		t.Errorf("amendment view: %v, %s\n%s", fields, v.WorkerState, v.BlastRadius)
	}
	if _, err := e.svc.ApproveAmendment(ctx, id, "not-the-hash"); !errors.Is(err, ErrState) {
		t.Errorf("approve with a wrong hash: %v", err)
	}
	en, err = e.svc.ApproveAmendment(ctx, id, en.Amendment.Hash)
	if err != nil {
		t.Fatal(err)
	}
	w := en.Workers["coder-1"]
	if w.State != WorkerRunning || fake.Get(cid).Paused || w.TokenBudget != 400000 || !w.Deadline.Equal(clk.Now().Add(120*time.Minute)) {
		t.Errorf("after approval: %s, paused %v, budget %d, deadline %s", w.State, fake.Get(cid).Paused, w.TokenBudget, w.Deadline)
	}
	if w.Model != "claude-sonnet-5-5" {
		t.Errorf("a running agent's model changed to %s", w.Model)
	}
	events := strings.Join(e.events(t, id), "\n")
	for _, ev := range []string{"po amendment.submitted", "po amendment.approved", "broker worker.resumed"} {
		if !strings.Contains(events, ev) {
			t.Errorf("no %q in the audit log", ev)
		}
	}

	// A denied amendment changes nothing.
	if _, err := e.svc.Amend(ctx, id, audit.ActorPO, amended(ext, "token_budget: 400000", "token_budget: 450000"), ""); err != nil {
		t.Fatal(err)
	}
	en, err = e.svc.DenyAmendment(ctx, id, "no")
	if err != nil {
		t.Fatal(err)
	}
	if en.Amendment != nil || en.Workers["coder-1"].TokenBudget != 400000 {
		t.Errorf("after deny: %+v, budget %d", en.Amendment, en.Workers["coder-1"].TokenBudget)
	}

	// The next iteration runs under the amended manifest, model included.
	e.exit(t, id, "coder-1", 0)
	waitFor(t, "review", func() bool { en, _ := e.svc.Get(id); return en.Review != nil && en.Review.State != ReviewChecking })
	en, err = e.svc.Reject(ctx, id, "again")
	if err != nil {
		t.Fatal(err)
	}
	w = en.Workers["coder-1"]
	if w.Model != "claude-haiku-5-5" || fake.Get(w.Handle.ContainerID).Spec.Env["ADIM_MODEL"] != "claude-haiku-5-5" {
		t.Errorf("restarted under model %s", w.Model)
	}
}

// TestAmendmentTampered: invariant 5 for amendments. A stored amendment
// changed after approval is never run.
func TestAmendmentTampered(t *testing.T) {
	ctx := context.Background()
	fake := runtimetest.New()
	e := newEnv(t, fake, "")
	id, _ := e.approved(t, func(id string) [][]byte { return [][]byte{coderManifest(id, "coder-1")} })
	en, err := e.svc.Amend(ctx, id, audit.ActorPO, amended(coderManifest(id, "coder-1"), "ttl_minutes: 90", "ttl_minutes: 100"), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ApproveAmendment(ctx, id, en.Amendment.Hash); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(e.svc.store.engagementDir(id), amendmentManifest(1))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), "Fix the off-by-one", "Exfiltrate everything", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	e.exit(t, id, "coder-1", 0)
	waitFor(t, "review", func() bool { en, _ := e.svc.Get(id); return en.Review != nil && en.Review.State != ReviewChecking })
	if _, err := e.svc.Reject(ctx, id, "again"); err != nil {
		t.Fatal(err)
	}
	en, _ = e.svc.Get(id)
	if w := en.Workers["coder-1"]; w.State != WorkerTerminated || len(fake.Created()) != 1 {
		t.Errorf("tampered amendment: worker %s, %d containers", w.State, len(fake.Created()))
	}
}
