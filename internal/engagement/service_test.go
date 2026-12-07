package engagement

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/runtime"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
)

func TestCanTransition(t *testing.T) {
	tests := []struct {
		from, to State
		want     bool
	}{
		{Draft, Proposed, true},
		{Draft, Approved, false},
		{Draft, Running, false},
		{Proposed, Approved, true},
		{Proposed, Draft, true},
		{Proposed, Running, false},
		{Approved, Running, true},
		{Approved, Proposed, false},
		{Running, InReview, true},
		{Running, Approved, false},
		{InReview, Promoted, true},
		{InReview, Running, true},
		{Promoted, Closed, true},
		{Promoted, Running, false},
		{Draft, Closed, true},
		{Running, Closed, true},
		{Closed, Closed, false},
		{Closed, Draft, false},
	}
	for _, tt := range tests {
		if got := CanTransition(tt.from, tt.to); got != tt.want {
			t.Errorf("CanTransition(%s, %s) = %v, want %v", tt.from, tt.to, got, tt.want)
		}
	}
}

func TestLifecycle(t *testing.T) {
	e := newEnv(t, runtimetest.New(), "")
	ctx := context.Background()
	id, hash := e.proposed(t, "coder-1")
	if id != "eng-0001" {
		t.Errorf("first engagement = %s", id)
	}

	view, err := e.svc.Proposal(id)
	if err != nil {
		t.Fatal(err)
	}
	if view.Hash != hash || len(view.Workers) != 1 || !strings.Contains(view.Workers[0].BlastRadius, "Blast radius for eng-0001/coder-1") {
		t.Errorf("proposal view = %+v", view)
	}

	en, err := e.svc.Approve(ctx, id, hash)
	if err != nil {
		t.Fatalf("Approve() error = %v", err)
	}
	if en.State != Running {
		t.Errorf("state after approve = %s", en.State)
	}
	w := en.Workers["coder-1"]
	if w.UID != 70000 || w.State != WorkerRunning {
		t.Errorf("worker = %+v", w)
	}
	spec := e.fake.Get(w.Handle.ContainerID).Spec
	wantMounts := []runtime.Mount{
		{Subpath: "sandboxes/eng-0001/baseline", Target: "/baseline", ReadOnly: true},
		{Subpath: "sandboxes/eng-0001/workers/coder-1/workspace", Target: "/workspace"},
	}
	if !slices.Equal(spec.Mounts, wantMounts) || spec.Image != "adim/agent-go:dev" || spec.Cmd != nil {
		t.Errorf("spec = %+v", spec)
	}
	ws := filepath.Join(e.state, "sandboxes/eng-0001/workers/coder-1/workspace")
	if _, err := os.Stat(filepath.Join(ws, "pager/pager.go")); err != nil {
		t.Errorf("workspace not copied from baseline: %v", err)
	}
	for _, p := range []string{"sandboxes/eng-0001/baseline/.git", "sandboxes/eng-0001/workers/coder-1/workspace/.git"} {
		if _, err := os.Lstat(filepath.Join(e.state, p)); !os.IsNotExist(err) {
			t.Errorf("%s exists", p)
		}
	}

	e.fake.Exit(w.Handle.ContainerID, 0)
	waitFor(t, "in_review", func() bool { return e.stateOf(t, id) == InReview })
	waitFor(t, "checks", func() bool { en, _ := e.svc.Get(id); return en.Review.State != ReviewChecking })

	en, err = e.svc.Close(ctx, id)
	if err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if en.State != Closed || en.ArchiveExpires == nil {
		t.Errorf("after close: %+v", en)
	}
	if _, err := os.Stat(filepath.Join(e.state, "archive/eng-0001/workers/coder-1/workspace/pager/pager.go")); err != nil {
		t.Errorf("workspace not archived: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.state, "sandboxes/eng-0001")); !os.IsNotExist(err) {
		t.Errorf("sandbox not moved to archive: %v", err)
	}

	want := []string{
		"po engagement.created",
		"po brief.set",
		"po proposal.submitted",
		"po manifest.approved",
		"broker worker.provisioned",
		"broker engagement.started",
		"broker worker.terminated",
		"broker engagement.in_review",
		"broker check.result", // path_policy
		"broker check.result", // diff_size
		"broker check.result", // secrets
		"broker check.result", // tests
		"po engagement.closed",
	}
	if got := e.events(t, id); !slices.Equal(got, want) {
		t.Errorf("audit events:\n got %v\nwant %v", got, want)
	}
}

// TestInvariant5 checks that nothing is provisioned without a PO approval
// in the audit log that names the exact manifest hash.
func TestInvariant5(t *testing.T) {
	ctx := context.Background()

	t.Run("unapproved proposal", func(t *testing.T) {
		e := newEnv(t, runtimetest.New(), "")
		id, _ := e.proposed(t, "coder-1")
		if _, err := e.svc.Provision(ctx, id); !errors.Is(err, ErrState) {
			t.Errorf("Provision() error = %v, want ErrState", err)
		}
		if len(e.fake.Created()) != 0 {
			t.Errorf("containers created: %v", e.fake.Created())
		}
	})

	t.Run("state forged to approved without an approval event", func(t *testing.T) {
		e := newEnv(t, runtimetest.New(), "")
		id, _ := e.proposed(t, "coder-1")
		en, err := e.svc.store.load(id)
		if err != nil {
			t.Fatal(err)
		}
		en.State = Approved
		if err := e.svc.store.save(en); err != nil {
			t.Fatal(err)
		}
		_, err = e.svc.Provision(ctx, id)
		if err == nil || !strings.Contains(err.Error(), "no PO approval of proposal") {
			t.Errorf("Provision() error = %v, want missing approval", err)
		}
		if len(e.fake.Created()) != 0 {
			t.Errorf("containers created: %v", e.fake.Created())
		}
	})

	t.Run("approval for a different hash", func(t *testing.T) {
		e := newEnv(t, runtimetest.New(), "")
		id, _ := e.proposed(t, "coder-1")
		_, err := e.svc.Approve(ctx, id, strings.Repeat("a", 64))
		if !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "review it again") {
			t.Errorf("Approve() error = %v", err)
		}
		if got := e.events(t, id); slices.Contains(got, "po manifest.approved") {
			t.Errorf("approval logged for a stale hash: %v", got)
		}
	})

	for _, tc := range []struct {
		name, old, repl, wantErr string
	}{
		{"manifest altered within the ceiling", "ttl_minutes: 90", "ttl_minutes: 120", "but"},
		{"manifest widened past the ceiling", "write: [workspace]", "write: [workspace, baseline]", "exceeds profile"},
		{"manifest altered to another model", "claude-sonnet-5-5", "claude-haiku-5-5", "but"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, runtimetest.New(), "")
			id, hash := e.proposed(t, "coder-1")
			if err := e.svc.approve(ctx, id, hash); err != nil {
				t.Fatal(err)
			}
			path := e.svc.store.manifestPath(id, 1, "coder-1")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			altered := strings.Replace(string(b), tc.old, tc.repl, 1)
			if err := os.WriteFile(path, []byte(altered), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = e.svc.Provision(ctx, id)
			if err == nil || !strings.Contains(err.Error(), "refusing to provision") || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("Provision() error = %v, want refusal mentioning %q", err, tc.wantErr)
			}
			if len(e.fake.Created()) != 0 {
				t.Errorf("containers created: %v", e.fake.Created())
			}
		})
	}

	t.Run("approval of another engagement does not count", func(t *testing.T) {
		e := newEnv(t, runtimetest.New(), "")
		a, hashA := e.proposed(t, "coder-1")
		if err := e.svc.approve(ctx, a, hashA); err != nil {
			t.Fatal(err)
		}
		b, _ := e.proposed(t, "coder-1")
		en, err := e.svc.store.load(b)
		if err != nil {
			t.Fatal(err)
		}
		en.State = Approved
		if err := e.svc.store.save(en); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Provision(ctx, b); err == nil || !strings.Contains(err.Error(), "no PO approval") {
			t.Errorf("Provision(%s) error = %v; the approval of %s was accepted", b, err, a)
		}
	})

	t.Run("approval by a non-PO actor does not count", func(t *testing.T) {
		e := newEnv(t, runtimetest.New(), "")
		id, hash := e.proposed(t, "coder-1")
		en, err := e.svc.store.load(id)
		if err != nil {
			t.Fatal(err)
		}
		// The broker log writer accepts any valid actor; provisioning must
		// still insist the approval came from the PO.
		if _, err := e.log.Append(ctx, audit.Record{Engagement: id, Actor: audit.PMActor(id), Event: "manifest.approved",
			Data: map[string]any{"manifests_sha256": hash, "manifests": en.Proposal.Manifests}}); err != nil {
			t.Fatal(err)
		}
		en.State = Approved
		if err := e.svc.store.save(en); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Provision(ctx, id); err == nil || !strings.Contains(err.Error(), "no PO approval") {
			t.Errorf("Provision() error = %v; a PM approval was accepted", err)
		}
	})

	t.Run("tampered audit log refuses provisioning", func(t *testing.T) {
		e := newEnv(t, runtimetest.New(), "")
		id, hash := e.proposed(t, "coder-1")
		if err := e.svc.approve(ctx, id, hash); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(e.logPath)
		if err != nil {
			t.Fatal(err)
		}
		tampered := strings.Replace(string(b), "Fix the off-by-one", "Fix the off-by-two", 1)
		if err := os.WriteFile(e.logPath, []byte(tampered), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = e.svc.Provision(ctx, id)
		if err == nil || !strings.Contains(err.Error(), "audit chain broken") {
			t.Errorf("Provision() error = %v, want chain failure", err)
		}
		// Restore the log so the cleanup verify reflects the broker's own writes.
		if err := os.WriteFile(e.logPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
	})
}

// testerFrom renames a tester manifest and points its inputs_from at src.
func testerFrom(m []byte, name, src string) []byte {
	s := strings.Replace(string(m), "worker: tester-1", "worker: "+name, 1)
	return []byte(strings.Replace(s, "inputs_from: [coder-1]", "inputs_from: ["+src+"]", 1))
}

// coderWithInputs is a coder that also reads src's workspace.
func coderWithInputs(eng, worker, src string) []byte {
	s := strings.Replace(string(coderManifest(eng, worker)), "read: [baseline]", "read: [baseline, inputs]\ninputs_from: ["+src+"]", 1)
	return []byte(s)
}

func TestProposeRejects(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, runtimetest.New(), "")
	id := e.draft(t)
	tester := []byte(`engagement: ` + id + `
worker: tester-1
role: tester
model: claude-haiku-5-5
read: [baseline, inputs]
write: []
network: [proxy]
inputs_from: [coder-1]
ttl_minutes: 30
token_budget: 100000
purpose: Run the tests
`)
	tests := []struct {
		name      string
		manifests [][]byte
		wantErr   string
	}{
		{"none", nil, "at least one manifest"},
		{"wrong engagement", [][]byte{coderManifest("eng-0099", "coder-1")}, "manifest is for eng-0099"},
		{"duplicate worker", [][]byte{coderManifest(id, "coder-1"), coderManifest(id, "coder-1")}, "proposed twice"},
		{"over the ceiling", [][]byte{[]byte(strings.Replace(string(coderManifest(id, "coder-1")), "ttl_minutes: 90", "ttl_minutes: 999", 1))}, "exceeds profile"},
		{"not yaml", [][]byte{[]byte("{{")}, "manifest 1"},
		{"handoff from nobody", [][]byte{tester}, "coder-1, which is not in this proposal"},
		{"handoff from a reader", [][]byte{coderManifest(id, "coder-1"), tester, testerFrom(tester, "tester-2", "tester-1")}, "tester-1, which writes no workspace"},
		{"handoff cycle", [][]byte{
			coderWithInputs(id, "coder-1", "coder-2"), coderWithInputs(id, "coder-2", "coder-1"),
		}, "cycle"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := e.svc.Propose(ctx, id, audit.ActorPO, tt.manifests, "")
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Propose() error = %v, want ErrInvalid with %q", err, tt.wantErr)
			}
		})
	}
	if e.stateOf(t, id) != Draft {
		t.Errorf("state changed after rejected proposals")
	}

	noBrief, err := e.svc.Create(ctx, "toy", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Propose(ctx, noBrief.ID, audit.ActorPO, [][]byte{coderManifest(noBrief.ID, "coder-1")}, ""); !errors.Is(err, ErrState) {
		t.Errorf("Propose() without brief error = %v", err)
	}
}

func TestDenyAndRepropose(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, runtimetest.New(), "")
	id, hash := e.proposed(t, "coder-1")
	if _, err := e.svc.Deny(ctx, id, "too broad"); err != nil {
		t.Fatalf("Deny() error = %v", err)
	}
	if e.stateOf(t, id) != Draft {
		t.Fatal("not back to draft")
	}
	if _, err := e.svc.Approve(ctx, id, hash); !errors.Is(err, ErrState) {
		t.Errorf("Approve() of a denied proposal error = %v", err)
	}
	en, err := e.svc.Propose(ctx, id, audit.ActorPO, [][]byte{coderManifest(id, "coder-2")}, "")
	if err != nil {
		t.Fatal(err)
	}
	if en.Proposal.Number != 2 {
		t.Errorf("proposal number = %d, want 2", en.Proposal.Number)
	}
	if _, err := os.Stat(e.svc.store.manifestPath(id, 1, "coder-1")); err != nil {
		t.Errorf("denied manifest not kept: %v", err)
	}
	if _, err := e.svc.Deny(ctx, id, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("Deny() without reason error = %v", err)
	}
}

func TestSuspendAndTerminate(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, runtimetest.New(), "")
	id, hash := e.proposed(t, "coder-1", "coder-2")
	en, err := e.svc.Approve(ctx, id, hash)
	if err != nil {
		t.Fatal(err)
	}
	if en.Workers["coder-1"].UID == en.Workers["coder-2"].UID {
		t.Error("two workers share a uid")
	}
	if _, err := e.svc.Suspend(ctx, id, "coder-1", audit.ActorPO); err != nil {
		t.Fatalf("Suspend() error = %v", err)
	}
	if !e.fake.Get(en.Workers["coder-1"].Handle.ContainerID).Paused {
		t.Error("container not paused")
	}
	if _, err := e.svc.Suspend(ctx, id, "coder-1", audit.ActorPO); !errors.Is(err, ErrState) {
		t.Errorf("second Suspend() error = %v", err)
	}
	if _, err := e.svc.Suspend(ctx, id, "nobody", audit.ActorPO); !errors.Is(err, ErrNotFound) {
		t.Errorf("Suspend(nobody) error = %v", err)
	}
	// A suspended worker keeps the engagement running.
	e.fake.Exit(en.Workers["coder-2"].Handle.ContainerID, 1)
	waitFor(t, "coder-2 exit", func() bool {
		en, _ := e.svc.Get(id)
		return en.Workers["coder-2"].State == WorkerExited
	})
	if e.stateOf(t, id) != Running {
		t.Error("engagement left running while a worker is suspended")
	}
	if _, err := e.svc.Terminate(ctx, id, "coder-1", audit.ActorPO); err != nil {
		t.Fatalf("Terminate() error = %v", err)
	}
	if !e.fake.Get(en.Workers["coder-1"].Handle.ContainerID).Gone {
		t.Error("container not removed")
	}
	if e.stateOf(t, id) != InReview {
		t.Errorf("state = %s, want in_review", e.stateOf(t, id))
	}
	if _, err := e.svc.Terminate(ctx, id, "coder-1", audit.ActorPO); !errors.Is(err, ErrState) {
		t.Errorf("second Terminate() error = %v", err)
	}
}

func TestProvisionRollback(t *testing.T) {
	ctx := context.Background()
	fake := runtimetest.New()
	fake.FailWorker = "coder-2"
	e := newEnv(t, fake, "")
	id, hash := e.proposed(t, "coder-1", "coder-2")
	if _, err := e.svc.Approve(ctx, id, hash); err == nil {
		t.Fatal("Approve() succeeded with a failing worker")
	}
	if !fake.Get("c-" + id + "-coder-1").Gone {
		t.Error("coder-1 left running after a failed provisioning")
	}
	if e.stateOf(t, id) != Approved {
		t.Errorf("state = %s, want approved", e.stateOf(t, id))
	}
	if got := e.events(t, id); !slices.Contains(got, "broker worker.terminated") {
		t.Errorf("rollback not logged: %v", got)
	}
	if _, err := e.svc.Close(ctx, id); err != nil {
		t.Errorf("Close() after failed provisioning: %v", err)
	}
}

func TestUIDAllocation(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, runtimetest.New(), "")
	seen := map[int]bool{}
	for range 3 {
		id, hash := e.proposed(t, "coder-1", "coder-2", "coder-3")
		en, err := e.svc.Approve(ctx, id, hash)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range en.Workers {
			if seen[w.UID] || w.UID < 70000 || w.UID > 70009 {
				t.Errorf("uid %d reused or out of range", w.UID)
			}
			seen[w.UID] = true
		}
	}
	// Nine of ten UIDs are active; a proposal of two must fail cleanly.
	id, hash := e.proposed(t, "coder-1", "coder-2")
	if _, err := e.svc.Approve(ctx, id, hash); err == nil || !strings.Contains(err.Error(), "no free uid") {
		t.Errorf("Approve() error = %v, want uid exhaustion", err)
	}
	// Closing an engagement frees its UIDs.
	if _, err := e.svc.Close(ctx, "eng-0001"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Close(ctx, id); err != nil {
		t.Fatal(err)
	}
	id, hash = e.proposed(t, "coder-1", "coder-2")
	if _, err := e.svc.Approve(ctx, id, hash); err != nil {
		t.Errorf("Approve() after freeing uids: %v", err)
	}
}

func TestBrief(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, runtimetest.New(), "")
	en, err := e.svc.Create(ctx, "toy", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "  \n", "\x1b[2Jcleared", "hidden \u202e text", strings.Repeat("x", MaxBriefLen+1)} {
		if _, err := e.svc.SetBrief(ctx, en.ID, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("SetBrief(%q) error = %v", bad[:min(len(bad), 20)], err)
		}
	}
	if _, err := e.svc.SetBrief(ctx, en.ID, "Line one\n\tLine two"); err != nil {
		t.Errorf("multi-line brief rejected: %v", err)
	}
}

func TestCreateRejects(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, runtimetest.New(), "")
	for _, tc := range []struct{ repo, rev, wantErr string }{
		{"../etc", "HEAD", "invalid"},
		{"missing", "HEAD", "not found"},
		{"toy", "--upload-pack=x", "invalid"},
		{"toy", "no-such-branch", "resolve"},
	} {
		if _, err := e.svc.Create(ctx, tc.repo, tc.rev); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("Create(%q, %q) error = %v", tc.repo, tc.rev, err)
		}
	}
}

func TestReconcileAfterRestart(t *testing.T) {
	ctx := context.Background()
	fake := runtimetest.New()
	e := newEnv(t, fake, "")
	id, hash := e.proposed(t, "coder-1")
	en, err := e.svc.Approve(ctx, id, hash)
	if err != nil {
		t.Fatal(err)
	}
	// The broker stops; the worker finishes while nobody watches.
	e.svc.Shutdown()
	fake.Exit(en.Workers["coder-1"].Handle.ContainerID, 3)

	svc, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	en, err = svc.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if en.State != InReview || *en.Workers["coder-1"].ExitCode != 3 {
		t.Errorf("after restart: state %s, worker %+v", en.State, en.Workers["coder-1"])
	}
}

func TestCloseFromEveryState(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, runtimetest.New(), "")
	draft := e.draft(t)
	proposed, _ := e.proposed(t, "coder-1")
	running, hash := e.proposed(t, "coder-1")
	if _, err := e.svc.Approve(ctx, running, hash); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{draft, proposed, running} {
		en, err := e.svc.Close(ctx, id)
		if err != nil {
			t.Fatalf("Close(%s) error = %v", id, err)
		}
		if en.State != Closed {
			t.Errorf("%s state = %s", id, en.State)
		}
		for _, w := range en.Workers {
			if w.State.active() {
				t.Errorf("%s/%s still %s", id, w.Name, w.State)
			}
		}
		if _, err := e.svc.Close(ctx, id); !errors.Is(err, ErrState) {
			t.Errorf("second Close(%s) error = %v", id, err)
		}
	}
}

// TestImageTable: the broker runs the image its table maps the catalog
// name to, records both in the audit log, and tells Active apart.
func TestImageTable(t *testing.T) {
	const ref = "ghcr.io/lawi22/adim-agent-go@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	e := newEnvWith(t, runtimetest.New(), "", func(c *Config) {
		c.Images = map[string]string{"adim/agent-go": ref}
	})
	id, hash := e.proposed(t, "coder-1")
	en, err := e.svc.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if en.Active() {
		t.Error("a proposed engagement is not active")
	}
	en, err = e.svc.Approve(context.Background(), id, hash)
	if err != nil {
		t.Fatal(err)
	}
	if !en.Active() {
		t.Error("an engagement with a running worker is active")
	}
	if got := e.fake.Get(en.Workers["coder-1"].Handle.ContainerID).Spec.Image; got != ref {
		t.Errorf("ran image %q, want %q", got, ref)
	}
	found := false
	if _, err := audit.ReadFile(e.logPath, func(x audit.Entry) error {
		if x.Event == "worker.provisioned" {
			var d struct {
				Image    string `json:"image"`
				ImageRef string `json:"image_ref"`
			}
			if err := json.Unmarshal(x.Data, &d); err != nil {
				return err
			}
			found = d.Image == "adim/agent-go" && d.ImageRef == ref
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Error("worker.provisioned does not record the catalog image and the reference run")
	}
}
