package engagement

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/pmapi"
	"github.com/lawi22/adim/internal/runtime"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
)

// pmSockets serves PM sockets at short paths: macOS limits unix socket
// paths to 104 bytes, which t.TempDir often exceeds.
type pmSockets struct {
	dir   string
	mu    sync.Mutex
	paths map[string]string
}

func newPMSockets(t *testing.T) *pmSockets {
	t.Helper()
	dir, err := os.MkdirTemp("", "pm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return &pmSockets{dir: dir, paths: map[string]string{}}
}

func (p *pmSockets) listen(id string, _ int) (net.Listener, error) {
	path := filepath.Join(p.dir, id+".sock")
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.paths[id] = path
	p.mu.Unlock()
	return ln, nil
}

func (p *pmSockets) client(t *testing.T, id string) *pmapi.Client {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	path, ok := p.paths[id]
	if !ok {
		t.Fatalf("no PM socket for %s", id)
	}
	return pmapi.NewClient(path)
}

func pmEnv(t *testing.T) (*env, *runtimetest.Fake, *pmSockets) {
	t.Helper()
	fake := runtimetest.New()
	socks := newPMSockets(t)
	e := newEnvWith(t, fake, "", func(c *Config) {
		c.ListenPM = socks.listen
		c.PMPoll = 5 * time.Millisecond
	})
	fake.CheckFunc = fakeChecks(e.state)
	return e, fake, socks
}

// startPM drafts an engagement and starts its PM.
func (e *env) startPM(t *testing.T) (string, *Engagement) {
	t.Helper()
	id := e.draft(t)
	v, err := e.svc.PM(id)
	if err != nil {
		t.Fatal(err)
	}
	en, err := e.svc.ApprovePM(context.Background(), id, v.Hash)
	if err != nil {
		t.Fatal(err)
	}
	return id, en
}

func TestPMStart(t *testing.T) {
	ctx := context.Background()
	e, fake, _ := pmEnv(t)
	id := e.draft(t)
	v, err := e.svc.PM(id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v.BlastRadius, "Blast radius for "+id+"/pm") || !strings.Contains(v.BlastRadius, "sandboxes: read-only view of every sandbox") {
		t.Errorf("PM blast radius:\n%s", v.BlastRadius)
	}
	if _, err := e.svc.ApprovePM(ctx, id, "not-the-hash"); !errors.Is(err, ErrState) {
		t.Errorf("ApprovePM with a wrong hash: %v", err)
	}
	if len(fake.Created()) != 0 {
		t.Fatal("a PM started without approval")
	}
	en, err := e.svc.ApprovePM(ctx, id, v.Hash)
	if err != nil {
		t.Fatal(err)
	}
	pm := en.PM
	if pm == nil || pm.State != WorkerRunning || pm.UID < runtime.MinUID || pm.Model != "claude-opus-5-5" {
		t.Fatalf("PM = %+v", pm)
	}
	spec := fake.Get(pm.Handle.ContainerID).Spec
	wantMounts := []runtime.Mount{
		{Subpath: "sandboxes/" + id + "/baseline", Target: runtime.TargetBaseline, ReadOnly: true},
		{Subpath: "sandboxes/" + id, Target: runtime.TargetSandboxes, ReadOnly: true},
		{Subpath: "pm/" + id, Target: runtime.TargetPMSocket, ReadOnly: true},
	}
	if !slices.Equal(spec.Mounts, wantMounts) {
		t.Errorf("PM mounts = %+v", spec.Mounts)
	}
	if spec.Env["ADIM_ROLE"] != "pm" || spec.Env["ADIM_PM_SOCKET"] != pmapi.SocketPath || spec.Env["ADIM_PROXY_TOKEN"] == "" {
		t.Errorf("PM env = %v", spec.Env)
	}
	if _, err := e.svc.ApprovePM(ctx, id, v.Hash); !errors.Is(err, ErrState) {
		t.Errorf("second PM: %v", err)
	}
	events := strings.Join(e.events(t, id), "\n")
	if !strings.Contains(events, "po pm.approved\nbroker worker.provisioned") {
		t.Errorf("events:\n%s", events)
	}

	// The PM's calls go through the proxy ledger like a worker's.
	g, err := e.svc.AuthorizeCall(ctx, CallRequest{TokenHash: HashToken(spec.Env["ADIM_PROXY_TOKEN"]), Model: "claude-opus-5-5"})
	if err != nil || g.Worker != "pm" {
		t.Errorf("PM call: %+v, %v", g, err)
	}

	// A proposal cannot staff a second PM.
	pmLike := strings.Replace(string(coderManifest(id, "coder-1")), "worker: coder-1", "worker: pm", 1)
	if _, err := e.svc.Propose(ctx, id, audit.PMActor(id), [][]byte{[]byte(pmLike)}, ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("proposal of a worker named pm: %v", err)
	}
}

// TestPMFlow drives an engagement entirely from the PM's socket, with
// the PO approving: propose, a denial, a new proposal, review, a report,
// a rejection that restarts the PM, and the close.
func TestPMFlow(t *testing.T) {
	ctx := context.Background()
	e, fake, socks := pmEnv(t)
	id, _ := e.startPM(t)
	pm := socks.client(t, id)

	st, err := pm.Status(ctx)
	if err != nil || st.State != "draft" || st.Brief == "" || !strings.Contains(st.Catalog, "profiles: coder") {
		t.Fatalf("status = %+v, %v", st, err)
	}
	ms := []string{string(coderManifest(id, "coder-1")), string(testerManifest(id))}
	if _, err := pm.Propose(ctx, pmapi.ProposeRequest{Manifests: ms, Rationale: "a coder and a tester"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Deny(ctx, id, "Give the coder a smaller budget."); err != nil {
		t.Fatal(err)
	}
	res, err := pm.Wait(ctx, pmapi.WaitRequest{For: pmapi.WaitReview, TimeoutSeconds: 5})
	if err != nil || res.TimedOut || res.Status.State != "draft" || res.Status.Denial != "Give the coder a smaller budget." {
		t.Fatalf("wait after the denial: %+v, %v", res, err)
	}
	ms[0] = strings.Replace(ms[0], "token_budget: 300000", "token_budget: 200000", 1)
	st, err = pm.Propose(ctx, pmapi.ProposeRequest{Manifests: ms, Rationale: "smaller budget"})
	if err != nil || st.State != "proposed" || st.Denial != "" {
		t.Fatalf("second proposal: %+v, %v", st, err)
	}
	p, _ := e.svc.Get(id)
	if _, err := e.svc.Approve(ctx, id, p.Proposal.Hash); err != nil {
		t.Fatal(err)
	}
	// A report before the review is refused.
	if _, err := pm.Report(ctx, pmapi.Report{Summary: "s", Claims: []pmapi.Claim{{Text: "t", Cites: []uint64{1}}}}); err == nil {
		t.Error("report accepted while running")
	}
	writeFiles(t, e.workspace(id, "coder-1"), map[string]string{"pager/pager.go": "package pager // fixed\n"})
	e.exit(t, id, "coder-1", 0)
	e.exit(t, id, "tester-1", 0)
	res, err = pm.Wait(ctx, pmapi.WaitRequest{For: pmapi.WaitReview, TimeoutSeconds: 5})
	if err != nil || res.TimedOut || res.Status.State != "in_review" || len(res.Status.Review.Checks) != 4 {
		t.Fatalf("wait for review: %+v, %v", res, err)
	}

	// The PM sees only its engagement's entries.
	other := e.draft(t)
	page, err := pm.Audit(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	var proposed, approved uint64
	for _, en := range page.Entries {
		if strings.Contains(string(en.Data), other) {
			t.Errorf("the PM sees %s's entry #%d", other, en.Seq)
		}
		switch en.Event {
		case "proposal.submitted":
			proposed = en.Seq
		case "manifest.approved":
			approved = en.Seq
		}
	}
	if proposed == 0 || approved == 0 {
		t.Fatalf("audit page lacks the proposal or approval: %+v", page.Entries)
	}
	var otherSeq uint64
	_, _ = audit.ReadFile(e.logPath, func(en audit.Entry) error {
		if en.Engagement == other {
			otherSeq = en.Seq
		}
		return nil
	})
	rr, err := pm.Report(ctx, pmapi.Report{Summary: "The coder fixed the pager; the tester ran the suite.", Claims: []pmapi.Claim{
		{Text: "The PO approved a coder and a tester.", Cites: []uint64{proposed, approved}},
		{Text: "A claim citing an entry of another engagement.", Cites: []uint64{otherSeq}},
		{Text: "A claim citing nothing that exists.", Cites: []uint64{99999}},
		{Text: "A claim without a citation.", Cites: nil},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if rr.Claims != 4 || rr.Uncited != 1 || rr.Unresolved != 2 {
		t.Errorf("report result = %+v", rr)
	}
	v, err := e.svc.Review(id)
	if err != nil {
		t.Fatal(err)
	}
	if v.Report == nil || v.Report.Claims[0].Flag != "" || v.Report.Claims[0].Cites[1].Event != "manifest.approved" ||
		v.Report.Claims[1].Flag != FlagUnresolved || v.Report.Claims[3].Flag != FlagUncited {
		t.Errorf("review report = %+v", v.Report)
	}
	if _, err := pm.Report(ctx, pmapi.Report{Summary: "again", Claims: []pmapi.Claim{{Text: "t", Cites: []uint64{1}}}}); err == nil {
		t.Error("a second report on the same iteration was accepted")
	}
	if !strings.Contains(strings.Join(e.events(t, id), "\n"), audit.PMActor(id)+" report.submitted") {
		t.Error("no report.submitted by the PM")
	}

	// The PM finishes; a rejection starts it again with the feedback.
	en, _ := e.svc.Get(id)
	first := en.PM.Handle.ContainerID
	fake.Exit(first, 0)
	waitFor(t, "the PM to exit", func() bool { en, _ := e.svc.Get(id); return en.PM.State == WorkerExited })
	en, err = e.svc.Reject(ctx, id, "Add a test for an empty list.")
	if err != nil {
		t.Fatal(err)
	}
	if en.PM.State != WorkerRunning || en.PM.Handle.ContainerID == first {
		t.Fatalf("PM after reject: %+v", en.PM)
	}
	if env := fake.Get(en.PM.Handle.ContainerID).Spec.Env; env["ADIM_FEEDBACK"] != "Add a test for an empty list." || env["ADIM_ITERATION"] != "2" {
		t.Errorf("restarted PM env: %v", env)
	}
	pm = socks.client(t, id)
	if st, err := pm.Status(ctx); err != nil || st.Iteration != 2 || st.Reported {
		t.Errorf("status after reject: %+v, %v", st, err)
	}

	if _, err := e.svc.Close(ctx, id); err != nil {
		t.Fatal(err)
	}
	if c := fake.Get(en.PM.Handle.ContainerID); !c.Gone {
		t.Error("the PM container survived the close")
	}
	if _, err := pm.Status(ctx); err == nil {
		t.Error("the PM socket is still served after the close")
	}
}

func TestPMTimeLimit(t *testing.T) {
	clk := newClock()
	fake := runtimetest.New()
	socks := newPMSockets(t)
	e := newEnvWith(t, fake, "", func(c *Config) { c.Now, c.ListenPM = clk.Now, socks.listen })
	id, en := e.startPM(t)
	clk.Add(241 * time.Minute)
	if err := e.svc.EnforceLimits(); err != nil {
		t.Fatal(err)
	}
	if !fake.Get(en.PM.Handle.ContainerID).Paused {
		t.Error("the PM was not suspended at its time limit")
	}
	en, _ = e.svc.Get(id)
	if en.PM.State != WorkerSuspended {
		t.Errorf("PM state = %s", en.PM.State)
	}
}

// TestPMRestartsAfterLateExit: when the PO rejects while the PM is still
// finishing its report, the PM starts again for the new iteration once it
// exits.
func TestPMRestartsAfterLateExit(t *testing.T) {
	ctx := context.Background()
	e, fake, socks := pmEnv(t)
	id, _ := e.startPM(t)
	pm := socks.client(t, id)
	if _, err := pm.Propose(ctx, pmapi.ProposeRequest{Manifests: []string{string(coderManifest(id, "coder-1"))}, Rationale: "r"}); err != nil {
		t.Fatal(err)
	}
	en, _ := e.svc.Get(id)
	if _, err := e.svc.Approve(ctx, id, en.Proposal.Hash); err != nil {
		t.Fatal(err)
	}
	e.exit(t, id, "coder-1", 0)
	e.reviewed(t, id)
	en, err := e.svc.Reject(ctx, id, "again")
	if err != nil {
		t.Fatal(err)
	}
	first := en.PM.Handle.ContainerID
	if en.PM.State != WorkerRunning || en.PM.Iteration != 0 {
		t.Fatalf("PM during reject: %+v", en.PM)
	}
	fake.Exit(first, 0)
	waitFor(t, "the PM to restart", func() bool {
		en, _ := e.svc.Get(id)
		return en.PM.Handle.ContainerID != first && en.PM.State == WorkerRunning && en.PM.Iteration == 2
	})
}
