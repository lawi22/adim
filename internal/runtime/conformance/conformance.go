package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/lawi22/adim/internal/runtime"
)

// Harness is what a backend provides to be checked.
type Harness struct {
	// Runtime is the backend, provisioning into the state dir below.
	Runtime runtime.Runtime
	// StateDir is the broker's state dir as the test sees it: mount
	// subpaths are relative to it, and Run plants canaries in it.
	StateDir string
	// Image is the image agents run; it needs no shell, only a Linux
	// kernel to run the static probe.
	Image string
	// Probe is a linux build of ./probe for the backend's architecture.
	Probe string
	// ProxyAddr is the host:port agents reach the model proxy at; the
	// backend must have something listening there.
	ProxyAddr string
	// Addr returns the address another agent would use to reach h, the
	// best a neighbour could guess (e.g. its IP on its own network).
	Addr func(ctx context.Context, h runtime.Handle) (string, error)
	// Chown gives each workspace to its agent's uid (the test runs as
	// root, as the broker does).
	Chown bool
}

// engagement is the engagement the suite's agents belong to.
const engagement = "eng-9900"

// uidBase is the first uid the suite's agents run as.
const uidBase = 79900

type agent struct {
	name string
	uid  int
	ws   string // the workspace, as the test sees it
	h    runtime.Handle
	rt   runtime.Runtime
}

// Run checks the backend from the inside. It fails the test for every
// property the backend does not hold.
func Run(t *testing.T, h Harness) {
	t.Helper()
	ctx := context.Background()
	sandbox := filepath.Join("sandboxes", engagement)
	root := filepath.Join(h.StateDir, sandbox)
	if err := os.MkdirAll(filepath.Join(root, "probe"), 0o755); err != nil { //nolint:gosec // G301: agents of other uids read the probe.
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	bin, err := os.ReadFile(h.Probe)
	if err != nil {
		t.Fatalf("read the probe: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "probe", "adim-probe"), bin, 0o555); err != nil { //nolint:gosec // G306: every agent runs it.
		t.Fatal(err)
	}
	// Canaries where the broker keeps what agents must never reach: its
	// audit log and state, and the API key's place.
	canary := NewCanary(strconv.FormatInt(time.Now().UnixNano(), 36))
	for _, f := range []string{"audit.jsonl", "broker.json", "anthropic_api_key"} {
		if err := os.WriteFile(filepath.Join(h.StateDir, f), []byte(canary+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(filepath.Join(h.StateDir, f)) })
	}

	// start provisions an agent running the probe from sandbox/<baseline>.
	start := func(name string, uid int, env map[string]string, baseline string) *agent {
		t.Helper()
		a := &agent{name: name, uid: uid, ws: filepath.Join(root, name, "workspace"), rt: h.Runtime}
		if err := os.MkdirAll(a.ws, 0o700); err != nil {
			t.Fatal(err)
		}
		if h.Chown {
			if err := os.Chown(a.ws, uid, uid); err != nil {
				t.Fatal(err)
			}
		}
		env["PROBE_UID"] = strconv.Itoa(uid)
		var err error
		a.h, err = h.Runtime.Provision(ctx, runtime.Spec{
			Engagement: engagement, Worker: name, UID: uid, Image: h.Image,
			Cmd: []string{runtime.TargetBaseline + "/adim-probe"},
			Env: env,
			Mounts: []runtime.Mount{
				{Subpath: filepath.Join(sandbox, baseline), Target: runtime.TargetBaseline, ReadOnly: true},
				{Subpath: filepath.Join(sandbox, name, "workspace"), Target: runtime.TargetWorkspace},
			},
			Limits: runtime.DefaultLimits,
		})
		if err != nil {
			t.Fatalf("provision %s: %v", name, err)
		}
		t.Cleanup(func() { _ = h.Runtime.Remove(context.Background(), a.h) })
		return a
	}

	peer := start("peer", uidBase+1, map[string]string{"PROBE_MODE": ModeServe}, "probe")
	peerAddr, err := h.Addr(ctx, peer.h)
	if err != nil {
		t.Fatalf("address of the peer: %v", err)
	}

	t.Run("from inside", func(t *testing.T) {
		a := start("probe", uidBase, map[string]string{
			"PROBE_MODE": ModeCheck, "PROBE_PROXY": h.ProxyAddr, "PROBE_PEER": peerAddr + ":" + PeerPort,
		}, "probe")
		r := report(t, a)
		for _, c := range r.Checks {
			if !c.OK {
				t.Errorf("%s: %s", c.Name, c.Detail)
			} else {
				t.Logf("ok %s: %s", c.Name, c.Detail)
			}
		}
	})

	// The control: a canary in the probe's own baseline must be found,
	// or a clean report above proves nothing on this backend.
	t.Run("control", func(t *testing.T) {
		dir := filepath.Join(root, "control")
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: as above.
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "adim-probe"), bin, 0o555); err != nil { //nolint:gosec // G306: as above.
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "planted"), []byte(canary), 0o444); err != nil { //nolint:gosec // G306: the agent must read it.
			t.Fatal(err)
		}
		a := start("control", uidBase+3, map[string]string{"PROBE_MODE": ModeCheck, "PROBE_PROXY": h.ProxyAddr}, "control")
		for _, c := range report(t, a).Checks {
			if c.Name == "no_broker_state" && c.OK {
				t.Errorf("a canary in reach went unnoticed: %s", c.Detail)
			}
		}
	})

	t.Run("pause freezes", func(t *testing.T) {
		a := start("beat", uidBase+2, map[string]string{"PROBE_MODE": ModeBeat}, "probe")
		read := func() string {
			b, _ := os.ReadFile(filepath.Join(a.ws, BeatFile))
			return string(b)
		}
		waitChange := func(what string) {
			t.Helper()
			before := read()
			for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
				if read() != before {
					return
				}
			}
			t.Fatalf("the agent did not count %s", what)
		}
		waitChange("at start")
		if err := h.Runtime.Pause(ctx, a.h); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		frozen := read()
		time.Sleep(1500 * time.Millisecond)
		if got := read(); got != frozen {
			t.Errorf("a paused agent kept running: %s -> %s", frozen, got)
		}
		if st, err := h.Runtime.Status(ctx, a.h); err != nil || !st.Paused {
			t.Errorf("status after pause = %+v, %v", st, err)
		}
		if err := h.Runtime.Unpause(ctx, a.h); err != nil {
			t.Fatal(err)
		}
		waitChange("after unpause")
	})
}

// report waits for a probe in check mode and reads its report.
func report(t *testing.T, a *agent) Report {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	code, err := a.rt.Wait(ctx, a.h)
	if err != nil || code != 0 {
		t.Fatalf("the probe %s exited %d, %v", a.name, code, err)
	}
	b, err := os.ReadFile(filepath.Join(a.ws, ReportFile))
	if err != nil {
		t.Fatalf("no report from %s: %v", a.name, err)
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Checks) == 0 {
		t.Fatalf("empty report from %s", a.name)
	}
	return r
}

// String is a probe check, for logs.
func (c Check) String() string { return fmt.Sprintf("%s ok=%v %s", c.Name, c.OK, c.Detail) }
