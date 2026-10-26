package engagement

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/pmapi"
)

// poRoutes are every route of the PO API, as on pm.sock they must all be
// refused.
var poRoutes = []struct{ method, path string }{
	{"POST", "/v1/engagements"},
	{"GET", "/v1/engagements"},
	{"GET", "/v1/engagements/%s"},
	{"PUT", "/v1/engagements/%s/brief"},
	{"POST", "/v1/engagements/%s/proposal"},
	{"GET", "/v1/engagements/%s/proposal"},
	{"POST", "/v1/engagements/%s/approve"},
	{"POST", "/v1/engagements/%s/deny"},
	{"POST", "/v1/engagements/%s/workers/coder-1/suspend"},
	{"POST", "/v1/engagements/%s/workers/coder-1/terminate"},
	{"POST", "/v1/engagements/%s/close"},
	{"POST", "/v1/engagements/%s/amendment"},
	{"GET", "/v1/engagements/%s/amendment"},
	{"POST", "/v1/engagements/%s/amendment/approve"},
	{"POST", "/v1/engagements/%s/amendment/deny"},
	{"GET", "/v1/engagements/%s/review"},
	{"POST", "/v1/engagements/%s/review/recheck"},
	{"POST", "/v1/engagements/%s/promote"},
	{"POST", "/v1/engagements/%s/reject"},
	{"GET", "/v1/engagements/%s/pm"},
	{"POST", "/v1/engagements/%s/pm/approve"},
	// GET /v1/audit is also a PM call; on pm.sock it returns only this
	// engagement's entries (see TestPMFlow).
	{"POST", "/v1/audit"},
	{"GET", "/v1/repos"},
	{"GET", "/v1/events"},
	// The proxy's calls, and anything else.
	{"POST", "/v1/authorize"},
	{"POST", "/v1/record"},
	{"POST", "/v1/workers/coder-1/resume"},
	{"DELETE", "/v1/proposal"},
	{"GET", "/v1/report"},
	{"POST", "/v1/status"},
	{"GET", "/"},
}

// TestInvariant7 sends every call the PM may not make to a real PM
// socket. Each is refused with 403 and logged as an access.denied the
// broker recorded; nothing changes. The calls the PM may make work, and
// only on its own engagement.
func TestInvariant7(t *testing.T) {
	ctx := context.Background()
	e, _, socks := pmEnv(t)
	id, _ := e.startPM(t)
	socks.mu.Lock()
	path := socks.paths[id]
	socks.mu.Unlock()
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}}}
	before, _ := e.svc.Get(id)

	for _, rt := range poRoutes {
		p := strings.ReplaceAll(rt.path, "%s", id)
		req, err := http.NewRequestWithContext(ctx, rt.method, "http://adimd"+p, strings.NewReader(`{"manifests_sha256":"x","reason":"x","feedback":"x"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s on pm.sock: %d, want 403", rt.method, p, resp.StatusCode)
		}
	}
	var refused int
	_, err := audit.ReadFile(e.logPath, func(en audit.Entry) error {
		if en.Event != "access.denied" || en.Engagement != id {
			return nil
		}
		var d map[string]any
		_ = json.Unmarshal(en.Data, &d)
		if en.Actor == audit.ActorBroker && d["reported_by"] == "broker" && d["worker"] == "pm" {
			refused++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if refused != len(poRoutes) {
		t.Errorf("%d refusals logged for %d refused calls", refused, len(poRoutes))
	}
	after, _ := e.svc.Get(id)
	if after.State != before.State || after.Proposal != nil {
		t.Errorf("a refused call changed the engagement: %s, %+v", after.State, after.Proposal)
	}

	// Allowed calls work, on this engagement only.
	pm := pmapi.NewClient(path)
	if st, err := pm.Status(ctx); err != nil || st.Engagement != id {
		t.Errorf("status: %+v, %v", st, err)
	}
	other, _ := e.approved(t, func(id string) [][]byte { return [][]byte{coderManifest(id, "coder-1")} })
	if _, err := pm.Suspend(ctx, "coder-1"); err == nil {
		t.Error("the PM suspended a worker of another engagement")
	}
	if en, _ := e.svc.Get(other); en.Workers["coder-1"].State != WorkerRunning {
		t.Errorf("another engagement's worker is %s", en.Workers["coder-1"].State)
	}
}
