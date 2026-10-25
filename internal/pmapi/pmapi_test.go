package pmapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBackend records what reached it.
type fakeBackend struct {
	mu        sync.Mutex
	status    Status
	calls     []string
	forbidden []string
}

func (f *fakeBackend) note(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *fakeBackend) set(fn func(*Status)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(&f.status)
}

func (f *fakeBackend) Status(context.Context) (*Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.status
	return &st, nil
}
func (f *fakeBackend) Audit(_ context.Context, after uint64, _ int) (*AuditPage, error) {
	f.note("audit")
	return &AuditPage{Entries: []AuditEntry{{Seq: after + 1, Event: "brief.set", Data: []byte(`{}`)}}}, nil
}
func (f *fakeBackend) Propose(ctx context.Context, req ProposeRequest) (*Status, error) {
	f.note("propose " + req.Rationale)
	return f.Status(ctx)
}
func (f *fakeBackend) Amend(ctx context.Context, _ AmendRequest) (*Status, error) {
	f.note("amend")
	return f.Status(ctx)
}
func (f *fakeBackend) Suspend(ctx context.Context, w string) (*Status, error) {
	f.note("suspend " + w)
	return f.Status(ctx)
}
func (f *fakeBackend) Terminate(ctx context.Context, w string) (*Status, error) {
	f.note("terminate " + w)
	return f.Status(ctx)
}
func (f *fakeBackend) Report(_ context.Context, r Report) (*ReportResult, error) {
	f.note("report")
	return &ReportResult{Claims: len(r.Claims)}, nil
}
func (f *fakeBackend) Forbidden(_ context.Context, method, path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forbidden = append(f.forbidden, method+" "+path)
}

func serve(t *testing.T) (*fakeBackend, *httptest.Server) {
	t.Helper()
	b := &fakeBackend{status: Status{Engagement: "eng-0001", State: "draft", Version: "v1"}}
	srv := httptest.NewServer(NewServer(b, nil, 5*time.Millisecond))
	t.Cleanup(srv.Close)
	return b, srv
}

func call(t *testing.T, srv *httptest.Server, method, path, body string) int {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestAllowedCalls(t *testing.T) {
	b, srv := serve(t)
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/v1/status", ""},
		{"GET", "/v1/audit?after=3", ""},
		{"POST", "/v1/proposal", `{"manifests":["x"],"rationale":"r"}`},
		{"POST", "/v1/amendment", `{"manifest":"x","rationale":"r"}`},
		{"POST", "/v1/workers/coder-1/suspend", `{}`},
		{"POST", "/v1/workers/coder-1/terminate", `{}`},
		{"POST", "/v1/report", `{"summary":"s","claims":[{"text":"t","cites":[1]}]}`},
		{"POST", "/v1/wait", `{"for":"change","timeout_seconds":1}`},
	} {
		if code := call(t, srv, c.method, c.path, c.body); code != http.StatusOK {
			t.Errorf("%s %s: %d", c.method, c.path, code)
		}
	}
	want := "audit,propose r,amend,suspend coder-1,terminate coder-1,report"
	if got := strings.Join(b.calls, ","); got != want || len(b.forbidden) != 0 {
		t.Errorf("calls = %s, forbidden %v", got, b.forbidden)
	}
}

// TestForbidden: every request that is not an allowed call is refused and
// recorded, whatever its method or path.
func TestForbidden(t *testing.T) {
	b, srv := serve(t)
	paths := []struct{ method, path string }{
		{"POST", "/v1/status"},
		{"DELETE", "/v1/proposal"},
		{"GET", "/v1/proposal"},
		{"PUT", "/v1/report"},
		{"POST", "/v1/workers/coder-1/resume"},
		{"POST", "/v1/workers/coder-1/suspend/extra"},
		{"POST", "/v1/workers/suspend"},
		{"POST", "/v1/engagements/eng-0001/approve"},
		{"POST", "/v1/engagements/eng-0001/promote"},
		{"POST", "/v1/engagements/eng-0001/pm/approve"},
		{"POST", "/v1/engagements/eng-0001/amendment/approve"},
		{"GET", "/v1/audit/../status"},
		{"GET", "/v1/engagements"},
		{"POST", "/v1/authorize"},
		{"GET", "/"},
	}
	for _, p := range paths {
		if code := call(t, srv, p.method, p.path, "{}"); code != http.StatusForbidden {
			t.Errorf("%s %s: %d, want 403", p.method, p.path, code)
		}
	}
	if len(b.forbidden) != len(paths) || len(b.calls) != 0 {
		t.Errorf("recorded %d refusals for %d requests; calls %v", len(b.forbidden), len(paths), b.calls)
	}
}

func TestWait(t *testing.T) {
	b, srv := serve(t)
	c := &Client{hc: srv.Client()}
	c.hc.Transport = &rewrite{base: srv.URL, rt: http.DefaultTransport}
	ctx := context.Background()
	if _, err := c.Status(ctx); err != nil {
		t.Fatal(err)
	}
	// Nothing changed since the PM last looked: the wait times out.
	res, err := c.Wait(ctx, WaitRequest{For: WaitChange, TimeoutSeconds: 1})
	if err != nil || !res.TimedOut {
		t.Fatalf("wait without a change: %+v, %v", res, err)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		b.set(func(s *Status) { s.State, s.Version = "proposed", "v2" })
	}()
	res, err = c.Wait(ctx, WaitRequest{For: WaitChange, TimeoutSeconds: 5})
	if err != nil || res.TimedOut || res.Status.State != "proposed" {
		t.Fatalf("wait for a change: %+v, %v", res, err)
	}
	// "review" ignores changes that need nothing from the PM.
	go func() {
		time.Sleep(30 * time.Millisecond)
		b.set(func(s *Status) { s.State, s.Version = "running", "v3" })
		time.Sleep(30 * time.Millisecond)
		b.set(func(s *Status) { s.State, s.Review, s.Version = "in_review", &Review{State: "checking"}, "v4" })
		time.Sleep(30 * time.Millisecond)
		b.set(func(s *Status) { s.Review, s.Version = &Review{State: "done"}, "v5" })
	}()
	res, err = c.Wait(ctx, WaitRequest{For: WaitReview, TimeoutSeconds: 5})
	if err != nil || res.TimedOut || res.Status.Version != "v5" {
		t.Fatalf("wait for review: %+v, %v", res, err)
	}
	if _, err := c.Wait(ctx, WaitRequest{For: "forever"}); err == nil {
		t.Error("wait for an unknown condition accepted")
	}
}

// rewrite sends the client's fixed "http://adimd" URLs to the test server.
type rewrite struct {
	base string
	rt   http.RoundTripper
}

func (r *rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	u := *req.URL
	u.Scheme, u.Host = "http", strings.TrimPrefix(r.base, "http://")
	req = req.Clone(req.Context())
	req.URL = &u
	return r.rt.RoundTrip(req)
}

func TestNeedsPM(t *testing.T) {
	for _, tt := range []struct {
		st   Status
		want bool
	}{
		{Status{State: "draft"}, true},
		{Status{State: "proposed"}, false},
		{Status{State: "running"}, false},
		{Status{State: "in_review", Review: &Review{State: "checking"}}, false},
		{Status{State: "in_review", Review: &Review{State: "done"}}, true},
		{Status{State: "in_review", Review: &Review{State: "done"}, Reported: true}, false},
		{Status{State: "closed"}, true},
	} {
		if got := NeedsPM(&tt.st); got != tt.want {
			t.Errorf("NeedsPM(%+v) = %v", tt.st, got)
		}
	}
}
