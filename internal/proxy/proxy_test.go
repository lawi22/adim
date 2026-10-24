package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lawi22/adim/internal/proxyapi"
)

const (
	goodToken = "adim_good"
	model     = "claude-sonnet-5-5"
)

// fakeBroker grants goodToken a budget and records what it is told.
type fakeBroker struct {
	mu          sync.Mutex
	remaining   int64
	authorized  []proxyapi.AuthorizeRequest
	recorded    []proxyapi.RecordRequest
	recordFails int // fail this many Record calls first
	down        bool
}

func (b *fakeBroker) Authorize(_ context.Context, req proxyapi.AuthorizeRequest) (*proxyapi.Grant, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.authorized = append(b.authorized, req)
	switch {
	case b.down:
		return nil, errors.New("dial unix: connection refused")
	case req.TokenHash != hashToken(goodToken):
		return nil, &proxyapi.APIError{Status: http.StatusUnauthorized, Message: "unknown token"}
	case req.PolicyError != "":
		return nil, &proxyapi.APIError{Status: http.StatusForbidden, Message: "model call denied: " + req.PolicyError}
	case req.Model != model:
		return nil, &proxyapi.APIError{Status: http.StatusForbidden, Message: "model call denied: model not approved"}
	case b.remaining <= 0:
		return nil, &proxyapi.APIError{Status: http.StatusForbidden, Message: "model call denied: token budget exhausted"}
	}
	return &proxyapi.Grant{Engagement: "eng-0001", Worker: "coder-1", Model: model, Remaining: b.remaining}, nil
}

func (b *fakeBroker) Record(_ context.Context, req proxyapi.RecordRequest) (*proxyapi.RecordResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.recordFails > 0 {
		b.recordFails--
		return nil, errors.New("adimd restarting")
	}
	b.recorded = append(b.recorded, req)
	b.remaining -= req.InputTokens + req.OutputTokens + req.CacheCreationTokens + req.CacheReadTokens
	return &proxyapi.RecordResult{Remaining: max(0, b.remaining)}, nil
}

// fakeUpstream answers every call with a fixed response.
type fakeUpstream struct {
	mu     sync.Mutex
	calls  []Call
	status int
	body   string
	err    error
	delay  time.Duration
}

func (u *fakeUpstream) Messages(_ context.Context, c Call) (*Response, error) {
	time.Sleep(u.delay)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls = append(u.calls, c)
	if u.err != nil {
		return nil, u.err
	}
	return &Response{Status: u.status, Body: []byte(u.body), RequestID: "req_1"}, nil
}

const okResponse = `{"id":"msg_1","type":"message","model":"claude-sonnet-5-5","stop_reason":"tool_use",
"content":[{"type":"tool_use","id":"t1","name":"read_file","input":{}}],
"usage":{"input_tokens":100,"output_tokens":20,"cache_creation_input_tokens":5,"cache_read_input_tokens":7}}`

func newTestProxy(remaining int64) (*fakeBroker, *fakeUpstream, *httptest.Server) {
	b := &fakeBroker{remaining: remaining}
	u := &fakeUpstream{status: http.StatusOK, body: okResponse}
	s := NewServer(b, u, nil)
	s.recordRetry = time.Millisecond
	return b, u, httptest.NewServer(s.Handler())
}

func post(t *testing.T, srv *httptest.Server, path string, header map[string]string, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

func errType(body map[string]any) string {
	e, _ := body["error"].(map[string]any)
	s, _ := e["type"].(string)
	return s
}

const goodBody = `{"model":"claude-sonnet-5-5","max_tokens":1000,"messages":[{"role":"user","content":"hi"}]}`

func TestProxyCalls(t *testing.T) {
	key := map[string]string{"X-Api-Key": goodToken}
	tests := []struct {
		name     string
		path     string
		header   map[string]string
		body     string
		status   int
		errType  string
		upstream bool // whether the call reached the model
	}{
		{"valid", "/v1/messages", key, goodBody, 200, "", true},
		{"bearer token", "/v1/messages", map[string]string{"Authorization": "Bearer " + goodToken}, goodBody, 200, "", true},
		{"no token", "/v1/messages", nil, goodBody, 401, "authentication_error", false},
		{"not a worker token", "/v1/messages", map[string]string{"X-Api-Key": "sk-ant-api03-xyz"}, goodBody, 401, "authentication_error", false},
		{"unknown token", "/v1/messages", map[string]string{"X-Api-Key": "adim_forged"}, goodBody, 401, "authentication_error", false},
		{"other model", "/v1/messages", key, strings.Replace(goodBody, "sonnet", "opus", 1), 403, "permission_error", false},
		{"policy", "/v1/messages", key, strings.Replace(goodBody, `"messages"`, `"stream":true,"messages"`, 1), 403, "permission_error", false},
		{"malformed", "/v1/messages", key, `{"model":"m"}`, 400, "invalid_request_error", false},
		{"other endpoint", "/v1/models", key, "", 404, "not_found_error", false},
		{"count tokens", "/v1/messages/count_tokens", key, goodBody, 404, "not_found_error", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, u, srv := newTestProxy(5000)
			defer srv.Close()
			status, body := post(t, srv, tt.path, tt.header, tt.body)
			if status != tt.status || errType(body) != tt.errType {
				t.Fatalf("status %d %q, want %d %q: %v", status, errType(body), tt.status, tt.errType, body)
			}
			if got := len(u.calls) > 0; got != tt.upstream {
				t.Errorf("reached upstream = %v, want %v", got, tt.upstream)
			}
			if tt.upstream && len(b.recorded) != 1 {
				t.Errorf("recorded %d calls, want 1", len(b.recorded))
			}
			if !tt.upstream && len(b.recorded) != 0 {
				t.Errorf("recorded a call that never happened")
			}
		})
	}
}

func TestProxyRecordsUsage(t *testing.T) {
	b, u, srv := newTestProxy(5000)
	defer srv.Close()
	status, body := post(t, srv, "/v1/messages", map[string]string{
		"X-Api-Key": goodToken, "Anthropic-Beta": "mcp-client-2025-04-04", "Anthropic-Version": "2099-01-01",
	}, goodBody)
	if status != 200 || body["id"] != "msg_1" {
		t.Fatalf("status %d: %v", status, body)
	}
	if len(b.authorized) != 1 || b.authorized[0].TokenHash != hashToken(goodToken) || b.authorized[0].Model != model {
		t.Errorf("authorize = %+v", b.authorized)
	}
	r := b.recorded[0]
	if r.TokenHash != hashToken(goodToken) || r.Status != 200 || r.InputTokens != 100 || r.OutputTokens != 20 ||
		r.CacheCreationTokens != 5 || r.CacheReadTokens != 7 || r.StopReason != "tool_use" ||
		strings.Join(r.ToolCalls, ",") != "read_file" {
		t.Errorf("record = %+v", r)
	}
	if c := u.calls[0]; c.Engagement != "eng-0001" || c.Worker != "coder-1" {
		t.Errorf("upstream call = %+v", c)
	}
	// The token never travels as plaintext to adimd.
	if strings.Contains(r.TokenHash, goodToken) {
		t.Error("plaintext token sent to adimd")
	}
}

func TestProxyClampsMaxTokens(t *testing.T) {
	_, u, srv := newTestProxy(300)
	defer srv.Close()
	if status, _ := post(t, srv, "/v1/messages", map[string]string{"X-Api-Key": goodToken}, goodBody); status != 200 {
		t.Fatal(status)
	}
	var sent map[string]any
	if err := json.Unmarshal(u.calls[0].Body, &sent); err != nil {
		t.Fatal(err)
	}
	if sent["max_tokens"] != 300.0 {
		t.Errorf("max_tokens sent upstream = %v, want 300", sent["max_tokens"])
	}
}

func TestProxyBudgetExhausted(t *testing.T) {
	b, u, srv := newTestProxy(130)
	defer srv.Close()
	key := map[string]string{"X-Api-Key": goodToken}
	if status, _ := post(t, srv, "/v1/messages", key, goodBody); status != 200 {
		t.Fatalf("first call: %d", status)
	}
	// 132 tokens used of 130: the next call is refused before upstream.
	status, body := post(t, srv, "/v1/messages", key, goodBody)
	if status != 403 || !strings.Contains(body["error"].(map[string]any)["message"].(string), "budget") {
		t.Errorf("second call: %d %v", status, body)
	}
	if len(u.calls) != 1 || len(b.recorded) != 1 {
		t.Errorf("upstream calls %d, recorded %d", len(u.calls), len(b.recorded))
	}
}

func TestProxyUpstreamErrors(t *testing.T) {
	tests := []struct {
		name       string
		up         *fakeUpstream
		wantStatus int
		recStatus  int
		recError   string
	}{
		{"model error passes through", &fakeUpstream{status: 529, body: `{"type":"error","error":{"type":"overloaded_error","message":"busy"}}`}, 529, 529, ""},
		{"unreachable", &fakeUpstream{err: errors.New("dial tcp: no route")}, 502, 0, "upstream request failed"},
		{"garbage", &fakeUpstream{status: 200, body: "nope"}, 200, 200, "unreadable model response"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &fakeBroker{remaining: 1000}
			s := NewServer(b, tt.up, nil)
			srv := httptest.NewServer(s.Handler())
			defer srv.Close()
			status, _ := post(t, srv, "/v1/messages", map[string]string{"X-Api-Key": goodToken}, goodBody)
			if status != tt.wantStatus {
				t.Errorf("status %d, want %d", status, tt.wantStatus)
			}
			if len(b.recorded) != 1 || b.recorded[0].Status != tt.recStatus || b.recorded[0].Error != tt.recError {
				t.Errorf("recorded %+v", b.recorded)
			}
		})
	}
}

func TestProxyRecordFailure(t *testing.T) {
	// Two failures are retried; three withhold the answer.
	for _, tt := range []struct {
		fails  int
		status int
	}{{2, 200}, {3, 502}} {
		b, _, srv := newTestProxy(1000)
		b.recordFails = tt.fails
		status, body := post(t, srv, "/v1/messages", map[string]string{"X-Api-Key": goodToken}, goodBody)
		if status != tt.status {
			t.Errorf("%d record failures: status %d, want %d", tt.fails, status, tt.status)
		}
		if tt.status == 502 && body["id"] != nil {
			t.Error("model answer returned although the call was not recorded")
		}
		srv.Close()
	}
}

func TestProxyBrokerDown(t *testing.T) {
	b, u, srv := newTestProxy(1000)
	defer srv.Close()
	b.down = true
	if status, _ := post(t, srv, "/v1/messages", map[string]string{"X-Api-Key": goodToken}, goodBody); status != 502 {
		t.Errorf("status %d, want 502", status)
	}
	if len(u.calls) != 0 {
		t.Error("call forwarded without authorization")
	}
}

// TestProxySerializesWorker checks that one worker's calls run one at a
// time, so its budget is never checked against a stale balance.
func TestProxySerializesWorker(t *testing.T) {
	b := &fakeBroker{remaining: 130}
	u := &fakeUpstream{status: 200, body: okResponse, delay: 50 * time.Millisecond}
	srv := httptest.NewServer(NewServer(b, u, nil).Handler())
	defer srv.Close()
	var wg sync.WaitGroup
	statuses := make([]int, 4)
	for i := range statuses {
		wg.Go(func() {
			statuses[i], _ = post(t, srv, "/v1/messages", map[string]string{"X-Api-Key": goodToken}, goodBody)
		})
	}
	wg.Wait()
	ok := 0
	for _, s := range statuses {
		if s == 200 {
			ok++
		}
	}
	if ok != 1 || len(u.calls) != 1 {
		t.Errorf("statuses %v, upstream calls %d: want exactly one call within budget", statuses, len(u.calls))
	}
}

func TestKeyedLocksCleanup(t *testing.T) {
	var k keyedLocks
	unlock, err := k.lock(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := k.lock(ctx, "a"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("second lock: %v", err)
	}
	unlock()
	if len(k.m) != 0 {
		t.Errorf("locks left: %d", len(k.m))
	}
}
