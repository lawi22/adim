package engagement

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// running approves a one-coder engagement and returns its id and the
// coder's proxy token, read from the container's environment.
func (e *env) running(t *testing.T) (string, string) {
	t.Helper()
	id, hash := e.proposed(t, "coder-1")
	en, err := e.svc.Approve(context.Background(), id, hash)
	if err != nil {
		t.Fatal(err)
	}
	return id, e.fake.Get(en.Workers["coder-1"].Handle.ContainerID).Spec.Env["ADIM_PROXY_TOKEN"]
}

// entries returns the data of every entry of engagement id with event.
func (e *env) entries(t *testing.T, id, event string) []map[string]any {
	t.Helper()
	var out []map[string]any
	if _, err := audit.ReadFile(e.logPath, func(en audit.Entry) error {
		if en.Engagement == id && en.Event == event {
			var d map[string]any
			if err := json.Unmarshal(en.Data, &d); err != nil {
				return err
			}
			d["actor"] = en.Actor
			d["ts"] = en.TS
			out = append(out, d)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func (e *env) worker(t *testing.T, id string) *Worker {
	t.Helper()
	en, err := e.svc.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return en.Workers["coder-1"]
}

func authorize(e *env, token, model string) (*CallGrant, error) {
	return e.svc.AuthorizeCall(context.Background(), CallRequest{TokenHash: HashToken(token), Model: model})
}

func TestProxyTokenIssued(t *testing.T) {
	e := newEnv(t, runtimetest.New(), "")
	id, token := e.running(t)
	if !strings.HasPrefix(token, TokenPrefix) || len(token) != len(TokenPrefix)+64 {
		t.Fatalf("token %q is not a fresh proxy token", token)
	}
	w := e.worker(t, id)
	spec := e.fake.Get(w.Handle.ContainerID).Spec
	if spec.Env["ADIM_PROXY_URL"] != DefaultProxyURL {
		t.Errorf("ADIM_PROXY_URL = %q", spec.Env["ADIM_PROXY_URL"])
	}
	if w.TokenHash != HashToken(token) || w.Model != "claude-sonnet-5-5" || w.TokenBudget != 300000 {
		t.Errorf("worker = %+v", w)
	}
	// Only the hash is kept: not in the state, not in the audit log.
	for _, f := range []string{filepath.Join(e.state, "engagements", id, "engagement.json"), e.logPath} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), token) {
			t.Errorf("%s contains the plaintext token", filepath.Base(f))
		}
	}
	// A second engagement gets a different token.
	_, other := e.running(t)
	if other == token {
		t.Error("two workers share a token")
	}
}

func TestAuthorizeCall(t *testing.T) {
	e := newEnv(t, runtimetest.New(), "")
	id, token := e.running(t)
	tests := []struct {
		name    string
		req     CallRequest
		wantErr error
		reason  string
	}{
		{"valid", CallRequest{TokenHash: HashToken(token), Model: "claude-sonnet-5-5"}, nil, ""},
		{"unknown token", CallRequest{TokenHash: HashToken("adim_forged"), Model: "claude-sonnet-5-5"}, ErrUnknownToken, ""},
		{"empty token", CallRequest{Model: "claude-sonnet-5-5"}, ErrUnknownToken, ""},
		{"other model", CallRequest{TokenHash: HashToken(token), Model: "claude-opus-5-5"}, ErrDenied, `model "claude-opus-5-5" is not approved`},
		{"policy", CallRequest{TokenHash: HashToken(token), Model: "claude-sonnet-5-5", PolicyError: "streaming is not supported"}, ErrDenied, "streaming is not supported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := len(e.entries(t, id, "access.denied"))
			g, err := e.svc.AuthorizeCall(context.Background(), tt.req)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("AuthorizeCall() error = %v, want %v", err, tt.wantErr)
			}
			denied := e.entries(t, id, "access.denied")
			if tt.reason == "" {
				if len(denied) != before {
					t.Errorf("access.denied logged for %s", tt.name)
				}
				if err == nil && (g.Engagement != id || g.Worker != "coder-1" || g.Remaining != 300000) {
					t.Errorf("grant = %+v", g)
				}
				return
			}
			if len(denied) != before+1 {
				t.Fatalf("access.denied entries %d, want %d", len(denied), before+1)
			}
			last := denied[len(denied)-1]
			if last["actor"] != audit.ActorProxy || last["worker"] != "coder-1" || !strings.Contains(last["reason"].(string), tt.reason) {
				t.Errorf("access.denied = %v", last)
			}
		})
	}
}

func TestRecordCallBudget(t *testing.T) {
	e := newEnv(t, runtimetest.New(), "")
	ctx := context.Background()
	id, token := e.running(t)
	call := func(in, out int64) *CallResult {
		t.Helper()
		res, err := e.svc.RecordCall(ctx, CallUsage{
			TokenHash: HashToken(token), Model: "claude-sonnet-5-5", Status: 200,
			InputTokens: in, OutputTokens: out, ToolCalls: []string{"read_file", "write_file"}, StopReason: "tool_use",
		})
		if err != nil {
			t.Fatalf("RecordCall() error = %v", err)
		}
		return res
	}
	if res := call(150000, 50000); res.Remaining != 100000 || res.Suspended {
		t.Fatalf("after first call: %+v", res)
	}
	if g, err := authorize(e, token, "claude-sonnet-5-5"); err != nil || g.Remaining != 100000 {
		t.Fatalf("authorize mid-budget: %+v, %v", g, err)
	}
	// The call that crosses the budget is recorded in full, and suspends.
	res := call(90000, 20000)
	if !res.Suspended || res.Remaining != 0 || res.Used != 310000 {
		t.Fatalf("after second call: %+v", res)
	}
	w := e.worker(t, id)
	if w.State != WorkerSuspended || !e.fake.Get(w.Handle.ContainerID).Paused || w.Calls != 2 {
		t.Errorf("worker = %+v", w)
	}
	if _, err := authorize(e, token, "claude-sonnet-5-5"); !errors.Is(err, ErrDenied) {
		t.Errorf("authorize after budget: %v", err)
	}
	calls := e.entries(t, id, "model.call")
	if len(calls) != 2 {
		t.Fatalf("model.call entries = %d", len(calls))
	}
	c := calls[1]
	if c["actor"] != audit.ActorProxy || c["tokens"] != 110000.0 || c["tokens_used"] != 310000.0 ||
		!slices.Equal(toStrings(c["tool_calls"]), []string{"read_file", "write_file"}) {
		t.Errorf("model.call = %v", c)
	}
	susp := e.entries(t, id, "worker.suspended")
	if len(susp) != 1 || susp[0]["reason"] != "token budget exhausted" || susp[0]["actor"] != audit.ActorBroker {
		t.Errorf("worker.suspended = %v", susp)
	}
	// A call that was in flight is still recorded after the suspension.
	if res := call(10, 10); res.Suspended {
		t.Errorf("late record suspended again: %+v", res)
	}
	if len(e.entries(t, id, "worker.suspended")) != 1 {
		t.Error("suspended twice")
	}
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func TestRecordCallRejects(t *testing.T) {
	e := newEnv(t, runtimetest.New(), "")
	_, token := e.running(t)
	h := HashToken(token)
	tests := []struct {
		name string
		u    CallUsage
		want error
	}{
		{"unknown token", CallUsage{TokenHash: HashToken("adim_x")}, ErrUnknownToken},
		{"negative tokens", CallUsage{TokenHash: h, InputTokens: -1}, ErrInvalid},
		{"huge tokens", CallUsage{TokenHash: h, OutputTokens: 1 << 40}, ErrInvalid},
		{"bad tool name", CallUsage{TokenHash: h, ToolCalls: []string{"rm -rf"}}, ErrInvalid},
		{"bad model", CallUsage{TokenHash: h, Model: "x\u202e"}, ErrInvalid},
		{"control in error", CallUsage{TokenHash: h, Error: "a\nb"}, ErrInvalid},
		{"bad status", CallUsage{TokenHash: h, Status: 700}, ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := e.svc.RecordCall(context.Background(), tt.u); !errors.Is(err, tt.want) {
				t.Errorf("RecordCall() error = %v, want %v", err, tt.want)
			}
		})
	}
}

// TestTimeLimit is the unit form of invariant 9: a worker past its time
// limit is suspended within the limit check interval, and its token is
// revoked. TestInvariant9 does the same against Docker.
func TestTimeLimit(t *testing.T) {
	clk := newClock()
	e := newEnvWith(t, runtimetest.New(), "", func(c *Config) {
		c.Now = clk.Now
		c.LimitInterval = 10 * time.Millisecond
	})
	id, token := e.running(t)
	w := e.worker(t, id)
	if want := clk.Now().Add(90 * time.Minute); !w.Deadline.Equal(want) {
		t.Fatalf("deadline %s, want %s", w.Deadline, want)
	}
	clk.Add(89*time.Minute + 59*time.Second)
	time.Sleep(50 * time.Millisecond)
	if st := e.worker(t, id).State; st != WorkerRunning {
		t.Fatalf("suspended before its limit: %s", st)
	}
	if _, err := authorize(e, token, "claude-sonnet-5-5"); err != nil {
		t.Fatalf("authorize before limit: %v", err)
	}
	clk.Add(time.Second)
	waitFor(t, "time limit suspension", func() bool { return e.worker(t, id).State == WorkerSuspended })
	if !e.fake.Get(w.Handle.ContainerID).Paused {
		t.Error("container not paused")
	}
	if _, err := authorize(e, token, "claude-sonnet-5-5"); !errors.Is(err, ErrDenied) {
		t.Errorf("authorize after limit: %v", err)
	}
	susp := e.entries(t, id, "worker.suspended")
	if len(susp) != 1 || susp[0]["reason"] != "time limit reached" || susp[0]["token_revoked"] != true {
		t.Errorf("worker.suspended = %v", susp)
	}
}

func TestTimeLimitDeniesBeforeCheck(t *testing.T) {
	clk := newClock()
	e := newEnvWith(t, runtimetest.New(), "", func(c *Config) {
		c.Now = clk.Now
		c.LimitInterval = time.Hour // the check never runs in this test
	})
	_, token := e.running(t)
	clk.Add(90 * time.Minute)
	if _, err := authorize(e, token, "claude-sonnet-5-5"); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "time limit") {
		t.Errorf("authorize past deadline: %v", err)
	}
}

func TestTokenRevoked(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		stop func(e *env, id string) error
	}{
		{"suspended", func(e *env, id string) error {
			_, err := e.svc.Suspend(ctx, id, "coder-1", audit.ActorPO)
			return err
		}},
		{"terminated", func(e *env, id string) error {
			_, err := e.svc.Terminate(ctx, id, "coder-1", audit.ActorPO)
			return err
		}},
		{"exited", func(e *env, id string) error {
			e.fake.Exit(e.worker(t, id).Handle.ContainerID, 0)
			waitFor(t, "exit", func() bool { return e.worker(t, id).State == WorkerExited })
			return nil
		}},
		{"closed", func(e *env, id string) error {
			_, err := e.svc.Close(ctx, id)
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, runtimetest.New(), "")
			id, token := e.running(t)
			if _, err := authorize(e, token, "claude-sonnet-5-5"); err != nil {
				t.Fatal(err)
			}
			if err := tt.stop(e, id); err != nil {
				t.Fatal(err)
			}
			if _, err := authorize(e, token, "claude-sonnet-5-5"); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "revoked") {
				t.Errorf("authorize after %s: %v", tt.name, err)
			}
		})
	}
}

func TestTokensSurviveRestart(t *testing.T) {
	e := newEnv(t, runtimetest.New(), "")
	_, token := e.running(t)
	e.svc.Shutdown()
	svc, err := New(e.cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	if _, err := authorize(e, token, "claude-sonnet-5-5"); err != nil {
		t.Errorf("authorize after restart: %v", err)
	}
	if e.fake.ProxyConnects() == 0 {
		t.Error("proxy not reattached after restart")
	}
}

func TestTooManyDenials(t *testing.T) {
	e := newEnv(t, runtimetest.New(), "")
	id, token := e.running(t)
	for range MaxDenials {
		if _, err := authorize(e, token, "claude-opus-5-5"); !errors.Is(err, ErrDenied) {
			t.Fatal(err)
		}
	}
	if st := e.worker(t, id).State; st != WorkerSuspended {
		t.Errorf("after %d denials: %s", MaxDenials, st)
	}
	susp := e.entries(t, id, "worker.suspended")
	if len(susp) != 1 || susp[0]["reason"] != "too many denied calls" {
		t.Errorf("worker.suspended = %v", susp)
	}
}

func TestProxyReattached(t *testing.T) {
	fake := runtimetest.New()
	e := newEnvWith(t, fake, "", func(c *Config) { c.ProxyCheckInterval = 10 * time.Millisecond })
	e.running(t)
	waitFor(t, "proxy check", func() bool { return fake.ProxyConnects() >= 2 })
}

func TestAgentDenialsLogged(t *testing.T) {
	e := newEnv(t, runtimetest.New(), "")
	ctx := context.Background()
	id, token := e.running(t)
	d := AgentDenial{Tool: "write_file", Resource: "/baseline/pager/pager.go", Reason: "/baseline is read-only"}
	if _, err := e.svc.AuthorizeCall(ctx, CallRequest{TokenHash: HashToken(token), Model: "claude-sonnet-5-5", Denials: []AgentDenial{d}}); err != nil {
		t.Fatal(err)
	}
	// Logged even when the call itself is refused.
	if _, err := e.svc.AuthorizeCall(ctx, CallRequest{TokenHash: HashToken(token), Model: "claude-opus-5-5", Denials: []AgentDenial{d}}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	var agent, proxy int
	for _, en := range e.entries(t, id, "access.denied") {
		switch en["reported_by"] {
		case "agent":
			agent++
			if en["worker"] != "coder-1" || en["tool"] != "write_file" || en["resource"] != d.Resource || en["actor"] != audit.ActorProxy {
				t.Errorf("agent denial = %v", en)
			}
		case "proxy":
			proxy++
		}
	}
	if agent != 2 || proxy != 1 {
		t.Errorf("access.denied: %d from the agent, %d from the proxy; want 2 and 1", agent, proxy)
	}
	if w := e.worker(t, id); w.Denials != 1 {
		t.Errorf("agent denials counted toward the call cap: %d", w.Denials)
	}

	for _, tt := range []struct {
		name    string
		denials []AgentDenial
	}{
		{"bad tool", []AgentDenial{{Tool: "rm -rf", Resource: "/x"}}},
		{"no resource", []AgentDenial{{Tool: "write_file"}}},
		{"control characters", []AgentDenial{{Tool: "write_file", Resource: "/a\nb"}}},
		{"too many", slices.Repeat([]AgentDenial{d}, MaxAgentDenials+1)},
	} {
		if _, err := e.svc.AuthorizeCall(ctx, CallRequest{TokenHash: HashToken(token), Model: "claude-sonnet-5-5", Denials: tt.denials}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", tt.name, err)
		}
	}
}
