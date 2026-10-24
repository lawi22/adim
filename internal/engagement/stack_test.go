package engagement

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lawi22/adim/internal/proxy"
	"github.com/lawi22/adim/internal/proxyapi"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
)

// TestProxyStack runs the real proxy, the real socket API and the service
// together, without Docker: tokens, model, budget and logging end to end.
func TestProxyStack(t *testing.T) {
	e := newEnv(t, runtimetest.New(), "")
	id, token := e.running(t)

	dir, err := os.MkdirTemp("", "stack") // short enough for a socket path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := proxyapi.Listen(filepath.Join(dir, "proxy.sock"))
	if err != nil {
		t.Fatal(err)
	}
	sock := &http.Server{Handler: proxyapi.Handler(e.svc.ProxyLedger(), nil)} //nolint:gosec // G112: test server.
	go func() { _ = sock.Serve(ln) }()
	t.Cleanup(func() { _ = sock.Close() })

	answer := `{"id":"msg_s","type":"message","stop_reason":"end_turn","content":[{"type":"tool_use","name":"write_file"}],"usage":{"input_tokens":250000,"output_tokens":60000}}`
	if err := os.WriteFile(filepath.Join(dir, "default.jsonl"), []byte(answer+"\n"+answer+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	up, err := proxy.NewScripted(dir)
	if err != nil {
		t.Fatal(err)
	}
	px := httptest.NewServer(proxy.NewServer(proxyapi.NewClient(filepath.Join(dir, "proxy.sock")), up, nil).Handler())
	defer px.Close()

	call := func(tok, model string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, px.URL+"/v1/messages",
			strings.NewReader(`{"model":"`+model+`","max_tokens":100,"messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("X-Api-Key", tok)
		resp, err := px.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	steps := []struct {
		name, token, model string
		status             int
		body               string
	}{
		{"forged token", "adim_forged", "claude-sonnet-5-5", 401, "authentication_error"},
		{"model not approved", token, "claude-opus-5-5", 403, "not approved"},
		{"valid", token, "claude-sonnet-5-5", 200, "msg_s"}, // 310000 of 300000: suspended
		{"over budget", token, "claude-sonnet-5-5", 403, "revoked"},
	}
	for _, s := range steps {
		if status, body := call(s.token, s.model); status != s.status || !strings.Contains(body, s.body) {
			t.Errorf("%s: %d %s, want %d %q", s.name, status, body, s.status, s.body)
		}
	}
	if w := e.worker(t, id); w.State != WorkerSuspended || w.TokensUsed != 310000 || !e.fake.Get(w.Handle.ContainerID).Paused {
		t.Errorf("worker = %+v", w)
	}
	calls := e.entries(t, id, "model.call")
	if len(calls) != 1 || calls[0]["tokens"] != 310000.0 || toStrings(calls[0]["tool_calls"])[0] != "write_file" {
		t.Errorf("model.call = %v", calls)
	}
	if n := len(e.entries(t, id, "access.denied")); n != 2 {
		t.Errorf("access.denied entries = %d, want 2", n)
	}
}
