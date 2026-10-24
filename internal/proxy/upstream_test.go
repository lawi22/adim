package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestKeySwap runs the proxy against a stand-in for the Anthropic API:
// the worker's token is swapped for the real key, nothing else the worker
// sent goes upstream, and the key never comes back to the worker.
func TestKeySwap(t *testing.T) {
	const realKey = "test-key-not-a-secret-0123456789"
	var mu sync.Mutex
	var got *http.Request
	var gotBody string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, gotBody = r.Clone(context.Background()), string(b)
		mu.Unlock()
		w.Header().Set("Request-Id", "req_up")
		w.Header().Set("Set-Cookie", "upstream=1")
		_, _ = io.WriteString(w, okResponse)
	}))
	defer api.Close()

	b := &fakeBroker{remaining: 1000}
	srv := httptest.NewServer(NewServer(b, &Anthropic{BaseURL: api.URL, Key: realKey}, nil).Handler())
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/messages", strings.NewReader(goodBody))
	req.Header.Set("X-Api-Key", goodToken)
	req.Header.Set("Anthropic-Beta", "mcp-client-2025-04-04")
	req.Header.Set("Anthropic-Version", "2099-01-01")
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}

	mu.Lock()
	defer mu.Unlock()
	if got.URL.Path != "/v1/messages" || got.Header.Get("X-Api-Key") != realKey || got.Header.Get("Anthropic-Version") != AnthropicVersion {
		t.Errorf("upstream request: %s %v", got.URL.Path, got.Header)
	}
	for _, h := range []string{"Anthropic-Beta", "X-Forwarded-For", "Authorization"} {
		if got.Header.Get(h) != "" {
			t.Errorf("worker header %s forwarded upstream", h)
		}
	}
	for k, vs := range got.Header {
		for _, v := range vs {
			if strings.Contains(v, goodToken) {
				t.Errorf("worker token forwarded upstream in %s", k)
			}
		}
	}
	if gotBody != goodBody && !strings.Contains(gotBody, `"max_tokens":1000`) {
		t.Errorf("upstream body = %s", gotBody)
	}
	if strings.Contains(string(body), realKey) {
		t.Error("real key in the response")
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			if strings.Contains(v, realKey) {
				t.Errorf("real key in response header %s", k)
			}
		}
	}
	if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Request-Id") != "req_up" {
		t.Errorf("response headers %v", resp.Header)
	}
}

func writeScript(t *testing.T, dir, name string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestScripted(t *testing.T) {
	dir := t.TempDir()
	writeScript(t, dir, "coder-1.jsonl", `{"id":"c1"}`, "", `{"id":"c2"}`)
	writeScript(t, dir, "default.jsonl", `{"id":"d1"}`)
	s, err := NewScripted(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tests := []struct {
		eng, worker string
		status      int
		body        string
	}{
		{"eng-0001", "coder-1", 200, `{"id":"c1"}`},
		{"eng-0001", "tester-1", 200, `{"id":"d1"}`},
		{"eng-0001", "coder-1", 200, `{"id":"c2"}`},
		{"eng-0002", "coder-1", 200, `{"id":"c1"}`}, // each worker reads from the start
		{"eng-0001", "coder-1", 500, "ran out after 2 responses"},
		{"eng-0001", "tester-1", 500, "default.jsonl ran out"},
	}
	for i, tt := range tests {
		r, err := s.Messages(ctx, Call{Engagement: tt.eng, Worker: tt.worker})
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if r.Status != tt.status || !strings.Contains(string(r.Body), tt.body) {
			t.Errorf("call %d (%s/%s) = %d %s", i, tt.eng, tt.worker, r.Status, r.Body)
		}
	}
	if _, err := s.Messages(ctx, Call{Engagement: "eng-0001", Worker: "../etc"}); err == nil {
		t.Error("accepted an invalid worker name")
	}
}

func TestScriptedErrors(t *testing.T) {
	dir := t.TempDir()
	writeScript(t, dir, "coder-1.jsonl", `{"id":"c1"}`, `not json`)
	s, err := NewScripted(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Messages(context.Background(), Call{Engagement: "eng-0001", Worker: "coder-1"}); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("bad script: %v", err)
	}
	if _, err := s.Messages(context.Background(), Call{Engagement: "eng-0001", Worker: "coder-2"}); err == nil || !strings.Contains(err.Error(), "no coder-2.jsonl") {
		t.Errorf("missing script: %v", err)
	}
	if _, err := NewScripted(filepath.Join(dir, "nope")); err == nil {
		t.Error("NewScripted accepted a missing dir")
	}
}

func TestLoadKey(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "key")
	if err := os.WriteFile(file, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANTHROPIC_API_KEY", "from-env")
	tests := []struct{ file, want string }{
		{file, "from-file"},
		{filepath.Join(dir, "missing"), "from-env"},
		{"", "from-env"},
	}
	for _, tt := range tests {
		got, err := loadKey(tt.file)
		if err != nil || got != tt.want {
			t.Errorf("loadKey(%q) = %q, %v; want %q", tt.file, got, err, tt.want)
		}
	}
}
