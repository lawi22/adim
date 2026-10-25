package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
)

// fakeModel answers with canned messages and records each request.
type fakeModel struct {
	answers  []string
	requests []anthropic.MessageNewParams
}

func (f *fakeModel) New(_ context.Context, body anthropic.MessageNewParams, _ ...option.RequestOption) (*anthropic.Message, error) {
	f.requests = append(f.requests, body)
	i := len(f.requests) - 1
	if i >= len(f.answers) {
		return nil, errors.New("script ran out")
	}
	var m anthropic.Message
	if err := json.Unmarshal([]byte(f.answers[i]), &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func toolUse(id, name, input string) string {
	return fmt.Sprintf(`{"id":"m%s","type":"message","role":"assistant","model":"claude-sonnet-5-5","stop_reason":"tool_use",
"content":[{"type":"tool_use","id":%q,"name":%q,"input":%s}],"usage":{"input_tokens":1,"output_tokens":1}}`, id, id, name, input)
}

var task = Task{Engagement: "eng-0001", Worker: "coder-1", Role: "coder", Model: "claude-sonnet-5-5", Brief: "Fix it.", Purpose: "Fix the bug."}

func TestRunFinishes(t *testing.T) {
	tools, _, _ := sandbox(t)
	m := &fakeModel{answers: []string{
		toolUse("t1", "read_file", `{"path":"pkg/a.go"}`),
		toolUse("t2", "write_file", `{"path":"/baseline/orig.txt","content":"x"}`),
		toolUse("t3", "finish", `{"summary":"all done"}`),
	}}
	out, err := Run(context.Background(), m, tools, task, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if out.Summary != "all done" || out.Turns != 3 || out.Denials != 1 {
		t.Errorf("outcome = %+v", out)
	}
	first := m.requests[0]
	if first.Model != "claude-sonnet-5-5" || len(first.Tools) != 5 || !strings.Contains(first.System[0].Text, "You are coder-1") {
		t.Errorf("first request: model %s, %d tools", first.Model, len(first.Tools))
	}
	if !strings.Contains(first.System[0].Text, "/workspace (read-write") || strings.Contains(first.System[0].Text, "/inputs") {
		t.Errorf("system prompt mounts:\n%s", first.System[0].Text)
	}
	// The third request carries the denial back as a structured error.
	b, _ := json.Marshal(m.requests[2].Messages[len(m.requests[2].Messages)-1])
	if !strings.Contains(string(b), `"is_error":true`) || !strings.Contains(string(b), `\"error\":\"access_denied\"`) {
		t.Errorf("denial not sent back: %s", b)
	}
}

func TestRunEndsWithoutFinish(t *testing.T) {
	tools, _, _ := sandbox(t)
	m := &fakeModel{answers: []string{`{"id":"m1","type":"message","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"I give up."}],"usage":{}}`}}
	out, err := Run(context.Background(), m, tools, task, Config{})
	if err != nil || out.Summary != "I give up." {
		t.Errorf("outcome %+v, %v", out, err)
	}
}

func TestRunTurnLimit(t *testing.T) {
	tools, _, _ := sandbox(t)
	m := &fakeModel{}
	for i := range 5 {
		m.answers = append(m.answers, toolUse(fmt.Sprint(i), "list_dir", `{"path":"."}`))
	}
	if _, err := Run(context.Background(), m, tools, task, Config{MaxTurns: 3}); !errors.Is(err, ErrTurns) {
		t.Errorf("err = %v, want ErrTurns", err)
	}
	if len(m.requests) != 3 {
		t.Errorf("%d requests, want 3", len(m.requests))
	}
}

// TestMainRefused runs Main against a server that refuses like the proxy
// does when a budget is spent: the agent stops with ExitRefused.
func TestMainRefused(t *testing.T) {
	var mu sync.Mutex
	var gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotKey = r.Header.Get("X-Api-Key")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"type":"error","error":{"type":"permission_error","message":"model call denied: token budget exhausted"}}`)
	}))
	defer srv.Close()
	env := map[string]string{
		"ADIM_ENGAGEMENT": "eng-0001", "ADIM_WORKER": "coder-1", "ADIM_ROLE": "coder", "ADIM_MODEL": "claude-sonnet-5-5",
		"ADIM_PROXY_URL": srv.URL, "ADIM_PROXY_TOKEN": "adim_tok", "ADIM_BRIEF": "b", "ADIM_PURPOSE": "p",
	}
	var stdout, stderr strings.Builder
	code := Main(context.Background(), func(k string) string { return env[k] }, nil, &stdout, &stderr)
	if code != ExitRefused {
		t.Errorf("exit %d, want %d; stderr:\n%s", code, ExitRefused, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"status":"refused"`) {
		t.Errorf("stdout = %s", stdout.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if gotKey != "adim_tok" {
		t.Errorf("x-api-key = %q, want the worker token", gotKey)
	}
}

func TestMainNeedsConfig(t *testing.T) {
	var stdout, stderr strings.Builder
	if code := Main(context.Background(), func(string) string { return "" }, nil, &stdout, &stderr); code != ExitError {
		t.Errorf("exit %d", code)
	}
}

func TestTaskPromptFeedback(t *testing.T) {
	first := taskPrompt(Task{Brief: "b", Purpose: "p", Iteration: 1})
	if strings.Contains(first, "iteration") {
		t.Errorf("first iteration prompt mentions iterations:\n%s", first)
	}
	again := taskPrompt(Task{Brief: "b", Purpose: "p", Iteration: 2, Feedback: "Remove the key."})
	if !strings.Contains(again, "This is iteration 2") || !strings.Contains(again, "Remove the key.") {
		t.Errorf("rejected iteration prompt:\n%s", again)
	}
}
