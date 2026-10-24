package proxy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParseRequest(t *testing.T) {
	const ok = `"model":"claude-sonnet-5-5","max_tokens":1024,"messages":[{"role":"user","content":"hi"}]`
	tests := []struct {
		name      string
		body      string
		malformed bool
		violation string // substring; "" means allowed
	}{
		{"minimal", `{` + ok + `}`, false, ""},
		{"client tools and system", `{` + ok + `,"system":"be brief","tools":[{"name":"read_file","input_schema":{"type":"object"}},{"type":"custom","name":"x","input_schema":{}}],"tool_choice":{"type":"auto"},"temperature":0}`, false, ""},
		{"stream false", `{` + ok + `,"stream":false}`, false, ""},
		{"base64 image", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AA=="}}]}]}`, false, ""},
		{"tool input looks like a url source", `{"model":"m","max_tokens":1,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"w","input":{"type":"image","source":{"type":"url"}}}]}]}`, false, ""},

		{"not an object", `[1]`, true, ""},
		{"not json", `{`, true, ""},
		{"trailing data", `{` + ok + `} {}`, true, ""},
		{"no model", `{"max_tokens":1,"messages":[]}`, true, ""},
		{"model not a string", `{"model":1,"max_tokens":1}`, true, ""},
		{"no max_tokens", `{"model":"m","messages":[]}`, true, ""},
		{"zero max_tokens", `{"model":"m","max_tokens":0}`, true, ""},
		{"fractional max_tokens", `{"model":"m","max_tokens":1.5}`, true, ""},

		{"stream", `{` + ok + `,"stream":true}`, false, "streaming"},
		{"mcp servers", `{` + ok + `,"mcp_servers":[{"type":"url","url":"https://example.com"}]}`, false, `"mcp_servers" is not allowed`},
		{"container", `{` + ok + `,"container":"c"}`, false, `"container" is not allowed`},
		{"unknown field", `{` + ok + `,"service_tier":"priority"}`, false, `"service_tier"`},
		{"web search tool", `{` + ok + `,"tools":[{"type":"web_search_20250305","name":"web_search"}]}`, false, `tool type "web_search_20250305"`},
		{"web fetch tool", `{` + ok + `,"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}`, false, "web_fetch"},
		{"tool type not a string", `{` + ok + `,"tools":[{"type":7,"name":"x"}]}`, false, `tool type "7"`},
		{"tools not a list", `{` + ok + `,"tools":{"name":"x"}}`, false, "tools must be a list"},
		{"url image", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}]}]}`, false, `image source type "url"`},
		{"file document", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"f"}}]}]}`, false, `document source type "file"`},
		{"url document in a tool result", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"document","source":{"type":"url","url":"u"}}]}]}]}`, false, "document source"},
		{"source without type", `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image"}]}]}`, false, `image source type ""`},
		{"control characters are not echoed", `{` + ok + `,"a` + "\u202e" + `b":1}`, false, `"a?b"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, violation, err := parseRequest([]byte(tt.body))
			if tt.malformed {
				if !errors.Is(err, errMalformed) {
					t.Errorf("parseRequest() error = %v, want malformed", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseRequest() error = %v", err)
			}
			if tt.violation == "" && violation != "" {
				t.Errorf("violation = %q, want none", violation)
			}
			if tt.violation != "" && !strings.Contains(violation, tt.violation) {
				t.Errorf("violation = %q, want %q", violation, tt.violation)
			}
		})
	}
}

func TestWithMaxTokens(t *testing.T) {
	r, _, err := parseRequest([]byte(`{"model":"m","max_tokens":4096,"messages":[],"temperature":0.5}`))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		limit int64
		want  string
	}{
		{100, "100"},
		{4096, "4096"},
		{1 << 20, "4096"},
	}
	for _, tt := range tests {
		b, err := r.withMaxTokens(tt.limit)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]json.RawMessage
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if string(got["max_tokens"]) != tt.want || string(got["temperature"]) != "0.5" {
			t.Errorf("withMaxTokens(%d) = %s", tt.limit, b)
		}
	}
	if r.maxTokens != 4096 {
		t.Error("withMaxTokens changed the parsed request")
	}
}

func TestParseUsage(t *testing.T) {
	body := `{"model":"claude-sonnet-5-5","stop_reason":"tool_use","usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":3},
	"content":[{"type":"text","text":"ok"},{"type":"tool_use","name":"read_file"},{"type":"tool_use","name":"bad name` + "\u202e" + `"}]}`
	u, err := parseUsage([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if u.Usage.InputTokens != 10 || u.Usage.OutputTokens != 5 || u.Usage.CacheReadTokens != 3 || u.StopReason != "tool_use" {
		t.Errorf("usage = %+v", u)
	}
	if got := strings.Join(u.toolCalls(), ","); got != "read_file,invalid" {
		t.Errorf("toolCalls = %s", got)
	}
	if u, _ := parseUsage([]byte(`{"stop_reason":"a b"}`)); u.StopReason != "invalid" {
		t.Errorf("stop reason not replaced: %q", u.StopReason)
	}
	if _, err := parseUsage([]byte(`nope`)); err == nil {
		t.Error("parseUsage accepted garbage")
	}
}
