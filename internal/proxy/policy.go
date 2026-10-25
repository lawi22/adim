package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lawi22/adim/internal/proxyapi"
)

// allowedFields are the Messages API request fields a worker may send.
// Anything else is refused: unknown fields may switch on features the PO
// never approved, such as MCP servers or a code execution container.
var allowedFields = []string{
	"max_tokens", "messages", "metadata", "model", "stop_sequences", "stream",
	"system", "temperature", "thinking", "tool_choice", "tools", "top_k", "top_p",
}

// request is a parsed Messages API request.
type request struct {
	fields    map[string]json.RawMessage
	model     string
	maxTokens int64
}

// errMalformed marks a body that is not a usable Messages request at all;
// those are refused without asking adimd.
var errMalformed = errors.New("malformed request")

// parseRequest decodes a request body and applies the proxy's policy. It
// returns a policy violation as text, for adimd to log and refuse; a
// malformed body is an error.
func parseRequest(body []byte) (*request, string, error) {
	var fields map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&fields); err != nil || fields == nil {
		return nil, "", fmt.Errorf("%w: the body must be a JSON object", errMalformed)
	}
	if dec.More() {
		return nil, "", fmt.Errorf("%w: trailing data after the JSON object", errMalformed)
	}
	r := &request{fields: fields}
	if json.Unmarshal(fields["model"], &r.model) != nil || r.model == "" {
		return nil, "", fmt.Errorf("%w: model must be a non-empty string", errMalformed)
	}
	if json.Unmarshal(fields["max_tokens"], &r.maxTokens) != nil || r.maxTokens <= 0 {
		return nil, "", fmt.Errorf("%w: max_tokens must be a positive integer", errMalformed)
	}
	return r, policy(fields), nil
}

// policy returns why a request is refused, or "".
func policy(fields map[string]json.RawMessage) string {
	for _, k := range sortedKeys(fields) {
		if !slices.Contains(allowedFields, k) {
			return fmt.Sprintf("request field %s is not allowed", safeText(k))
		}
	}
	if raw, ok := fields["stream"]; ok {
		var stream bool
		if json.Unmarshal(raw, &stream) != nil || stream {
			return "streaming is not supported"
		}
	}
	if raw, ok := fields["tools"]; ok {
		var tools []map[string]json.RawMessage
		if json.Unmarshal(raw, &tools) != nil {
			return "tools must be a list of objects"
		}
		for _, t := range tools {
			raw, ok := t["type"]
			if !ok {
				continue
			}
			var typ string
			if json.Unmarshal(raw, &typ) != nil {
				typ = string(raw)
			}
			if typ != "custom" {
				// Server tools such as web_search, web_fetch and code
				// execution run at the provider, outside the sandbox and
				// its network policy.
				return fmt.Sprintf("tool type %s is not allowed: only the worker's own tools may be declared", safeText(typ))
			}
		}
	}
	for _, k := range []string{"messages", "system"} {
		if raw, ok := fields[k]; ok {
			var v any
			if json.Unmarshal(raw, &v) != nil {
				return k + " is not valid JSON"
			}
			if msg := checkSources(v); msg != "" {
				return msg
			}
		}
	}
	return ""
}

// checkSources refuses image and document blocks whose source the
// provider fetches (a URL) or holds (an uploaded file): both reach outside
// the worker's network policy. Tool inputs are the model's own output and
// are not content blocks, so they are not inspected.
func checkSources(v any) string {
	switch x := v.(type) {
	case map[string]any:
		typ, _ := x["type"].(string)
		if typ == "image" || typ == "document" {
			src, _ := x["source"].(map[string]any)
			if st, _ := src["type"].(string); st != "base64" && st != "text" && st != "content" {
				return fmt.Sprintf("%s source type %s is not allowed", typ, safeText(st))
			}
		}
		for _, k := range sortedKeys(x) {
			if typ == "tool_use" && k == "input" {
				continue
			}
			if msg := checkSources(x[k]); msg != "" {
				return msg
			}
		}
	case []any:
		for _, e := range x {
			if msg := checkSources(e); msg != "" {
				return msg
			}
		}
	}
	return ""
}

// withMaxTokens returns the request body with max_tokens lowered to at
// most n.
func (r *request) withMaxTokens(n int64) ([]byte, error) {
	if n <= 0 || n >= r.maxTokens {
		return json.Marshal(r.fields)
	}
	fields := make(map[string]json.RawMessage, len(r.fields))
	for k, v := range r.fields {
		fields[k] = v
	}
	fields["max_tokens"] = json.RawMessage(fmt.Sprint(n))
	b, err := json.Marshal(fields)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	return b, nil
}

// usage is what a Messages API response reports.
type usage struct {
	Model      string `json:"model"`
	StopReason string `json:"stop_reason"`
	Usage      struct {
		InputTokens         int64 `json:"input_tokens"`
		OutputTokens        int64 `json:"output_tokens"`
		CacheCreationTokens int64 `json:"cache_creation_input_tokens"`
		CacheReadTokens     int64 `json:"cache_read_input_tokens"`
	} `json:"usage"`
	Content []struct {
		Type string `json:"type"`
		Name string `json:"name"`
	} `json:"content"`
}

var (
	toolNameRE   = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	identifierRE = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{0,64}$`)
)

const maxToolCalls = 128

// parseUsage reads usage and requested tool calls from a response body.
// Values that do not fit the audit log's format are replaced, never
// passed through.
func parseUsage(body []byte) (*usage, error) {
	var u usage
	if err := json.Unmarshal(body, &u); err != nil {
		return nil, fmt.Errorf("parse model response: %w", err)
	}
	if !identifierRE.MatchString(u.StopReason) {
		u.StopReason = "invalid"
	}
	return &u, nil
}

// toolCalls returns the names of the tools the model asked to call.
func (u *usage) toolCalls() []string {
	out := []string{}
	for _, c := range u.Content {
		if c.Type != "tool_use" {
			continue
		}
		if len(out) == maxToolCalls {
			break
		}
		name := c.Name
		if !toolNameRE.MatchString(name) {
			name = "invalid"
		}
		out = append(out, name)
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// safeText renders text from a request for a message: printable ASCII
// only, quoted, at most 64 characters.
func safeText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return '?'
		}
		return r
	}, s)
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	return strconv.Quote(s)
}

// maxDenials is how many access_denied results one call reports.
const maxDenials = 16

// agentDenials returns the access_denied tool results in the request's
// last message. The conversation grows by one exchange per call, so each
// result is reported once: in the call that first carries it back.
func agentDenials(fields map[string]json.RawMessage) []proxyapi.Denial {
	var msgs []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	if json.Unmarshal(fields["messages"], &msgs) != nil || len(msgs) == 0 || msgs[len(msgs)-1].Role != "user" {
		return nil
	}
	var blocks []struct {
		Type    string          `json:"type"`
		IsError bool            `json:"is_error"`
		Content json.RawMessage `json:"content"`
	}
	if json.Unmarshal(msgs[len(msgs)-1].Content, &blocks) != nil {
		return nil // a plain string: no tool results
	}
	var out []proxyapi.Denial
	for _, b := range blocks {
		if b.Type != "tool_result" || !b.IsError {
			continue
		}
		for _, text := range resultTexts(b.Content) {
			var d struct {
				Error    string `json:"error"`
				Tool     string `json:"tool"`
				Resource string `json:"resource"`
				Reason   string `json:"reason"`
			}
			if json.Unmarshal([]byte(text), &d) != nil || d.Error != "access_denied" {
				continue
			}
			if len(out) == maxDenials {
				return out
			}
			if !toolNameRE.MatchString(d.Tool) {
				d.Tool = "invalid"
			}
			res := note(d.Resource, 256)
			if res == "" {
				res = "(none)"
			}
			out = append(out, proxyapi.Denial{Tool: d.Tool, Resource: res, Reason: note(d.Reason, 200)})
		}
	}
	return out
}

// resultTexts returns the text of a tool_result's content: a string, or a
// list of text blocks.
func resultTexts(raw json.RawMessage) []string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return []string{s}
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &blocks) != nil {
		return nil
	}
	var out []string
	for _, b := range blocks {
		if b.Type == "text" {
			out = append(out, b.Text)
		}
	}
	return out
}

// note makes agent-supplied text fit the audit log: no control or format
// characters, at most n bytes, cut on a rune boundary.
func note(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	for len(s) > n {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}
