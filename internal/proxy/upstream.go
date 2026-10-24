package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lawi22/adim/internal/ids"
)

// MaxResponse bounds a model response body.
const MaxResponse = 32 << 20

// AnthropicVersion is the API version the proxy speaks upstream,
// whatever the worker asked for.
const AnthropicVersion = "2023-06-01"

// Call is one model call, as forwarded upstream.
type Call struct {
	Engagement string
	Worker     string
	Body       []byte
}

// Response is the model's answer.
type Response struct {
	Status    int
	Body      []byte
	RequestID string
}

// Upstream answers model calls.
type Upstream interface {
	Messages(ctx context.Context, c Call) (*Response, error)
}

// Anthropic forwards calls to the Anthropic API with the real key. The
// key is set here and nowhere else; nothing the worker sent but the body
// goes upstream.
type Anthropic struct {
	BaseURL string // e.g. https://api.anthropic.com
	Key     string
	Client  *http.Client
}

// Messages posts the call to /v1/messages.
func (a *Anthropic) Messages(ctx context.Context, c Call) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(a.BaseURL, "/")+"/v1/messages", bytes.NewReader(c.Body))
	if err != nil {
		return nil, fmt.Errorf("build upstream request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Api-Key", a.Key)
	req.Header.Set("Anthropic-Version", AnthropicVersion)
	hc := a.Client
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Minute}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upstream: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("read upstream response: %w", err)
	}
	if len(body) > MaxResponse {
		return nil, fmt.Errorf("upstream response is over %d bytes", MaxResponse)
	}
	return &Response{Status: resp.StatusCode, Body: body, RequestID: resp.Header.Get("Request-Id")}, nil
}

// Scripted replays recorded responses instead of calling a model, so
// tests need no API key. Each worker reads <dir>/<worker>.jsonl, or
// <dir>/default.jsonl if there is none, one response per line, from the
// start; once the script runs out, every call fails.
type Scripted struct {
	dir     string
	mu      sync.Mutex
	scripts map[string]*script // engagement/worker -> its script
}

type script struct {
	name  string
	lines [][]byte
	next  int
}

// NewScripted returns a scripted model reading scripts from dir.
func NewScripted(dir string) (*Scripted, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("scripted model: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("scripted model: %s is not a directory", dir)
	}
	return &Scripted{dir: dir, scripts: map[string]*script{}}, nil
}

// Messages returns the worker's next scripted response.
func (s *Scripted) Messages(_ context.Context, c Call) (*Response, error) {
	if !ids.ValidEngagement(c.Engagement) || !ids.ValidWorker(c.Worker) {
		return nil, fmt.Errorf("scripted model: invalid worker %s/%s", c.Engagement, c.Worker)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := c.Engagement + "/" + c.Worker
	sc := s.scripts[key]
	if sc == nil {
		var err error
		if sc, err = s.load(c.Worker); err != nil {
			return nil, err
		}
		s.scripts[key] = sc
	}
	if sc.next >= len(sc.lines) {
		return scriptError(fmt.Sprintf("scripted model: %s ran out after %d responses", sc.name, len(sc.lines))), nil
	}
	body := sc.lines[sc.next]
	sc.next++
	return &Response{Status: http.StatusOK, Body: body, RequestID: fmt.Sprintf("scripted-%s-%d", c.Worker, sc.next)}, nil
}

func (s *Scripted) load(worker string) (*script, error) {
	for _, name := range []string{worker + ".jsonl", "default.jsonl"} {
		f, err := os.Open(filepath.Join(s.dir, name)) //nolint:gosec // G304: name is a validated worker name.
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("scripted model: %w", err)
		}
		defer func() { _ = f.Close() }()
		sc := &script{name: name}
		sr := bufio.NewScanner(f)
		sr.Buffer(make([]byte, 0, 64<<10), MaxResponse)
		for n := 1; sr.Scan(); n++ {
			line := bytes.TrimSpace(sr.Bytes())
			if len(line) == 0 {
				continue
			}
			var probe map[string]json.RawMessage
			if json.Unmarshal(line, &probe) != nil {
				return nil, fmt.Errorf("scripted model: %s line %d is not a JSON object", name, n)
			}
			sc.lines = append(sc.lines, bytes.Clone(line))
		}
		if err := sr.Err(); err != nil {
			return nil, fmt.Errorf("scripted model: read %s: %w", name, err)
		}
		return sc, nil
	}
	return nil, fmt.Errorf("scripted model: no %s.jsonl or default.jsonl in %s", worker, s.dir)
}

func scriptError(msg string) *Response {
	b, _ := json.Marshal(apiError("api_error", msg))
	return &Response{Status: http.StatusInternalServerError, Body: b}
}
