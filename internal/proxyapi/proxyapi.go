// Package proxyapi is the API between adim-proxy and adimd, served by
// adimd on a unix socket that only the proxy's container mounts. The
// socket a request arrives on identifies the caller, so it carries no
// credential. Tokens travel only as their SHA-256.
//
// The package does not depend on the broker, so the proxy binary carries
// none of it.
package proxyapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// MaxBody bounds a request or response body.
const MaxBody = 64 << 10

// AuthorizeRequest asks whether a model call may go ahead. It carries
// the access_denied results the worker's agent sends back to the model
// in this call, for adimd to log.
type AuthorizeRequest struct {
	TokenHash   string   `json:"token_sha256"`
	Model       string   `json:"model"`
	PolicyError string   `json:"policy_error,omitempty"`
	Denials     []Denial `json:"denials,omitempty"`
}

// Denial is one access_denied tool result the agent reported.
type Denial struct {
	Tool     string `json:"tool"`
	Resource string `json:"resource"`
	Reason   string `json:"reason"`
}

// Grant lets a call go ahead.
type Grant struct {
	Engagement string `json:"engagement"`
	Worker     string `json:"worker"`
	Model      string `json:"model"`
	Remaining  int64  `json:"remaining"`
}

// RecordRequest reports a call the model answered, or failed to.
type RecordRequest struct {
	TokenHash           string   `json:"token_sha256"`
	Model               string   `json:"model"`
	Status              int      `json:"status"`
	InputTokens         int64    `json:"input_tokens"`
	OutputTokens        int64    `json:"output_tokens"`
	CacheCreationTokens int64    `json:"cache_creation_input_tokens"`
	CacheReadTokens     int64    `json:"cache_read_input_tokens"`
	ToolCalls           []string `json:"tool_calls"`
	StopReason          string   `json:"stop_reason"`
	DurationMS          int64    `json:"duration_ms"`
	Error               string   `json:"error,omitempty"`
}

// RecordResult is the worker's budget after the call.
type RecordResult struct {
	Used      int64 `json:"tokens_used"`
	Budget    int64 `json:"token_budget"`
	Remaining int64 `json:"remaining"`
	Suspended bool  `json:"suspended"`
}

// ErrorResponse is the body of every error.
type ErrorResponse struct {
	Error string `json:"error"`
}

// Errors a Ledger returns, which the server maps to statuses.
var (
	ErrUnknownToken = errors.New("unknown token")
	ErrDenied       = errors.New("denied")
	ErrInvalid      = errors.New("invalid request")
)

// Ledger is what adimd provides behind the socket.
type Ledger interface {
	Authorize(ctx context.Context, req AuthorizeRequest) (*Grant, error)
	Record(ctx context.Context, req RecordRequest) (*RecordResult, error)
}

// Handler serves the API.
func Handler(l Ledger, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/authorize", func(w http.ResponseWriter, r *http.Request) {
		var req AuthorizeRequest
		if decode(w, r, &req) {
			// Detached: a decision is logged even if the proxy goes away.
			reply(w, logger, r, func() (any, error) { return l.Authorize(context.WithoutCancel(r.Context()), req) })
		}
	})
	mux.HandleFunc("POST /v1/record", func(w http.ResponseWriter, r *http.Request) {
		var req RecordRequest
		if decode(w, r, &req) {
			reply(w, logger, r, func() (any, error) { return l.Record(context.WithoutCancel(r.Context()), req) })
		}
	})
	return mux
}

// Listen creates the socket at path, replacing a stale one. The socket is
// world-connectable: the proxy runs as another user, and the directory it
// sits in is mounted only into adimd and the proxy.
func Listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // G301: the proxy, another user, must reach the socket.
		return nil, fmt.Errorf("proxy socket dir: %w", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove stale proxy socket: %w", err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o666); err != nil { //nolint:gosec // G302: see above.
		_ = ln.Close()
		return nil, fmt.Errorf("chmod proxy socket: %w", err)
	}
	return ln, nil
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "invalid request body: " + err.Error()})
		return false
	}
	return true
}

func reply(w http.ResponseWriter, logger *slog.Logger, r *http.Request, fn func() (any, error)) {
	v, err := fn()
	if err == nil {
		writeJSON(w, http.StatusOK, v)
		return
	}
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrUnknownToken):
		status = http.StatusUnauthorized
	case errors.Is(err, ErrDenied):
		status = http.StatusForbidden
	case errors.Is(err, ErrInvalid):
		status = http.StatusBadRequest
	default:
		logger.Error("proxy api", "path", r.URL.Path, "err", err)
	}
	writeJSON(w, status, ErrorResponse{Error: err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Client calls the API over the socket.
type Client struct {
	hc *http.Client
}

// NewClient returns a client for the socket at path.
func NewClient(path string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		MaxIdleConns: 16,
	}
	return &Client{hc: &http.Client{Transport: tr, Timeout: 30 * time.Second}}
}

// APIError is a non-2xx answer from adimd.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("adimd: %d %s", e.Status, e.Message) }

// Authorize asks adimd whether a call may go ahead.
func (c *Client) Authorize(ctx context.Context, req AuthorizeRequest) (*Grant, error) {
	var g Grant
	return &g, c.do(ctx, "/v1/authorize", req, &g)
}

// Record reports a call to adimd.
func (c *Client) Record(ctx context.Context, req RecordRequest) (*RecordResult, error) {
	var res RecordResult
	return &res, c.do(ctx, "/v1/record", req, &res)
}

func (c *Client) do(ctx context.Context, path string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://adimd"+path, bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("adimd: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body2 := io.LimitReader(resp.Body, MaxBody)
	if resp.StatusCode != http.StatusOK {
		var e ErrorResponse
		if json.NewDecoder(body2).Decode(&e) != nil || e.Error == "" {
			e.Error = resp.Status
		}
		return &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	if err := json.NewDecoder(body2).Decode(out); err != nil {
		return fmt.Errorf("decode adimd response: %w", err)
	}
	return nil
}
