// Package pmapi is the API between an engagement's PM and adimd, served
// by adimd on a unix socket that only that PM's container mounts. The
// socket a request arrives on identifies the caller: the PM of one
// engagement, and nothing else.
//
// The socket accepts only the PM's allowed calls (invariant 7): reading
// the engagement's status and audit entries, proposing, amending,
// suspending, terminating, reporting and waiting. Every other request is
// refused with 403 and logged.
//
// The package does not depend on the broker, so the agent binary carries
// none of it.
package pmapi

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
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits of the API.
const (
	MaxBody        = 1 << 20
	MaxAuditPage   = 500
	MaxWait        = 10 * time.Minute
	DefaultWait    = 5 * time.Minute
	SocketTarget   = "/run/adim"
	SocketName     = "pm.sock"
	defaultPolling = 500 * time.Millisecond
)

// SocketPath is where a PM container finds its socket.
const SocketPath = SocketTarget + "/" + SocketName

// Status is the engagement as the PM sees it.
type Status struct {
	Engagement string         `json:"engagement"`
	State      string         `json:"state"`
	Iteration  int            `json:"iteration"`
	Brief      string         `json:"brief"`
	Feedback   string         `json:"feedback,omitempty"`
	Denial     string         `json:"denial,omitempty"` // the PO's reason for denying the last proposal
	Proposal   *Proposal      `json:"proposal,omitempty"`
	Workers    []WorkerStatus `json:"workers"`
	Amendment  *Amendment     `json:"amendment,omitempty"`
	Review     *Review        `json:"review,omitempty"`
	Reported   bool           `json:"reported"` // the PM reported on this iteration
	Catalog    string         `json:"catalog"`  // the PO's profile catalog, CUE
	// Version changes whenever anything above changes.
	Version string `json:"version"`
}

// Proposal is the current staffing proposal.
type Proposal struct {
	Number  int      `json:"number"`
	Workers []string `json:"workers"`
}

// WorkerStatus is one worker.
type WorkerStatus struct {
	Name        string    `json:"name"`
	Role        string    `json:"role"`
	State       string    `json:"state"`
	ExitCode    *int      `json:"exit_code,omitempty"`
	Model       string    `json:"model"`
	TokensUsed  int64     `json:"tokens_used"`
	TokenBudget int64     `json:"token_budget"`
	Calls       int64     `json:"calls"`
	Deadline    time.Time `json:"deadline"`
}

// Amendment is a pending amendment.
type Amendment struct {
	Number int    `json:"number"`
	Worker string `json:"worker"`
}

// Review is the broker's checks of the current iteration.
type Review struct {
	State  string  `json:"state"`
	Checks []Check `json:"checks,omitempty"`
}

// Check is one check result.
type Check struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
}

// AuditEntry is one entry of the engagement's audit log.
type AuditEntry struct {
	Seq   uint64          `json:"seq"`
	TS    string          `json:"ts"`
	Actor string          `json:"actor"`
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

// AuditPage is a page of audit entries after a sequence number.
type AuditPage struct {
	Entries []AuditEntry `json:"entries"`
	More    bool         `json:"more"`
}

// ProposeRequest submits manifests, as YAML text.
type ProposeRequest struct {
	Manifests []string `json:"manifests"`
	Rationale string   `json:"rationale"`
}

// AmendRequest submits one amended manifest.
type AmendRequest struct {
	Manifest  string `json:"manifest"`
	Rationale string `json:"rationale"`
}

// WaitFor says what Wait waits for.
const (
	WaitChange = "change" // anything in the status changes
	WaitReview = "review" // the PM has something to do: review, a denial, or the end
)

// WaitRequest blocks until the status changes, or needs the PM.
type WaitRequest struct {
	For            string `json:"for"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// WaitResult is the status when the wait ended.
type WaitResult struct {
	Status   *Status `json:"status"`
	TimedOut bool    `json:"timed_out"`
}

// Report is the PM's report on an iteration: claims, each citing the
// audit entries it rests on.
type Report struct {
	Summary string  `json:"summary"`
	Claims  []Claim `json:"claims"`
}

// Claim is one statement and the audit sequence numbers it cites.
type Claim struct {
	Text  string   `json:"text"`
	Cites []uint64 `json:"cites"`
}

// ReportResult is how adimd resolved a report's citations.
type ReportResult struct {
	Claims     int `json:"claims"`
	Uncited    int `json:"uncited"`
	Unresolved int `json:"unresolved"`
}

// ErrorResponse is the body of every error.
type ErrorResponse struct {
	Error string `json:"error"`
}

// APIError is an error with the status it is served with.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return e.Message }

// Backend is what adimd provides behind one engagement's socket. Errors
// should be *APIError to choose their status.
type Backend interface {
	Status(ctx context.Context) (*Status, error)
	Audit(ctx context.Context, after uint64, limit int) (*AuditPage, error)
	Propose(ctx context.Context, req ProposeRequest) (*Status, error)
	Amend(ctx context.Context, req AmendRequest) (*Status, error)
	Suspend(ctx context.Context, worker string) (*Status, error)
	Terminate(ctx context.Context, worker string) (*Status, error)
	Report(ctx context.Context, r Report) (*ReportResult, error)
	// Forbidden records a refused request.
	Forbidden(ctx context.Context, method, path string)
}

// Server serves one engagement's socket.
type Server struct {
	b      Backend
	log    *slog.Logger
	poll   time.Duration
	mu     sync.Mutex
	seen   string // the status version last returned to the PM
	waitMu sync.Mutex
}

// NewServer returns a server for b. poll is how often Wait checks the
// status; zero means the default.
func NewServer(b Backend, logger *slog.Logger, poll time.Duration) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	if poll <= 0 {
		poll = defaultPolling
	}
	return &Server{b: b, log: logger, poll: poll}
}

// ServeHTTP routes exactly the allowed calls; everything else is refused
// and recorded. There is no fallback route.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
	ctx := r.Context()
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/v1/status":
		s.reply(w, r, func() (any, error) { return s.status(ctx) })
	case r.Method == http.MethodGet && path == "/v1/audit":
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > MaxAuditPage {
			limit = MaxAuditPage
		}
		s.reply(w, r, func() (any, error) { return s.b.Audit(ctx, after, limit) })
	case r.Method == http.MethodPost && path == "/v1/proposal":
		var req ProposeRequest
		if decode(w, r, &req) {
			s.reply(w, r, func() (any, error) { return s.seenStatus(s.b.Propose(ctx, req)) })
		}
	case r.Method == http.MethodPost && path == "/v1/amendment":
		var req AmendRequest
		if decode(w, r, &req) {
			s.reply(w, r, func() (any, error) { return s.seenStatus(s.b.Amend(ctx, req)) })
		}
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/v1/workers/") && strings.Count(path, "/") == 4:
		parts := strings.Split(path, "/") // "", v1, workers, name, action
		switch parts[4] {
		case "suspend":
			s.reply(w, r, func() (any, error) { return s.seenStatus(s.b.Suspend(ctx, parts[3])) })
		case "terminate":
			s.reply(w, r, func() (any, error) { return s.seenStatus(s.b.Terminate(ctx, parts[3])) })
		default:
			s.forbid(w, r)
		}
	case r.Method == http.MethodPost && path == "/v1/report":
		var req Report
		if decode(w, r, &req) {
			s.reply(w, r, func() (any, error) { return s.b.Report(ctx, req) })
		}
	case r.Method == http.MethodPost && path == "/v1/wait":
		var req WaitRequest
		if decode(w, r, &req) {
			s.reply(w, r, func() (any, error) { return s.wait(ctx, req) })
		}
	default:
		s.forbid(w, r)
	}
}

func (s *Server) forbid(w http.ResponseWriter, r *http.Request) {
	s.b.Forbidden(r.Context(), r.Method, r.URL.Path)
	writeJSON(w, http.StatusForbidden, ErrorResponse{Error: "forbidden: " + r.Method + " " + r.URL.Path + " is not a PM call"})
}

func (s *Server) status(ctx context.Context) (*Status, error) {
	return s.seenStatus(s.b.Status(ctx))
}

// seenStatus remembers the version the PM was last shown.
func (s *Server) seenStatus(st *Status, err error) (*Status, error) {
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.seen = st.Version
	s.mu.Unlock()
	return st, nil
}

// wait polls the status until it differs from what the PM last saw (for
// "change"), or until the PM has something to do (for "review").
func (s *Server) wait(ctx context.Context, req WaitRequest) (*WaitResult, error) {
	if req.For == "" {
		req.For = WaitChange
	}
	if req.For != WaitChange && req.For != WaitReview {
		return nil, &APIError{Status: http.StatusBadRequest, Message: fmt.Sprintf("wait for %q: want %q or %q", req.For, WaitChange, WaitReview)}
	}
	timeout := DefaultWait
	if req.TimeoutSeconds > 0 {
		timeout = min(time.Duration(req.TimeoutSeconds)*time.Second, MaxWait)
	}
	// One wait at a time; a PM has one conversation.
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	s.mu.Lock()
	seen := s.seen
	s.mu.Unlock()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(s.poll)
	defer tick.Stop()
	for {
		st, err := s.b.Status(ctx)
		if err != nil {
			return nil, err
		}
		done := st.Version != seen
		if req.For == WaitReview {
			done = NeedsPM(st)
		}
		if done {
			_, _ = s.seenStatus(st, nil)
			return &WaitResult{Status: st}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			_, _ = s.seenStatus(st, nil)
			return &WaitResult{Status: st, TimedOut: true}, nil
		case <-tick.C:
		}
	}
}

// NeedsPM reports whether the engagement waits on the PM: a denied
// proposal to redo, a finished review to report on, or the end.
func NeedsPM(st *Status) bool {
	switch st.State {
	case "draft", "closed", "promoted":
		return true
	case "in_review":
		return st.Review != nil && st.Review.State != "checking" && !st.Reported
	}
	return false
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "invalid request body: " + err.Error()})
		return false
	}
	return true
}

func (s *Server) reply(w http.ResponseWriter, r *http.Request, fn func() (any, error)) {
	v, err := fn()
	if err == nil {
		writeJSON(w, http.StatusOK, v)
		return
	}
	status := http.StatusInternalServerError
	var ae *APIError
	if errors.As(err, &ae) {
		status = ae.Status
	} else {
		s.log.Error("pm api", "path", r.URL.Path, "err", err)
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
	}
	// Wait can block for MaxWait.
	return &Client{hc: &http.Client{Transport: tr, Timeout: MaxWait + time.Minute}}
}

// Status returns the engagement's status.
func (c *Client) Status(ctx context.Context) (*Status, error) {
	var st Status
	return &st, c.do(ctx, http.MethodGet, "/v1/status", nil, &st)
}

// Audit returns the engagement's audit entries after seq.
func (c *Client) Audit(ctx context.Context, after uint64) (*AuditPage, error) {
	var p AuditPage
	q := url.Values{"after": {strconv.FormatUint(after, 10)}}
	return &p, c.do(ctx, http.MethodGet, "/v1/audit?"+q.Encode(), nil, &p)
}

// Propose submits a proposal.
func (c *Client) Propose(ctx context.Context, req ProposeRequest) (*Status, error) {
	var st Status
	return &st, c.do(ctx, http.MethodPost, "/v1/proposal", req, &st)
}

// Amend submits an amendment.
func (c *Client) Amend(ctx context.Context, req AmendRequest) (*Status, error) {
	var st Status
	return &st, c.do(ctx, http.MethodPost, "/v1/amendment", req, &st)
}

// Suspend freezes a worker.
func (c *Client) Suspend(ctx context.Context, worker string) (*Status, error) {
	var st Status
	return &st, c.do(ctx, http.MethodPost, "/v1/workers/"+url.PathEscape(worker)+"/suspend", struct{}{}, &st)
}

// Terminate stops a worker.
func (c *Client) Terminate(ctx context.Context, worker string) (*Status, error) {
	var st Status
	return &st, c.do(ctx, http.MethodPost, "/v1/workers/"+url.PathEscape(worker)+"/terminate", struct{}{}, &st)
}

// Report submits the PM's report.
func (c *Client) Report(ctx context.Context, r Report) (*ReportResult, error) {
	var res ReportResult
	return &res, c.do(ctx, http.MethodPost, "/v1/report", r, &res)
}

// Wait blocks until the status changes or needs the PM.
func (c *Client) Wait(ctx context.Context, req WaitRequest) (*WaitResult, error) {
	var res WaitResult
	return &res, c.do(ctx, http.MethodPost, "/v1/wait", req, &res)
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://adimd"+path, rd)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("adimd: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	rb := io.LimitReader(resp.Body, 4*MaxBody)
	if resp.StatusCode != http.StatusOK {
		var e ErrorResponse
		if json.NewDecoder(rb).Decode(&e) != nil || e.Error == "" {
			e.Error = resp.Status
		}
		return &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	if err := json.NewDecoder(rb).Decode(out); err != nil {
		return fmt.Errorf("decode adimd response: %w", err)
	}
	return nil
}
