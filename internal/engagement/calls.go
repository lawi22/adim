package engagement

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/runtime"
)

// Model calls. The proxy asks adimd to authorize every call before it
// forwards it, and to record it once the model has answered. A worker's
// proxy token is valid only while the worker is running: suspending,
// terminating or closing revokes it, and nothing un-revokes it.

// DefaultProxyURL is where workers reach the proxy on their network.
var DefaultProxyURL = "http://" + runtime.ProxyAlias + ":8080"

// TokenPrefix starts every worker proxy token.
const TokenPrefix = "adim_"

// MaxDenials is how many refused calls a worker may make before it is
// suspended, so a looping worker cannot flood the audit log.
const MaxDenials = 50

// Errors for the proxy API.
var (
	ErrUnknownToken = errors.New("unknown proxy token")
	ErrDenied       = errors.New("model call denied")
)

type workerRef struct{ engagement, worker string }

// newToken returns a fresh proxy token and its hex SHA-256.
func newToken() (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generate proxy token: %w", err)
	}
	t := TokenPrefix + hex.EncodeToString(b)
	return t, HashToken(t), nil
}

// HashToken returns the hex SHA-256 of a proxy token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CallRequest asks whether a model call may go ahead.
type CallRequest struct {
	TokenHash string
	Model     string
	// PolicyError is why the proxy refused the request body, if it did.
	// The call is then denied, and the attempt logged.
	PolicyError string
	// Denials are the access_denied tool results in the request: what the
	// sandbox refused the agent since its previous call.
	Denials []AgentDenial
}

// AgentDenial is an access_denied tool result the agent reported.
type AgentDenial struct {
	Tool     string
	Resource string
	Reason   string
}

// MaxAgentDenials is how many denials one call may report.
const MaxAgentDenials = 16

func (d *AgentDenial) check() error {
	if !toolNameRE.MatchString(d.Tool) || d.Resource == "" || len(d.Resource) > 256 {
		return fmt.Errorf("%w: denial for tool %q on %d-byte resource", ErrInvalid, d.Tool, len(d.Resource))
	}
	if err := checkNote(d.Resource); err != nil {
		return err
	}
	return checkNote(d.Reason)
}

// CallGrant lets a call go ahead.
type CallGrant struct {
	Engagement string `json:"engagement"`
	Worker     string `json:"worker"`
	Model      string `json:"model"`
	Remaining  int64  `json:"remaining"` // tokens left in the budget
}

// CallUsage is what one model call cost, as the proxy read it from the
// model's response.
type CallUsage struct {
	TokenHash           string
	Model               string
	Status              int // HTTP status of the model's answer; 0 if there was none
	InputTokens         int64
	OutputTokens        int64
	CacheCreationTokens int64
	CacheReadTokens     int64
	ToolCalls           []string // names of the tools the model asked to call
	StopReason          string
	DurationMS          int64
	Error               string
}

// Total is every token the call counts against the budget.
func (u *CallUsage) Total() int64 {
	return u.InputTokens + u.OutputTokens + u.CacheCreationTokens + u.CacheReadTokens
}

// CallResult is a worker's budget after a call.
type CallResult struct {
	Used      int64 `json:"tokens_used"`
	Budget    int64 `json:"token_budget"`
	Remaining int64 `json:"remaining"`
	Suspended bool  `json:"suspended"`
}

var (
	toolNameRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	shortRE    = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{0,64}$`)
)

const maxCallTokens = 1 << 32

func (u *CallUsage) check() error {
	for _, n := range []int64{u.InputTokens, u.OutputTokens, u.CacheCreationTokens, u.CacheReadTokens, u.DurationMS} {
		if n < 0 || n > maxCallTokens {
			return fmt.Errorf("%w: usage value %d out of range", ErrInvalid, n)
		}
	}
	if u.Status < 0 || u.Status > 599 {
		return fmt.Errorf("%w: status %d", ErrInvalid, u.Status)
	}
	if !shortRE.MatchString(u.Model) || !shortRE.MatchString(u.StopReason) {
		return fmt.Errorf("%w: model or stop reason is not a plain identifier", ErrInvalid)
	}
	if len(u.ToolCalls) > 128 {
		return fmt.Errorf("%w: %d tool calls", ErrInvalid, len(u.ToolCalls))
	}
	for _, t := range u.ToolCalls {
		if !toolNameRE.MatchString(t) {
			return fmt.Errorf("%w: tool name %q", ErrInvalid, t)
		}
	}
	return checkNote(u.Error)
}

// checkNote accepts short single-line text from the proxy.
func checkNote(s string) error {
	if len(s) > 500 {
		return fmt.Errorf("%w: text of %d bytes", ErrInvalid, len(s))
	}
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) }) {
		return fmt.Errorf("%w: text contains control or format characters", ErrInvalid)
	}
	return nil
}

// byToken finds the worker a token belongs to. Called with s.mu held.
func (s *Service) byToken(hash string) (*Engagement, *Worker, error) {
	ref, ok := s.tokens[hash]
	if !ok {
		return nil, nil, ErrUnknownToken
	}
	e, err := s.store.load(ref.engagement)
	if err != nil {
		return nil, nil, err
	}
	w := e.Workers[ref.worker]
	if w == nil || w.TokenHash != hash {
		return nil, nil, ErrUnknownToken
	}
	return e, w, nil
}

// AuthorizeCall decides whether a worker's model call may go ahead. Every
// refusal of a known token is logged as access.denied.
func (s *Service) AuthorizeCall(ctx context.Context, req CallRequest) (*CallGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := checkNote(req.PolicyError); err != nil {
		return nil, err
	}
	if len(req.Denials) > MaxAgentDenials {
		return nil, fmt.Errorf("%w: %d denials in one call", ErrInvalid, len(req.Denials))
	}
	for i := range req.Denials {
		if err := req.Denials[i].check(); err != nil {
			return nil, err
		}
	}
	e, w, err := s.byToken(req.TokenHash)
	if err != nil {
		return nil, err
	}
	// What the sandbox refused is logged whether or not this call goes
	// ahead; it already happened.
	for _, d := range req.Denials {
		if err := s.log(ctx, e.ID, audit.ActorProxy, "access.denied", map[string]any{
			"worker": w.Name, "tool": d.Tool, "resource": d.Resource, "reason": d.Reason, "reported_by": "agent",
		}); err != nil {
			return nil, err
		}
	}
	reason := s.denyReason(e, w, req)
	if reason == "" {
		return &CallGrant{Engagement: e.ID, Worker: w.Name, Model: w.Model, Remaining: w.TokenBudget - w.TokensUsed}, nil
	}
	model := req.Model
	if !shortRE.MatchString(model) {
		model = "(invalid)"
	}
	if err := s.log(ctx, e.ID, audit.ActorProxy, "access.denied", map[string]any{
		"worker": w.Name, "resource": "model", "model": model, "reason": reason, "reported_by": "proxy",
	}); err != nil {
		return nil, err
	}
	w.Denials++
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	if w.State == WorkerRunning && w.Denials >= MaxDenials {
		if err := s.suspend(ctx, e, w, audit.ActorBroker, "too many denied calls"); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrDenied, reason)
}

// denyReason returns why a call is refused, or "".
func (s *Service) denyReason(e *Engagement, w *Worker, req CallRequest) string {
	switch {
	case w.State != WorkerRunning || e.State != Running:
		return fmt.Sprintf("worker is %s; its token is revoked", w.State)
	case !s.cfg.Now().Before(w.Deadline):
		return "time limit reached"
	case w.TokensUsed >= w.TokenBudget:
		return "token budget exhausted"
	case req.PolicyError != "":
		return req.PolicyError
	case req.Model != w.Model:
		return fmt.Sprintf("model %q is not approved; the manifest allows %q", req.Model, w.Model)
	}
	return ""
}

// RecordCall logs a model call, counts its tokens against the worker's
// budget, and suspends the worker once the budget is spent. A call that
// was authorized is recorded even if the worker stopped in between.
func (s *Service) RecordCall(ctx context.Context, u CallUsage) (*CallResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := u.check(); err != nil {
		return nil, err
	}
	e, w, err := s.byToken(u.TokenHash)
	if err != nil {
		return nil, err
	}
	tools := u.ToolCalls
	if tools == nil {
		tools = []string{}
	}
	used := w.TokensUsed + u.Total()
	data := map[string]any{
		"worker": w.Name, "model": u.Model, "status": u.Status,
		"input_tokens": u.InputTokens, "output_tokens": u.OutputTokens,
		"cache_creation_input_tokens": u.CacheCreationTokens, "cache_read_input_tokens": u.CacheReadTokens,
		"tokens": u.Total(), "tokens_used": used, "token_budget": w.TokenBudget,
		"tool_calls": tools, "stop_reason": u.StopReason, "duration_ms": u.DurationMS,
	}
	if u.Error != "" {
		data["error"] = u.Error
	}
	if err := s.log(ctx, e.ID, audit.ActorProxy, "model.call", data); err != nil {
		return nil, err
	}
	w.TokensUsed, w.Calls = used, w.Calls+1
	w.TotalTokens, w.TotalCalls = w.TotalTokens+u.Total(), w.TotalCalls+1
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	res := &CallResult{Used: w.TokensUsed, Budget: w.TokenBudget, Remaining: max(0, w.TokenBudget-w.TokensUsed)}
	if w.State == WorkerRunning && w.TokensUsed >= w.TokenBudget {
		if err := s.suspend(ctx, e, w, audit.ActorBroker, "token budget exhausted"); err != nil {
			return nil, err
		}
		res.Suspended = true
	}
	return res, nil
}

// limitLoop suspends workers past their time limit, and keeps the proxy
// attached to every running worker's network.
func (s *Service) limitLoop() {
	limits := time.NewTicker(s.cfg.LimitInterval)
	defer limits.Stop()
	proxy := time.NewTicker(s.cfg.ProxyCheckInterval)
	defer proxy.Stop()
	for {
		select {
		case <-s.bg.Done():
			return
		case <-limits.C:
			if err := s.EnforceLimits(); err != nil {
				s.cfg.Logger.Error("enforce time limits", "err", err)
			}
		case <-proxy.C:
			s.checkProxy()
		}
	}
}

// EnforceLimits suspends every running worker past its time limit.
func (s *Service) EnforceLimits() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	engagements, err := s.store.list()
	if err != nil {
		return err
	}
	now := s.cfg.Now()
	var errs []error
	for _, e := range engagements {
		if e.State != Running {
			continue
		}
		for _, w := range e.Workers {
			if w.State != WorkerRunning || w.Deadline.IsZero() || now.Before(w.Deadline) {
				continue
			}
			if err := s.suspend(s.bg, e, w, audit.ActorBroker, "time limit reached"); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// checkProxy re-attaches the proxy to running workers' networks. Docker
// calls happen outside the lock.
func (s *Service) checkProxy() {
	s.mu.Lock()
	engagements, err := s.store.list()
	s.mu.Unlock()
	if err != nil {
		s.cfg.Logger.Error("check proxy", "err", err)
		return
	}
	for _, e := range engagements {
		if e.State != Running {
			continue
		}
		for _, w := range e.Workers {
			if w.State != WorkerRunning {
				continue
			}
			if err := s.cfg.Runtime.ConnectProxy(s.bg, w.Handle); err != nil && !errors.Is(err, runtime.ErrNotFound) && s.bg.Err() == nil {
				s.cfg.Logger.Error("connect proxy", "engagement", e.ID, "worker", w.Name, "err", err)
			}
		}
	}
}
