// Package proxy is adim-proxy: the only way agents reach a model. It
// holds the real API key, accepts per-worker tokens instead, asks adimd
// to authorize every call, and reports every call's usage back, so adimd
// can log it and enforce the worker's budget.
//
// The proxy decides nothing on its own beyond refusing malformed or
// out-of-policy requests: which tokens are valid, which model a worker
// may use and how much budget it has left are adimd's to say.
package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lawi22/adim/internal/proxyapi"
)

// MaxRequest bounds a request body.
const MaxRequest = 32 << 20

// TokenPrefix starts every worker token; see engagement.TokenPrefix.
const TokenPrefix = "adim_"

// Broker is adimd, as the proxy sees it.
type Broker interface {
	Authorize(ctx context.Context, req proxyapi.AuthorizeRequest) (*proxyapi.Grant, error)
	Record(ctx context.Context, req proxyapi.RecordRequest) (*proxyapi.RecordResult, error)
}

// Server is the worker-facing proxy.
type Server struct {
	broker   Broker
	upstream Upstream
	logger   *slog.Logger
	locks    keyedLocks
	// recordRetry is the pause between attempts to report a call.
	recordRetry time.Duration
}

// NewServer returns a proxy that authorizes calls with broker and answers
// them from upstream.
func NewServer(broker Broker, upstream Upstream, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{broker: broker, upstream: upstream, logger: logger, recordRetry: 250 * time.Millisecond}
}

// Handler serves POST /v1/messages and nothing else.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/messages", s.messages)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found_error", "the proxy serves POST /v1/messages only")
	})
	return mux
}

// apiError is the Messages API's error body, which SDKs understand.
func apiError(typ, msg string) map[string]any {
	return map[string]any{"type": "error", "error": map[string]string{"type": typ, "message": msg}}
}

func writeError(w http.ResponseWriter, status int, typ, msg string) {
	writeJSON(w, status, apiError(typ, msg))
}

// workerToken reads the token from x-api-key, as the SDKs send it, or
// from a bearer Authorization header.
func workerToken(r *http.Request) (string, bool) {
	t := r.Header.Get("X-Api-Key")
	if t == "" {
		t, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	if !strings.HasPrefix(t, TokenPrefix) || len(t) > 128 {
		return "", false
	}
	return t, true
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

func (s *Server) messages(w http.ResponseWriter, r *http.Request) {
	token, ok := workerToken(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication_error", "missing or malformed worker token")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequest))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", fmt.Sprintf("request body over %d bytes", MaxRequest))
		return
	}
	req, violation, err := parseRequest(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	hash := hashToken(token)

	// One call per worker at a time, so the budget adimd reports is never
	// stale by more than the call in flight.
	unlock, err := s.locks.lock(r.Context(), hash)
	if err != nil {
		return // the worker went away
	}
	defer unlock()

	grant, err := s.broker.Authorize(r.Context(), proxyapi.AuthorizeRequest{
		TokenHash: hash, Model: req.model, PolicyError: violation, Denials: agentDenials(req.fields),
	})
	if err != nil {
		var ae *proxyapi.APIError
		switch {
		case errors.As(err, &ae) && ae.Status == http.StatusUnauthorized:
			writeError(w, http.StatusUnauthorized, "authentication_error", "invalid worker token")
		case errors.As(err, &ae) && ae.Status == http.StatusForbidden:
			writeError(w, http.StatusForbidden, "permission_error", ae.Message)
		default:
			s.logger.Error("authorize", "err", err)
			writeError(w, http.StatusBadGateway, "api_error", "the broker could not authorize the call")
		}
		return
	}
	upBody, err := req.withMaxTokens(grant.Remaining)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}

	// Detached from the worker: once the call is sent, its cost is
	// recorded whether or not the worker is still listening.
	ctx := context.WithoutCancel(r.Context())
	start := time.Now()
	resp, upErr := s.upstream.Messages(ctx, Call{Engagement: grant.Engagement, Worker: grant.Worker, Body: upBody})
	rec := proxyapi.RecordRequest{
		TokenHash: hash, Model: grant.Model, DurationMS: time.Since(start).Milliseconds(), ToolCalls: []string{},
	}
	if upErr != nil {
		rec.Error = "upstream request failed"
		s.logger.Error("upstream", "engagement", grant.Engagement, "worker", grant.Worker, "err", upErr)
	} else {
		rec.Status = resp.Status
		if resp.Status == http.StatusOK {
			u, err := parseUsage(resp.Body)
			if err != nil {
				rec.Error = "unreadable model response"
			} else {
				rec.InputTokens, rec.OutputTokens = u.Usage.InputTokens, u.Usage.OutputTokens
				rec.CacheCreationTokens, rec.CacheReadTokens = u.Usage.CacheCreationTokens, u.Usage.CacheReadTokens
				rec.StopReason, rec.ToolCalls = u.StopReason, u.toolCalls()
			}
		}
	}
	if err := s.record(ctx, rec); err != nil {
		// The call happened but is not on record: withhold its answer.
		s.logger.Error("record call", "engagement", grant.Engagement, "worker", grant.Worker, "err", err,
			"input_tokens", rec.InputTokens, "output_tokens", rec.OutputTokens)
		writeError(w, http.StatusBadGateway, "api_error", "the broker could not record the call")
		return
	}
	if upErr != nil {
		writeError(w, http.StatusBadGateway, "api_error", "the model API could not be reached")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if resp.RequestID != "" {
		w.Header().Set("Request-Id", resp.RequestID)
	}
	w.WriteHeader(resp.Status)
	_, _ = w.Write(resp.Body)
}

// record reports a call, retrying briefly: adimd is local, so a failure
// is a restart, not a network.
func (s *Server) record(ctx context.Context, rec proxyapi.RecordRequest) error {
	var err error
	for attempt := range 3 {
		if attempt > 0 {
			time.Sleep(s.recordRetry)
		}
		if _, err = s.broker.Record(ctx, rec); err == nil {
			return nil
		}
		var ae *proxyapi.APIError
		if errors.As(err, &ae) && ae.Status/100 == 4 {
			return err // adimd refused it; retrying will not help
		}
	}
	return err
}

// keyedLocks is one mutex per key, created on demand and dropped when
// unused.
type keyedLocks struct {
	mu sync.Mutex
	m  map[string]*keyLock
}

type keyLock struct {
	ch   chan struct{}
	refs int
}

func (k *keyedLocks) lock(ctx context.Context, key string) (func(), error) {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*keyLock{}
	}
	l := k.m[key]
	if l == nil {
		l = &keyLock{ch: make(chan struct{}, 1)}
		k.m[key] = l
	}
	l.refs++
	k.mu.Unlock()

	release := func() {
		k.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
	select {
	case l.ch <- struct{}{}:
		return func() { <-l.ch; release() }, nil
	case <-ctx.Done():
		release()
		return nil, ctx.Err()
	}
}
