package engagement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/pmapi"
)

// maxForbiddenPath bounds the path logged for a refused PM request.
const maxForbiddenPath = 200

// pmBackend is what one engagement's PM socket reaches. Everything it
// does is in the PM's name, on the PM's own engagement.
type pmBackend struct {
	s  *Service
	id string
}

func (s *Service) pmBackend(id string) pmapi.Backend { return pmBackend{s: s, id: id} }

func (b pmBackend) actor() string { return audit.PMActor(b.id) }

// pmErr maps service errors to statuses on the PM socket.
func pmErr(err error) error {
	if err == nil {
		return nil
	}
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, ErrState):
		status = http.StatusConflict
	case errors.Is(err, ErrInvalid):
		status = http.StatusBadRequest
	}
	return &pmapi.APIError{Status: status, Message: err.Error()}
}

func (b pmBackend) Status(context.Context) (*pmapi.Status, error) {
	b.s.mu.Lock()
	defer b.s.mu.Unlock()
	e, err := b.s.store.load(b.id)
	if err != nil {
		return nil, pmErr(err)
	}
	return b.s.pmStatus(e)
}

// pmStatus renders the engagement for its PM. Called with s.mu held.
func (s *Service) pmStatus(e *Engagement) (*pmapi.Status, error) {
	st := &pmapi.Status{
		Engagement: e.ID, State: string(e.State), Iteration: e.Iteration, Brief: e.Brief,
		Feedback: e.Feedback, Denial: e.Denial, Workers: []pmapi.WorkerStatus{},
		Reported: e.Iteration > 0 && e.Reported == e.Iteration,
	}
	if e.Proposal != nil {
		st.Proposal = &pmapi.Proposal{Number: e.Proposal.Number, Workers: e.Proposal.Workers}
	}
	for _, name := range slices.Sorted(maps.Keys(e.Workers)) {
		w := e.Workers[name]
		st.Workers = append(st.Workers, pmapi.WorkerStatus{
			Name: name, Role: w.Role, State: string(w.State), ExitCode: w.ExitCode, Model: w.Model,
			TokensUsed: w.TokensUsed, TokenBudget: w.TokenBudget, Calls: w.Calls, Deadline: w.Deadline,
		})
	}
	if e.Amendment != nil {
		st.Amendment = &pmapi.Amendment{Number: e.Amendment.Number, Worker: e.Amendment.Worker}
	}
	if e.Review != nil {
		st.Review = &pmapi.Review{State: e.Review.State}
		if e.Review.State == ReviewDone {
			rec, err := s.loadReview(e)
			if err != nil {
				return nil, pmErr(err)
			}
			for _, r := range rec.Results {
				st.Review.Checks = append(st.Review.Checks, pmapi.Check{Name: r.Name, Status: string(r.Status), Summary: r.Summary})
			}
		}
	}
	// The version covers what the PM acts on, not the counters that move
	// with every model call.
	v := *st
	v.Workers = nil
	for _, w := range st.Workers {
		v.Workers = append(v.Workers, pmapi.WorkerStatus{Name: w.Name, State: w.State, ExitCode: w.ExitCode, Model: w.Model, TokenBudget: w.TokenBudget})
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	st.Version = hex.EncodeToString(sum[:8])
	st.Catalog = string(s.cfg.Catalog.Source())
	return st, nil
}

func (b pmBackend) Audit(_ context.Context, after uint64, limit int) (*pmapi.AuditPage, error) {
	p := &pmapi.AuditPage{Entries: []pmapi.AuditEntry{}}
	_, err := audit.ReadFile(b.s.cfg.AuditPath, func(en audit.Entry) error {
		if en.Engagement != b.id || en.Seq <= after {
			return nil
		}
		if len(p.Entries) == limit {
			p.More = true
			return nil
		}
		p.Entries = append(p.Entries, pmapi.AuditEntry{Seq: en.Seq, TS: en.TS, Actor: en.Actor, Event: en.Event, Data: en.Data})
		return nil
	})
	if err != nil {
		return nil, pmErr(fmt.Errorf("read audit log: %w", err))
	}
	return p, nil
}

func (b pmBackend) status(e *Engagement, err error) (*pmapi.Status, error) {
	if err != nil {
		return nil, pmErr(err)
	}
	b.s.mu.Lock()
	defer b.s.mu.Unlock()
	if e, err = b.s.store.load(e.ID); err != nil {
		return nil, pmErr(err)
	}
	return b.s.pmStatus(e)
}

func (b pmBackend) Propose(ctx context.Context, req pmapi.ProposeRequest) (*pmapi.Status, error) {
	ms := make([][]byte, len(req.Manifests))
	for i, m := range req.Manifests {
		ms[i] = []byte(m)
	}
	return b.status(b.s.Propose(ctx, b.id, b.actor(), ms, req.Rationale))
}

func (b pmBackend) Amend(ctx context.Context, req pmapi.AmendRequest) (*pmapi.Status, error) {
	return b.status(b.s.Amend(ctx, b.id, b.actor(), []byte(req.Manifest), req.Rationale))
}

func (b pmBackend) Suspend(ctx context.Context, worker string) (*pmapi.Status, error) {
	return b.status(b.s.Suspend(ctx, b.id, worker, b.actor()))
}

func (b pmBackend) Terminate(ctx context.Context, worker string) (*pmapi.Status, error) {
	return b.status(b.s.Terminate(ctx, b.id, worker, b.actor()))
}

func (b pmBackend) Report(ctx context.Context, r pmapi.Report) (*pmapi.ReportResult, error) {
	in := ReportInput{Summary: r.Summary}
	for _, c := range r.Claims {
		in.Claims = append(in.Claims, ClaimInput(c))
	}
	rec, err := b.s.SubmitReport(ctx, b.id, b.actor(), in)
	if err != nil {
		return nil, pmErr(err)
	}
	return &pmapi.ReportResult{Claims: len(rec.Claims), Uncited: rec.Uncited, Unresolved: rec.Unresolved}, nil
}

// Forbidden logs a request the PM socket refused (invariant 7).
func (b pmBackend) Forbidden(ctx context.Context, method, path string) {
	resource := method + " " + path
	resource = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, resource)
	if r := []rune(resource); len(r) > maxForbiddenPath {
		resource = string(r[:maxForbiddenPath])
	}
	b.s.mu.Lock()
	defer b.s.mu.Unlock()
	if err := b.s.log(ctx, b.id, audit.ActorBroker, "access.denied", map[string]any{
		"worker": manifest.PMWorker, "resource": resource, "reason": "not a PM call on pm.sock", "reported_by": "broker",
	}); err != nil {
		b.s.cfg.Logger.Error("log refused pm request", "engagement", b.id, "err", err)
	}
}
