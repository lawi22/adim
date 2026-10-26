// Package poapi is the PO's HTTP API to adimd, and its client. Every
// request must carry the PO token; adimd stores only its SHA-256.
package poapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/engagement"
)

// MaxBody bounds a request body.
const MaxBody = 2 << 20

// CreateRequest starts an engagement.
type CreateRequest struct {
	Repo   string `json:"repo"`
	Commit string `json:"commit"`
}

// BriefRequest sets a brief.
type BriefRequest struct {
	Brief string `json:"brief"`
}

// ProposeRequest submits manifests, as YAML text.
type ProposeRequest struct {
	Manifests []string `json:"manifests"`
	Rationale string   `json:"rationale"`
}

// ApproveRequest approves the proposal with the given hash.
type ApproveRequest struct {
	Hash string `json:"manifests_sha256"`
}

// DenyRequest denies the current proposal.
type DenyRequest struct {
	Reason string `json:"reason"`
}

// AmendRequest submits one amended manifest, as YAML text.
type AmendRequest struct {
	Manifest  string `json:"manifest"`
	Rationale string `json:"rationale"`
}

// AmendmentDecision approves the amendment with the given hash.
type AmendmentDecision struct {
	Hash string `json:"manifest_sha256"`
}

// RejectRequest sends an iteration back with feedback.
type RejectRequest struct {
	Feedback string `json:"feedback"`
}

// ErrorResponse is the body of every error.
type ErrorResponse struct {
	Error string `json:"error"`
}

// Server serves the PO API.
type Server struct {
	svc       *engagement.Service
	tokenHash []byte
	auditPath string
	logger    *slog.Logger
}

// NewServer returns a server that accepts the token whose SHA-256 is
// tokenHashHex.
func NewServer(svc *engagement.Service, tokenHashHex, auditPath string, logger *slog.Logger) (*Server, error) {
	h, err := hex.DecodeString(strings.TrimSpace(tokenHashHex))
	if err != nil || len(h) != sha256.Size {
		return nil, errors.New("po api: the PO token hash must be 64 hex characters")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{svc: svc, tokenHash: h, auditPath: auditPath, logger: logger}, nil
}

// HashToken returns the hex SHA-256 of a PO token, as adimd stores it.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Handler returns the API's routes behind token authentication.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/engagements", s.create)
	mux.HandleFunc("GET /v1/engagements", s.list)
	mux.HandleFunc("GET /v1/engagements/{id}", s.get)
	mux.HandleFunc("PUT /v1/engagements/{id}/brief", s.brief)
	mux.HandleFunc("POST /v1/engagements/{id}/proposal", s.propose)
	mux.HandleFunc("GET /v1/engagements/{id}/proposal", s.proposal)
	mux.HandleFunc("POST /v1/engagements/{id}/approve", s.approve)
	mux.HandleFunc("POST /v1/engagements/{id}/deny", s.deny)
	mux.HandleFunc("POST /v1/engagements/{id}/workers/{worker}/suspend", s.suspend)
	mux.HandleFunc("POST /v1/engagements/{id}/workers/{worker}/terminate", s.terminate)
	mux.HandleFunc("POST /v1/engagements/{id}/close", s.close)
	mux.HandleFunc("POST /v1/engagements/{id}/amendment", s.amend)
	mux.HandleFunc("GET /v1/engagements/{id}/amendment", s.amendment)
	mux.HandleFunc("POST /v1/engagements/{id}/amendment/approve", s.approveAmendment)
	mux.HandleFunc("POST /v1/engagements/{id}/amendment/deny", s.denyAmendment)
	mux.HandleFunc("GET /v1/engagements/{id}/review", s.review)
	mux.HandleFunc("POST /v1/engagements/{id}/review/recheck", s.recheck)
	// Invariant 8: promotion exists only here, behind the PO token.
	mux.HandleFunc("POST /v1/engagements/{id}/promote", s.promote)
	mux.HandleFunc("POST /v1/engagements/{id}/reject", s.reject)
	mux.HandleFunc("GET /v1/engagements/{id}/pm", s.pm)
	mux.HandleFunc("POST /v1/engagements/{id}/pm/approve", s.approvePM)
	mux.HandleFunc("GET /v1/audit", s.auditLog)
	mux.HandleFunc("GET /v1/repos", s.repos)
	mux.HandleFunc("GET /v1/events", s.events)
	return s.authenticate(mux)
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(token))
		if !ok || subtle.ConstantTimeCompare(sum[:], s.tokenHash) != 1 {
			writeJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "missing or invalid PO token"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		next.ServeHTTP(w, r)
	})
}

// detached keeps a state change running if the client goes away, so an
// approval is never left half-provisioned.
func detached(r *http.Request) context.Context { return context.WithoutCancel(r.Context()) }

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	var req CreateRequest
	if s.decode(w, r, &req) {
		s.reply(w, r, func() (any, error) { return s.svc.Create(detached(r), req.Repo, req.Commit) })
	}
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) { return s.svc.List() })
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) { return s.svc.Get(r.PathValue("id")) })
}

func (s *Server) brief(w http.ResponseWriter, r *http.Request) {
	var req BriefRequest
	if s.decode(w, r, &req) {
		s.reply(w, r, func() (any, error) { return s.svc.SetBrief(detached(r), r.PathValue("id"), req.Brief) })
	}
}

func (s *Server) propose(w http.ResponseWriter, r *http.Request) {
	var req ProposeRequest
	if !s.decode(w, r, &req) {
		return
	}
	ms := make([][]byte, len(req.Manifests))
	for i, m := range req.Manifests {
		ms[i] = []byte(m)
	}
	// Until M7 the PO plays the PM, so proposals arrive on the PO API.
	s.reply(w, r, func() (any, error) {
		return s.svc.Propose(detached(r), r.PathValue("id"), audit.ActorPO, ms, req.Rationale)
	})
}

func (s *Server) proposal(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) { return s.svc.Proposal(r.PathValue("id")) })
}

func (s *Server) approve(w http.ResponseWriter, r *http.Request) {
	var req ApproveRequest
	if s.decode(w, r, &req) {
		s.reply(w, r, func() (any, error) { return s.svc.Approve(detached(r), r.PathValue("id"), req.Hash) })
	}
}

func (s *Server) deny(w http.ResponseWriter, r *http.Request) {
	var req DenyRequest
	if s.decode(w, r, &req) {
		s.reply(w, r, func() (any, error) { return s.svc.Deny(detached(r), r.PathValue("id"), req.Reason) })
	}
}

func (s *Server) suspend(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) {
		return s.svc.Suspend(detached(r), r.PathValue("id"), r.PathValue("worker"), audit.ActorPO)
	})
}

func (s *Server) terminate(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) {
		return s.svc.Terminate(detached(r), r.PathValue("id"), r.PathValue("worker"), audit.ActorPO)
	})
}

func (s *Server) close(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) { return s.svc.Close(detached(r), r.PathValue("id")) })
}

func (s *Server) amend(w http.ResponseWriter, r *http.Request) {
	var req AmendRequest
	if s.decode(w, r, &req) {
		// Until M7 the PO plays the PM, so amendments arrive on the PO API.
		s.reply(w, r, func() (any, error) {
			return s.svc.Amend(detached(r), r.PathValue("id"), audit.ActorPO, []byte(req.Manifest), req.Rationale)
		})
	}
}

func (s *Server) amendment(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) { return s.svc.Amendment(r.PathValue("id")) })
}

func (s *Server) approveAmendment(w http.ResponseWriter, r *http.Request) {
	var req AmendmentDecision
	if s.decode(w, r, &req) {
		s.reply(w, r, func() (any, error) { return s.svc.ApproveAmendment(detached(r), r.PathValue("id"), req.Hash) })
	}
}

func (s *Server) denyAmendment(w http.ResponseWriter, r *http.Request) {
	var req DenyRequest
	if s.decode(w, r, &req) {
		s.reply(w, r, func() (any, error) { return s.svc.DenyAmendment(detached(r), r.PathValue("id"), req.Reason) })
	}
}

func (s *Server) review(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) { return s.svc.Review(r.PathValue("id")) })
}

func (s *Server) recheck(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) { return s.svc.Recheck(detached(r), r.PathValue("id")) })
}

func (s *Server) promote(w http.ResponseWriter, r *http.Request) {
	var req engagement.PromoteRequest
	if s.decode(w, r, &req) {
		s.reply(w, r, func() (any, error) { return s.svc.Promote(detached(r), r.PathValue("id"), req) })
	}
}

func (s *Server) reject(w http.ResponseWriter, r *http.Request) {
	var req RejectRequest
	if s.decode(w, r, &req) {
		s.reply(w, r, func() (any, error) { return s.svc.Reject(detached(r), r.PathValue("id"), req.Feedback) })
	}
}

func (s *Server) pm(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) { return s.svc.PM(r.PathValue("id")) })
}

func (s *Server) approvePM(w http.ResponseWriter, r *http.Request) {
	var req AmendmentDecision
	if s.decode(w, r, &req) {
		s.reply(w, r, func() (any, error) { return s.svc.ApprovePM(detached(r), r.PathValue("id"), req.Hash) })
	}
}

func (s *Server) repos(w http.ResponseWriter, r *http.Request) {
	s.reply(w, r, func() (any, error) { return s.svc.Repos() })
}

// auditLog streams the raw log; the CLI verifies it locally. With
// ?engagement=, it streams only that engagement's entries, and only the
// ones the chain verifies up to: a view, not something to verify.
func (s *Server) auditLog(w http.ResponseWriter, r *http.Request) {
	if id := r.URL.Query().Get("engagement"); id != "" {
		s.auditOf(w, id)
		return
	}
	f, err := os.Open(s.auditPath)
	if err != nil {
		s.fail(w, fmt.Errorf("open audit log: %w", err))
		return
	}
	defer func() { _ = f.Close() }()
	w.Header().Set("Content-Type", "application/x-ndjson")
	if _, err := io.Copy(w, f); err != nil {
		s.logger.Error("stream audit log", "err", err)
	}
}

func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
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
	if err != nil {
		s.logger.Info("request refused", "method", r.Method, "path", r.URL.Path, "err", err)
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, engagement.ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, engagement.ErrState):
		status = http.StatusConflict
	case errors.Is(err, engagement.ErrInvalid):
		status = http.StatusBadRequest
	}
	writeJSON(w, status, ErrorResponse{Error: err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) auditOf(w http.ResponseWriter, id string) {
	var buf bytes.Buffer
	_, err := audit.ReadFile(s.auditPath, func(e audit.Entry) error {
		if e.Engagement != id {
			return nil
		}
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		buf.Write(append(b, '\n'))
		return nil
	})
	if err != nil {
		s.fail(w, fmt.Errorf("read audit log: %w", err))
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	_, _ = w.Write(buf.Bytes())
}

// Event stream timing.
const (
	eventPoll      = 500 * time.Millisecond
	eventHeartbeat = 15 * time.Second
)

// events streams an engagement's audit entries as server-sent events,
// from the one after Last-Event-ID (or ?after=), until the client goes
// away. Only entries the chain verifies are sent.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("engagement")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "events: pass ?engagement="})
		return
	}
	after, _ := strconv.ParseUint(r.Header.Get("Last-Event-ID"), 10, 64)
	if a, err := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64); err == nil && a > after {
		after = a
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{}) // a stream outlives the API's write timeout
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()
	tick := time.NewTicker(eventPoll)
	defer tick.Stop()
	last := time.Now()
	for {
		var buf bytes.Buffer
		_, err := audit.ReadFile(s.auditPath, func(e audit.Entry) error {
			if e.Engagement != id || e.Seq <= after {
				return nil
			}
			b, err := json.Marshal(e)
			if err != nil {
				return err
			}
			fmt.Fprintf(&buf, "id: %d\nevent: entry\ndata: %s\n\n", e.Seq, b)
			after = e.Seq
			return nil
		})
		if err != nil {
			s.logger.Error("event stream", "engagement", id, "err", err)
			return
		}
		if buf.Len() == 0 && time.Since(last) > eventHeartbeat {
			buf.WriteString(": heartbeat\n\n")
		}
		if buf.Len() > 0 {
			if _, err := w.Write(buf.Bytes()); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
			last = time.Now()
		}
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
		}
	}
}
