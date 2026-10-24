// Package engagement is the broker core: the engagement state machine and
// the operations that move engagements and workers through it. Every
// state change happens here and is recorded in the audit log first.
package engagement

import (
	"errors"
	"slices"
	"time"

	"github.com/lawi22/adim/internal/runtime"
)

// State is an engagement's lifecycle state.
type State string

// Engagement states, from PLAN.md.
const (
	Draft    State = "draft"
	Proposed State = "proposed"
	Approved State = "approved"
	Running  State = "running"
	InReview State = "in_review"
	Promoted State = "promoted"
	Closed   State = "closed"
)

// transitions lists, for each state, the states it may move to. Any state
// but closed may also move to closed.
var transitions = map[State][]State{
	Draft:    {Proposed},
	Proposed: {Approved, Draft},
	Approved: {Running},
	Running:  {InReview},
	InReview: {Promoted, Running},
	Promoted: {},
}

// CanTransition reports whether an engagement may move from one state to
// another.
func CanTransition(from, to State) bool {
	if from == Closed {
		return false
	}
	return to == Closed || slices.Contains(transitions[from], to)
}

// WorkerState is a worker's lifecycle state.
type WorkerState string

// Worker states.
const (
	WorkerRunning    WorkerState = "running"
	WorkerSuspended  WorkerState = "suspended"
	WorkerExited     WorkerState = "exited"
	WorkerTerminated WorkerState = "terminated"
)

func (s WorkerState) active() bool { return s == WorkerRunning || s == WorkerSuspended }

// Engagement is one unit of work, as the broker persists it.
type Engagement struct {
	ID             string             `json:"id"`
	Repo           string             `json:"repo"`
	Commit         string             `json:"commit"`
	State          State              `json:"state"`
	Brief          string             `json:"brief,omitempty"`
	Proposal       *Proposal          `json:"proposal,omitempty"`
	Proposals      int                `json:"proposals"`
	Workers        map[string]*Worker `json:"workers,omitempty"`
	CreatedAt      time.Time          `json:"created_at"`
	ArchiveExpires *time.Time         `json:"archive_expires,omitempty"`
}

// Proposal is the current staffing plan: one manifest per worker.
type Proposal struct {
	Number    int               `json:"number"`
	Workers   []string          `json:"workers"`
	Manifests map[string]string `json:"manifests"` // worker -> manifest SHA-256
	Hash      string            `json:"manifests_sha256"`
	Rationale string            `json:"rationale,omitempty"`
}

// Worker is a provisioned worker.
type Worker struct {
	Name         string         `json:"name"`
	Role         string         `json:"role"`
	UID          int            `json:"uid"`
	ManifestHash string         `json:"manifest_sha256"`
	Handle       runtime.Handle `json:"handle"`
	State        WorkerState    `json:"state"`
	ExitCode     *int           `json:"exit_code,omitempty"`
	// Model, TokenBudget and Deadline come from the approved manifest.
	Model       string    `json:"model"`
	TokenBudget int64     `json:"token_budget"`
	Deadline    time.Time `json:"deadline"`
	// TokenHash is the SHA-256 of the worker's proxy token; the token
	// itself is only ever in the worker's environment.
	TokenHash  string `json:"token_sha256"`
	TokensUsed int64  `json:"tokens_used"`
	Calls      int64  `json:"calls"`
	Denials    int64  `json:"denials"`
}

// Errors returned by the service, for callers to map to responses.
var (
	ErrNotFound = errors.New("not found")
	ErrState    = errors.New("not allowed in the current state")
	ErrInvalid  = errors.New("invalid request")
)
