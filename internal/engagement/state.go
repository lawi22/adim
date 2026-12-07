// Package engagement is the broker core: the engagement state machine and
// the operations that move engagements and workers through it. Every
// state change happens here and is recorded in the audit log first.
package engagement

import (
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/lawi22/adim/internal/manifest"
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
	// WorkerPending waits for the workers named in its inputs_from.
	WorkerPending    WorkerState = "pending"
	WorkerRunning    WorkerState = "running"
	WorkerSuspended  WorkerState = "suspended"
	WorkerExited     WorkerState = "exited"
	WorkerTerminated WorkerState = "terminated"
)

// active means the worker has a live container.
func (s WorkerState) active() bool { return s == WorkerRunning || s == WorkerSuspended }

// live means the worker is not done yet: active, or waiting to start.
func (s WorkerState) live() bool { return s.active() || s == WorkerPending }

// Active reports whether e has something in flight that needs the broker
// watching it: a running worker or PM, or checks being run. A broker
// restart is safe otherwise.
func (e *Engagement) Active() bool {
	if e.State == Closed {
		return false
	}
	if e.Review != nil && e.Review.State == ReviewChecking {
		return true
	}
	for _, w := range e.agents() {
		if w.State.active() {
			return true
		}
	}
	return false
}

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
	// BaselineHash is the baseline's tree hash right after export; the
	// path policy checks it never changes.
	BaselineHash string `json:"baseline_sha256"`
	// Iteration counts rounds of execution and review, from 1. A PO
	// rejection starts the next one.
	Iteration  int        `json:"iteration,omitempty"`
	Feedback   string     `json:"feedback,omitempty"` // the PO's last rejection feedback
	Amendment  *Amendment `json:"amendment,omitempty"`
	Amendments int        `json:"amendments"`
	Review     *Review    `json:"review,omitempty"`
	Promotion  *Promotion `json:"promotion,omitempty"`
	// PM is the engagement's PM agent, once the PO started it.
	PM *Worker `json:"pm,omitempty"`
	// Denial is the PO's reason for denying the last proposal, for the PM.
	Denial string `json:"denial,omitempty"`
	// Reported is the last iteration the PM reported on.
	Reported int `json:"reported,omitempty"`
}

// agent returns the worker or, for the PM's name, the PM.
func (e *Engagement) agent(name string) *Worker {
	if name == manifest.PMWorker {
		return e.PM
	}
	return e.Workers[name]
}

// agentMayRun reports whether the engagement's state lets an agent work:
// workers only while it runs, the PM until it is promoted or closed.
func (e *Engagement) agentMayRun(w *Worker) bool {
	if w == e.PM {
		return e.State != Promoted && e.State != Closed
	}
	return e.State == Running
}

// agents returns every worker and the PM, if any.
func (e *Engagement) agents() []*Worker {
	out := make([]*Worker, 0, len(e.Workers)+1)
	for _, name := range slices.Sorted(maps.Keys(e.Workers)) {
		out = append(out, e.Workers[name])
	}
	if e.PM != nil {
		out = append(out, e.PM)
	}
	return out
}

// Amendment is a pending change to one worker's manifest.
type Amendment struct {
	Number    int    `json:"number"`
	Worker    string `json:"worker"`
	Hash      string `json:"manifest_sha256"`
	Previous  string `json:"previous_sha256"`
	Rationale string `json:"rationale,omitempty"`
}

// Review states.
const (
	ReviewChecking = "checking"
	ReviewDone     = "done"
	ReviewError    = "error"
)

// Review is the broker's checks of the current iteration.
type Review struct {
	Iteration  int    `json:"iteration"`
	State      string `json:"state"`
	ChecksHash string `json:"checks_sha256,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Promotion records where promoted work went.
type Promotion struct {
	Branch    string `json:"branch"`
	Commit    string `json:"commit"`
	AuditHead string `json:"audit_head"`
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
	TokensUsed int64  `json:"tokens_used"` // this iteration
	Calls      int64  `json:"calls"`       // this iteration
	Denials    int64  `json:"denials"`
	// Iteration is the iteration the worker was last started for.
	Iteration int `json:"iteration,omitempty"`
	// TotalTokens and TotalCalls span every iteration.
	TotalTokens int64 `json:"total_tokens"`
	TotalCalls  int64 `json:"total_calls"`
	// Manifest is the stored manifest the worker runs under, relative to
	// the engagement's directory: the proposal's, or an amendment's.
	Manifest   string   `json:"manifest"`
	InputsFrom []string `json:"inputs_from,omitempty"`
	// Snapshots maps each inputs source to the tree hash of its copy.
	Snapshots map[string]string `json:"snapshots,omitempty"`
}

// Errors returned by the service, for callers to map to responses.
var (
	ErrNotFound = errors.New("not found")
	ErrState    = errors.New("not allowed in the current state")
	ErrInvalid  = errors.New("invalid request")
)
