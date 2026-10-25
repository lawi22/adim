package engagement

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/manifest"
)

// FieldChange is one manifest field an amendment changes.
type FieldChange struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
	When  string `json:"when"` // when the change takes effect
}

// Amend submits a new manifest for one worker of a running engagement.
// Only its time limit, token budget, model and purpose may change; access
// to mounts and networks cannot be changed on a live container. actor is
// who amends: the PO acting as PM until M7, then the PM.
func (s *Service) Amend(ctx context.Context, id, actor string, raw []byte, rationale string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.State != Running {
		return nil, fmt.Errorf("%w: %s is %s; only a running engagement is amended", ErrState, id, e.State)
	}
	if e.Amendment != nil {
		return nil, fmt.Errorf("%w: amendment #%d for %s is awaiting a decision", ErrState, e.Amendment.Number, e.Amendment.Worker)
	}
	if err := checkBrief(rationale); rationale != "" && err != nil {
		return nil, fmt.Errorf("rationale: %w", err)
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	r, err := s.cfg.Catalog.Validate(m)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if m.Engagement != id {
		return nil, fmt.Errorf("%w: manifest is for %s, not %s", ErrInvalid, m.Engagement, id)
	}
	w := e.Workers[m.Worker]
	if w == nil {
		return nil, fmt.Errorf("worker %s/%s: %w", id, m.Worker, ErrNotFound)
	}
	if !w.State.live() {
		return nil, fmt.Errorf("%w: worker %s/%s is %s", ErrState, id, m.Worker, w.State)
	}
	cur, err := s.workerManifest(e, w)
	if err != nil {
		return nil, err
	}
	changes, err := amendedFields(cur.Manifest, m)
	if err != nil {
		return nil, err
	}
	n := e.Amendments + 1
	if err := writeAtomic(filepath.Join(s.store.engagementDir(id), amendmentManifest(n)), raw); err != nil {
		return nil, err
	}
	if err := s.log(ctx, id, actor, "amendment.submitted", map[string]any{
		"amendment": n, "worker": m.Worker, "manifest_sha256": r.Hash, "previous_sha256": cur.Hash,
		"rationale": rationale, "changes": changes,
	}); err != nil {
		return nil, err
	}
	e.Amendment = &Amendment{Number: n, Worker: m.Worker, Hash: r.Hash, Previous: cur.Hash, Rationale: rationale}
	e.Amendments = n
	return e, s.store.save(e)
}

// amendedFields returns what an amendment changes, refusing changes to
// anything but the time limit, token budget, model and purpose.
func amendedFields(cur, next *manifest.Manifest) ([]FieldChange, error) {
	fixed := []struct {
		name     string
		old, new []string
	}{
		{"role", []string{cur.Role}, []string{next.Role}},
		{"read", cur.Read, next.Read},
		{"write", cur.Write, next.Write},
		{"network", cur.Network, next.Network},
		{"inputs_from", cur.InputsFrom, next.InputsFrom},
	}
	for _, f := range fixed {
		if !slices.Equal(f.old, f.new) {
			return nil, fmt.Errorf("%w: an amendment cannot change %s; it can change ttl_minutes, token_budget, model and purpose",
				ErrInvalid, f.name)
		}
	}
	var out []FieldChange
	add := func(field, before, after, when string) {
		if before != after {
			out = append(out, FieldChange{Field: field, Old: before, New: after, When: when})
		}
	}
	add("ttl_minutes", strconv.Itoa(cur.TTLMinutes), strconv.Itoa(next.TTLMinutes), "on approval: the time limit restarts from then")
	add("token_budget", strconv.Itoa(cur.TokenBudget), strconv.Itoa(next.TokenBudget), "on approval: tokens already used still count")
	add("model", cur.Model, next.Model, "from the worker's next start; a running agent keeps its model")
	add("purpose", cur.Purpose, next.Purpose, "from the worker's next start")
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: the amendment changes nothing", ErrInvalid)
	}
	return out, nil
}

// AmendmentView is the broker-rendered amendment the PO decides on.
type AmendmentView struct {
	Engagement  string        `json:"engagement"`
	Number      int           `json:"number"`
	Worker      string        `json:"worker"`
	WorkerState WorkerState   `json:"worker_state"`
	TokensUsed  int64         `json:"tokens_used"`
	Hash        string        `json:"manifest_sha256"`
	Previous    string        `json:"previous_sha256"`
	Rationale   string        `json:"rationale"`
	Changes     []FieldChange `json:"changes"`
	BlastRadius string        `json:"blast_radius"`
}

// loadAmendment re-reads, re-validates and re-hashes the pending
// amendment's manifest. Called with s.mu held.
func (s *Service) loadAmendment(e *Engagement) (*manifest.Resolved, error) {
	a := e.Amendment
	b, err := os.ReadFile(filepath.Join(s.store.engagementDir(e.ID), amendmentManifest(a.Number)))
	if err != nil {
		return nil, fmt.Errorf("read amendment %s/%d: %w", e.ID, a.Number, err)
	}
	m, err := manifest.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("stored amendment %s/%d: %w", e.ID, a.Number, err)
	}
	r, err := s.cfg.Catalog.Validate(m)
	if err != nil {
		return nil, fmt.Errorf("stored amendment %s/%d: %w", e.ID, a.Number, err)
	}
	if m.Engagement != e.ID || m.Worker != a.Worker || r.Hash != a.Hash {
		return nil, fmt.Errorf("stored amendment %s/%d does not match the one submitted", e.ID, a.Number)
	}
	return r, nil
}

// Amendment renders the pending amendment from the stored manifests.
func (s *Service) Amendment(id string) (*AmendmentView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.Amendment == nil {
		return nil, fmt.Errorf("%w: %s has no amendment awaiting a decision", ErrState, id)
	}
	r, err := s.loadAmendment(e)
	if err != nil {
		return nil, err
	}
	w := e.Workers[e.Amendment.Worker]
	cur, err := s.workerManifest(e, w)
	if err != nil {
		return nil, err
	}
	changes, err := amendedFields(cur.Manifest, r.Manifest)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	if err := manifest.RenderBlastRadius(&b, r); err != nil {
		return nil, err
	}
	a := e.Amendment
	return &AmendmentView{
		Engagement: id, Number: a.Number, Worker: a.Worker, WorkerState: w.State, TokensUsed: w.TokensUsed,
		Hash: a.Hash, Previous: a.Previous, Rationale: a.Rationale, Changes: changes, BlastRadius: b.String(),
	}, nil
}

// ApproveAmendment records the PO's approval of the amendment with the
// given hash and applies it. A worker suspended at its limits resumes if
// the new limits leave it room.
func (s *Service) ApproveAmendment(ctx context.Context, id, hash string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	a := e.Amendment
	if a == nil {
		return nil, fmt.Errorf("%w: %s has no amendment awaiting a decision", ErrState, id)
	}
	if hash != a.Hash {
		return nil, fmt.Errorf("%w: the amendment is %s, not %s; review it again before approving", ErrState, a.Hash, hash)
	}
	r, err := s.loadAmendment(e)
	if err != nil {
		return nil, err
	}
	w := e.Workers[a.Worker]
	if w == nil || !w.State.live() {
		return nil, fmt.Errorf("%w: worker %s/%s is no longer running", ErrState, id, a.Worker)
	}
	if err := s.log(ctx, id, audit.ActorPO, "amendment.approved", map[string]any{
		"amendment": a.Number, "worker": a.Worker, "manifest_sha256": a.Hash, "previous_sha256": a.Previous,
	}); err != nil {
		return nil, err
	}
	m := r.Manifest
	w.ManifestHash, w.Manifest, w.TokenBudget = a.Hash, amendmentManifest(a.Number), int64(m.TokenBudget)
	if w.State.active() {
		w.Deadline = s.cfg.Now().UTC().Add(time.Duration(m.TTLMinutes) * time.Minute).Truncate(time.Second)
	} else {
		w.Model = m.Model
	}
	e.Amendment = nil
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	if w.State == WorkerSuspended && s.cfg.Now().Before(w.Deadline) && w.TokensUsed < w.TokenBudget {
		if err := s.cfg.Runtime.Unpause(ctx, w.Handle); err != nil {
			return nil, fmt.Errorf("resume %s/%s: %w", id, a.Worker, err)
		}
		if err := s.log(ctx, id, audit.ActorBroker, "worker.resumed", map[string]any{
			"worker": a.Worker, "reason": "amendment approved", "amendment": a.Number,
		}); err != nil {
			return nil, err
		}
		w.State = WorkerRunning
		if err := s.store.save(e); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// DenyAmendment refuses the pending amendment; the worker keeps its
// current manifest.
func (s *Service) DenyAmendment(ctx context.Context, id, reason string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	a := e.Amendment
	if a == nil {
		return nil, fmt.Errorf("%w: %s has no amendment awaiting a decision", ErrState, id)
	}
	if err := checkBrief(reason); err != nil {
		return nil, fmt.Errorf("reason: %w", err)
	}
	if err := s.log(ctx, id, audit.ActorPO, "amendment.denied", map[string]any{
		"amendment": a.Number, "worker": a.Worker, "manifest_sha256": a.Hash, "reason": reason,
	}); err != nil {
		return nil, err
	}
	e.Amendment = nil
	return e, s.store.save(e)
}
