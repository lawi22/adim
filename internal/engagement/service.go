package engagement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/canonjson"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/runtime"
	"github.com/lawi22/adim/internal/sandbox"
)

// MaxBriefLen is the longest brief, in runes.
const MaxBriefLen = 10000

// DefaultRetention is how long closed sandboxes are archived.
const DefaultRetention = 30 * 24 * time.Hour

// Config wires a Service to its dependencies.
type Config struct {
	StateDir  string // broker state root; sandboxes live under it
	Repos     sandbox.Repos
	Catalog   *manifest.Catalog
	Runtime   runtime.Runtime
	Audit     *audit.Log
	AuditPath string // the file Audit writes, read back to check approvals
	UIDMin    int
	UIDMax    int
	Limits    runtime.Limits
	Retention time.Duration
	Now       func() time.Time
	Logger    *slog.Logger
	// ProxyURL is where workers reach the model proxy.
	ProxyURL string
	// LimitInterval is how often time limits are checked; invariant 9
	// needs it well under 10 seconds.
	LimitInterval time.Duration
	// ProxyCheckInterval is how often the proxy's attachment to every
	// running worker's network is checked.
	ProxyCheckInterval time.Duration
	// NoChown leaves workspaces owned by the broker's own user, for unit
	// tests that run without root. The broker never sets it.
	NoChown bool
}

// Service runs engagements. Its methods are safe for concurrent use; one
// lock serializes every change.
type Service struct {
	cfg    Config
	store  store
	layout sandbox.Layout

	mu sync.Mutex
	// tokens maps a proxy token's SHA-256 to its worker.
	tokens map[string]workerRef

	bg     context.Context
	stop   context.CancelFunc
	wg     sync.WaitGroup
	closed bool
}

// New starts a service and resumes watching workers left running by a
// previous broker process.
func New(cfg Config) (*Service, error) {
	if cfg.Catalog == nil || cfg.Runtime == nil || cfg.Audit == nil || cfg.AuditPath == "" || cfg.StateDir == "" {
		return nil, errors.New("engagement service: incomplete config")
	}
	if cfg.UIDMin < runtime.MinUID || cfg.UIDMax < cfg.UIDMin {
		return nil, fmt.Errorf("engagement service: invalid uid range %d-%d", cfg.UIDMin, cfg.UIDMax)
	}
	if cfg.Limits == (runtime.Limits{}) {
		cfg.Limits = runtime.DefaultLimits
	}
	if cfg.Retention == 0 {
		cfg.Retention = DefaultRetention
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ProxyURL == "" {
		cfg.ProxyURL = DefaultProxyURL
	}
	if cfg.LimitInterval <= 0 {
		cfg.LimitInterval = 2 * time.Second
	}
	if cfg.ProxyCheckInterval <= 0 {
		cfg.ProxyCheckInterval = 30 * time.Second
	}
	bg, stop := context.WithCancel(context.Background())
	s := &Service{
		cfg:    cfg,
		store:  store{dir: cfg.StateDir},
		layout: sandbox.Layout{Root: cfg.StateDir},
		tokens: map[string]workerRef{},
		bg:     bg,
		stop:   stop,
	}
	if err := s.reconcile(); err != nil {
		stop()
		s.wg.Wait()
		return nil, err
	}
	s.wg.Go(s.limitLoop)
	return s, nil
}

// Shutdown stops watching workers. Containers keep running; a new
// Service picks them up again.
func (s *Service) Shutdown() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stop()
	s.wg.Wait()
}

// log appends an audit entry. Every state change calls it before the
// change is saved, so the log is never behind the state.
func (s *Service) log(ctx context.Context, eng, actor, event string, data map[string]any) error {
	if _, err := s.cfg.Audit.Append(ctx, audit.Record{Engagement: eng, Actor: actor, Event: event, Data: data}); err != nil {
		return fmt.Errorf("audit %s: %w", event, err)
	}
	return nil
}

// Get returns an engagement.
func (s *Service) Get(id string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.store.load(id)
}

// List returns every engagement.
func (s *Service) List() ([]*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.store.list()
}

// Create starts a draft engagement on repo at rev, exporting that commit
// into the engagement's baseline.
func (s *Service) Create(ctx context.Context, repo, rev string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rev == "" {
		rev = "HEAD"
	}
	repoPath, err := s.cfg.Repos.Path(repo)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	commit, err := sandbox.ResolveCommit(ctx, repoPath, rev)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	c, err := s.store.loadCounters()
	if err != nil {
		return nil, err
	}
	id := fmt.Sprintf("eng-%04d", c.NextEngagement)
	c.NextEngagement++
	// Burn the ID first, so a failure below never leads to its reuse.
	if err := s.store.saveCounters(c); err != nil {
		return nil, err
	}
	if err := sandbox.ExportCommit(ctx, repoPath, commit, s.layout.Abs(s.layout.BaselineRel(id))); err != nil {
		return nil, err
	}
	e := &Engagement{ID: id, Repo: repo, Commit: commit, State: Draft, CreatedAt: s.cfg.Now().UTC()}
	if err := s.log(ctx, id, audit.ActorPO, "engagement.created", map[string]any{
		"repo": repo, "commit": commit, "state": string(Draft),
	}); err != nil {
		return nil, err
	}
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	return e, nil
}

// SetBrief records the PO's brief on a draft engagement.
func (s *Service) SetBrief(ctx context.Context, id, brief string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.State != Draft {
		return nil, fmt.Errorf("%w: the brief can only be set on a draft engagement, %s is %s", ErrState, id, e.State)
	}
	if err := checkBrief(brief); err != nil {
		return nil, err
	}
	if err := s.log(ctx, id, audit.ActorPO, "brief.set", map[string]any{"brief": brief}); err != nil {
		return nil, err
	}
	e.Brief = brief
	return e, s.store.save(e)
}

func checkBrief(brief string) error {
	if strings.TrimSpace(brief) == "" {
		return fmt.Errorf("%w: the brief is empty", ErrInvalid)
	}
	if n := len([]rune(brief)); n > MaxBriefLen {
		return fmt.Errorf("%w: the brief is %d characters, limit is %d", ErrInvalid, n, MaxBriefLen)
	}
	for _, r := range brief {
		if r != '\n' && r != '\t' && (unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r)) {
			return fmt.Errorf("%w: the brief contains control or format character %U", ErrInvalid, r)
		}
	}
	return nil
}

// Propose submits one manifest per worker for PO approval. actor is who
// proposes: the PO acting as PM until M7, then the PM.
func (s *Service) Propose(ctx context.Context, id, actor string, manifests [][]byte, rationale string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if !CanTransition(e.State, Proposed) {
		return nil, fmt.Errorf("%w: %s is %s; proposals are only accepted on a draft", ErrState, id, e.State)
	}
	if e.Brief == "" {
		return nil, fmt.Errorf("%w: set a brief before proposing", ErrState)
	}
	if len(manifests) == 0 {
		return nil, fmt.Errorf("%w: a proposal needs at least one manifest", ErrInvalid)
	}
	if err := checkBrief(rationale); rationale != "" && err != nil {
		return nil, fmt.Errorf("rationale: %w", err)
	}
	parsed, err := s.checkProposal(id, manifests)
	if err != nil {
		return nil, err
	}
	p := &Proposal{Number: e.Proposals + 1, Manifests: map[string]string{}, Rationale: rationale}
	for _, pm := range parsed {
		p.Workers = append(p.Workers, pm.Manifest.Worker)
		p.Manifests[pm.Manifest.Worker] = pm.Hash
	}
	slices.Sort(p.Workers)
	if p.Hash, err = proposalHash(p.Manifests); err != nil {
		return nil, err
	}
	for _, pm := range parsed {
		if err := writeAtomic(s.store.manifestPath(id, p.Number, pm.Manifest.Worker), pm.raw); err != nil {
			return nil, err
		}
	}
	if err := s.log(ctx, id, actor, "proposal.submitted", map[string]any{
		"proposal": p.Number, "workers": p.Workers, "manifests": p.Manifests,
		"manifests_sha256": p.Hash, "rationale": rationale, "state": string(Proposed),
	}); err != nil {
		return nil, err
	}
	e.Proposal, e.Proposals, e.State = p, p.Number, Proposed
	return e, s.store.save(e)
}

// proposedManifest is a validated manifest and the bytes it came from,
// which are stored as submitted.
type proposedManifest struct {
	*manifest.Resolved
	raw []byte
}

// checkProposal parses and validates every manifest, and checks them
// against the engagement and each other.
func (s *Service) checkProposal(id string, manifests [][]byte) ([]proposedManifest, error) {
	var out []proposedManifest
	seen := map[string]bool{}
	for i, b := range manifests {
		m, err := manifest.Parse(b)
		if err != nil {
			return nil, fmt.Errorf("%w: manifest %d: %w", ErrInvalid, i+1, err)
		}
		r, err := s.cfg.Catalog.Validate(m)
		if err != nil {
			return nil, fmt.Errorf("%w: manifest %d: %w", ErrInvalid, i+1, err)
		}
		if m.Engagement != id {
			return nil, fmt.Errorf("%w: worker %s: manifest is for %s, not %s", ErrInvalid, m.Worker, m.Engagement, id)
		}
		if seen[m.Worker] {
			return nil, fmt.Errorf("%w: worker %s is proposed twice", ErrInvalid, m.Worker)
		}
		seen[m.Worker] = true
		if len(m.InputsFrom) > 0 {
			return nil, fmt.Errorf("%w: worker %s: inputs_from handoff is not supported until M6", ErrInvalid, m.Worker)
		}
		out = append(out, proposedManifest{Resolved: r, raw: b})
	}
	return out, nil
}

// proposalHash is the SHA-256 of the canonical JSON of the worker to
// manifest-hash map. Approvals name it.
func proposalHash(manifests map[string]string) (string, error) {
	b, err := canonjson.Marshal(manifests)
	if err != nil {
		return "", fmt.Errorf("hash proposal: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// ProposalView is the broker-rendered proposal the PO decides on.
type ProposalView struct {
	Engagement string               `json:"engagement"`
	Brief      string               `json:"brief"`
	Hash       string               `json:"manifests_sha256"`
	Rationale  string               `json:"rationale"`
	Workers    []WorkerProposalView `json:"workers"`
}

// WorkerProposalView is one worker's part of a ProposalView.
type WorkerProposalView struct {
	Worker      string `json:"worker"`
	Hash        string `json:"manifest_sha256"`
	BlastRadius string `json:"blast_radius"`
}

// Proposal renders the current proposal from the stored manifests. The
// rationale is the proposer's; everything else is computed.
func (s *Service) Proposal(id string) (*ProposalView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.Proposal == nil || e.State != Proposed {
		return nil, fmt.Errorf("%w: %s has no proposal awaiting a decision", ErrState, id)
	}
	v := &ProposalView{Engagement: id, Brief: e.Brief, Hash: e.Proposal.Hash, Rationale: e.Proposal.Rationale}
	for _, w := range e.Proposal.Workers {
		r, err := s.loadManifest(e, w)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		if err := manifest.RenderBlastRadius(&b, r); err != nil {
			return nil, err
		}
		v.Workers = append(v.Workers, WorkerProposalView{Worker: w, Hash: r.Hash, BlastRadius: b.String()})
	}
	return v, nil
}

// loadManifest reads, validates and hashes a stored manifest, and checks
// it still matches the hash recorded in the proposal.
func (s *Service) loadManifest(e *Engagement, worker string) (*manifest.Resolved, error) {
	b, err := os.ReadFile(s.store.manifestPath(e.ID, e.Proposal.Number, worker))
	if err != nil {
		return nil, fmt.Errorf("read manifest %s/%s: %w", e.ID, worker, err)
	}
	m, err := manifest.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("stored manifest %s/%s: %w", e.ID, worker, err)
	}
	r, err := s.cfg.Catalog.Validate(m)
	if err != nil {
		return nil, fmt.Errorf("stored manifest %s/%s: %w", e.ID, worker, err)
	}
	if m.Engagement != e.ID || m.Worker != worker {
		return nil, fmt.Errorf("stored manifest %s/%s names %s/%s", e.ID, worker, m.Engagement, m.Worker)
	}
	if want := e.Proposal.Manifests[worker]; r.Hash != want {
		return nil, fmt.Errorf("stored manifest %s/%s has hash %s, but %s was proposed", e.ID, worker, r.Hash, want)
	}
	return r, nil
}

// Approve records the PO's approval of the proposal with the given hash,
// then provisions its workers. hash must be the one the PO was shown, so
// a proposal that changed in between is never approved.
func (s *Service) Approve(ctx context.Context, id, hash string) (*Engagement, error) {
	if err := s.approve(ctx, id, hash); err != nil {
		return nil, err
	}
	return s.Provision(ctx, id)
}

func (s *Service) approve(ctx context.Context, id, hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return err
	}
	if e.State != Proposed || e.Proposal == nil {
		return fmt.Errorf("%w: %s is %s; only a proposed engagement can be approved", ErrState, id, e.State)
	}
	if hash != e.Proposal.Hash {
		return fmt.Errorf("%w: the proposal is %s, not %s; review it again before approving", ErrState, e.Proposal.Hash, hash)
	}
	if err := s.log(ctx, id, audit.ActorPO, "manifest.approved", map[string]any{
		"proposal": e.Proposal.Number, "workers": e.Proposal.Workers, "manifests": e.Proposal.Manifests,
		"manifests_sha256": e.Proposal.Hash, "state": string(Approved),
	}); err != nil {
		return err
	}
	e.State = Approved
	return s.store.save(e)
}

// Deny returns a proposal to the proposer with the PO's reason.
func (s *Service) Deny(ctx context.Context, id, reason string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.State != Proposed || e.Proposal == nil {
		return nil, fmt.Errorf("%w: %s is %s; only a proposed engagement can be denied", ErrState, id, e.State)
	}
	if err := checkBrief(reason); err != nil {
		return nil, fmt.Errorf("reason: %w", err)
	}
	if err := s.log(ctx, id, audit.ActorPO, "manifest.denied", map[string]any{
		"proposal": e.Proposal.Number, "workers": e.Proposal.Workers,
		"manifests_sha256": e.Proposal.Hash, "reason": reason, "state": string(Draft),
	}); err != nil {
		return nil, err
	}
	e.State, e.Proposal = Draft, nil
	return e, s.store.save(e)
}

// Provision starts every worker of an approved engagement. Each manifest
// is re-read from disk, re-validated against the catalog and re-hashed,
// and must match a manifest.approved entry in the verified audit log.
func (s *Service) Provision(ctx context.Context, id string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.State != Approved || e.Proposal == nil {
		return nil, fmt.Errorf("%w: %s is %s; only an approved engagement is provisioned", ErrState, id, e.State)
	}
	approved, err := s.approvedManifests(id, e.Proposal.Hash)
	if err != nil {
		return nil, err
	}
	resolved := map[string]*manifest.Resolved{}
	for _, w := range e.Proposal.Workers {
		r, err := s.loadManifest(e, w)
		if err != nil {
			return nil, fmt.Errorf("refusing to provision: %w", err)
		}
		if approved[w] != r.Hash {
			return nil, fmt.Errorf("refusing to provision %s/%s: no approval in the audit log for manifest %s", id, w, r.Hash)
		}
		resolved[w] = r
	}

	if e.Workers == nil {
		e.Workers = map[string]*Worker{}
	}
	for _, w := range e.Proposal.Workers {
		if err := s.provisionWorker(ctx, e, resolved[w]); err != nil {
			s.rollback(ctx, e)
			_ = s.store.save(e)
			return nil, err
		}
		if err := s.store.save(e); err != nil {
			return nil, err
		}
	}
	if err := s.log(ctx, id, audit.ActorBroker, "engagement.started", map[string]any{
		"workers": e.Proposal.Workers, "state": string(Running),
	}); err != nil {
		return nil, err
	}
	e.State = Running
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	for _, w := range e.Proposal.Workers {
		s.watch(id, w, e.Workers[w].Handle)
	}
	return e, nil
}

// approvedManifests scans the verified audit log for the PO's approval of
// proposal hash on engagement id, and returns its worker to manifest-hash
// map. A broken chain refuses everything.
func (s *Service) approvedManifests(id, hash string) (map[string]string, error) {
	var found map[string]string
	_, err := audit.ReadFile(s.cfg.AuditPath, func(en audit.Entry) error {
		if en.Event != "manifest.approved" || en.Engagement != id || en.Actor != audit.ActorPO {
			return nil
		}
		var d struct {
			Hash      string            `json:"manifests_sha256"`
			Manifests map[string]string `json:"manifests"`
		}
		if json.Unmarshal(en.Data, &d) == nil && d.Hash == hash {
			found = d.Manifests
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("refusing to provision: %w", err)
	}
	if found == nil {
		return nil, fmt.Errorf("refusing to provision %s: no PO approval of proposal %s in the audit log", id, hash)
	}
	return found, nil
}

func (s *Service) provisionWorker(ctx context.Context, e *Engagement, r *manifest.Resolved) error {
	m := r.Manifest
	uid, err := s.allocateUID()
	if err != nil {
		return err
	}
	token, tokenHash, err := newToken()
	if err != nil {
		return err
	}
	spec := runtime.Spec{
		Engagement: e.ID,
		Worker:     m.Worker,
		UID:        uid,
		Image:      r.Image,
		Env: map[string]string{
			"ADIM_ENGAGEMENT": e.ID, "ADIM_WORKER": m.Worker, "ADIM_ROLE": m.Role, "ADIM_MODEL": m.Model,
			"ADIM_PROXY_URL": s.cfg.ProxyURL, "ADIM_PROXY_TOKEN": token,
			"ADIM_BRIEF": e.Brief, "ADIM_PURPOSE": m.Purpose,
		},
		Limits: s.cfg.Limits,
	}
	if slices.Contains(m.Read, manifest.MountBaseline) {
		spec.Mounts = append(spec.Mounts, runtime.Mount{
			Subpath: s.layout.BaselineRel(e.ID), Target: runtime.TargetBaseline, ReadOnly: true,
		})
	}
	if slices.Contains(m.Write, manifest.MountWorkspace) {
		rel := s.layout.WorkspaceRel(e.ID, m.Worker)
		owner := uid
		if s.cfg.NoChown {
			owner = -1
		}
		if err := sandbox.CopyTree(s.layout.Abs(s.layout.BaselineRel(e.ID)), s.layout.Abs(rel), owner, owner); err != nil {
			return fmt.Errorf("prepare workspace for %s: %w", m.Worker, err)
		}
		spec.Mounts = append(spec.Mounts, runtime.Mount{Subpath: rel, Target: runtime.TargetWorkspace})
	}
	h, err := s.cfg.Runtime.Provision(ctx, spec)
	if err != nil {
		return fmt.Errorf("provision %s/%s: %w", e.ID, m.Worker, err)
	}
	// The time limit starts once the container does.
	deadline := s.cfg.Now().UTC().Add(time.Duration(m.TTLMinutes) * time.Minute).Truncate(time.Second)
	e.Workers[m.Worker] = &Worker{
		Name: m.Worker, Role: m.Role, UID: uid, ManifestHash: r.Hash, Handle: h, State: WorkerRunning,
		Model: m.Model, TokenBudget: int64(m.TokenBudget), Deadline: deadline, TokenHash: tokenHash,
	}
	s.tokens[tokenHash] = workerRef{engagement: e.ID, worker: m.Worker}
	return s.log(ctx, e.ID, audit.ActorBroker, "worker.provisioned", map[string]any{
		"worker": m.Worker, "role": m.Role, "uid": uid, "image": r.Image,
		"manifest_sha256": r.Hash, "container_id": h.ContainerID, "network": h.Network,
		"model": m.Model, "token_budget": m.TokenBudget, "deadline": deadline.Format(time.RFC3339),
	})
}

// rollback removes workers provisioned by a failed Provision.
func (s *Service) rollback(ctx context.Context, e *Engagement) {
	for _, w := range e.Workers {
		if !w.State.active() {
			continue
		}
		if err := s.cfg.Runtime.Remove(context.WithoutCancel(ctx), w.Handle); err != nil {
			s.cfg.Logger.Error("rollback: remove worker", "engagement", e.ID, "worker", w.Name, "err", err)
			continue
		}
		w.State = WorkerTerminated
		if err := s.log(context.WithoutCancel(ctx), e.ID, audit.ActorBroker, "worker.terminated", map[string]any{
			"worker": w.Name, "reason": "provisioning failed",
		}); err != nil {
			s.cfg.Logger.Error("rollback: audit", "err", err)
		}
	}
}

// allocateUID returns the next UID in the reserved range not used by an
// active worker. Called with s.mu held.
func (s *Service) allocateUID() (int, error) {
	c, err := s.store.loadCounters()
	if err != nil {
		return 0, err
	}
	engagements, err := s.store.list()
	if err != nil {
		return 0, err
	}
	inUse := map[int]bool{}
	for _, e := range engagements {
		for _, w := range e.Workers {
			if w.State.active() {
				inUse[w.UID] = true
			}
		}
	}
	size := s.cfg.UIDMax - s.cfg.UIDMin + 1
	next := c.NextUID
	if next < s.cfg.UIDMin || next > s.cfg.UIDMax {
		next = s.cfg.UIDMin
	}
	for range size {
		uid := next
		next++
		if next > s.cfg.UIDMax {
			next = s.cfg.UIDMin
		}
		if !inUse[uid] {
			c.NextUID = next
			return uid, s.store.saveCounters(c)
		}
	}
	return 0, fmt.Errorf("no free uid in %d-%d", s.cfg.UIDMin, s.cfg.UIDMax)
}

// watch waits in the background for a worker's container to stop.
func (s *Service) watch(id, worker string, h runtime.Handle) {
	s.wg.Go(func() {
		code, err := s.cfg.Runtime.Wait(s.bg, h)
		if s.bg.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, runtime.ErrNotFound) {
			s.cfg.Logger.Error("wait for worker", "engagement", id, "worker", worker, "err", err)
			return
		}
		if err := s.workerExited(id, worker, code); err != nil {
			s.cfg.Logger.Error("worker exited", "engagement", id, "worker", worker, "err", err)
		}
	})
}

// workerExited records that a worker's container stopped on its own.
func (s *Service) workerExited(id, worker string, code int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	e, err := s.store.load(id)
	if err != nil {
		return err
	}
	w := e.Workers[worker]
	if w == nil || !w.State.active() {
		return nil // terminated or closed by the broker; already logged
	}
	if err := s.log(s.bg, id, audit.ActorBroker, "worker.terminated", map[string]any{
		"worker": worker, "reason": "exited", "exit_code": code,
	}); err != nil {
		return err
	}
	w.State, w.ExitCode = WorkerExited, &code
	if err := s.store.save(e); err != nil {
		return err
	}
	return s.maybeReview(s.bg, e)
}

// maybeReview moves a running engagement to review once no worker is
// left running or suspended. Called with s.mu held.
func (s *Service) maybeReview(ctx context.Context, e *Engagement) error {
	if e.State != Running {
		return nil
	}
	for _, w := range e.Workers {
		if w.State.active() {
			return nil
		}
	}
	if err := s.log(ctx, e.ID, audit.ActorBroker, "engagement.in_review", map[string]any{"state": string(InReview)}); err != nil {
		return err
	}
	e.State = InReview
	return s.store.save(e)
}

func (s *Service) runningWorker(id, worker string) (*Engagement, *Worker, error) {
	e, err := s.store.load(id)
	if err != nil {
		return nil, nil, err
	}
	w := e.Workers[worker]
	if w == nil {
		return nil, nil, fmt.Errorf("worker %s/%s: %w", id, worker, ErrNotFound)
	}
	if !w.State.active() {
		return nil, nil, fmt.Errorf("%w: worker %s/%s is %s", ErrState, id, worker, w.State)
	}
	return e, w, nil
}

// Suspend freezes a running worker. Narrowing never needs approval.
func (s *Service) Suspend(ctx context.Context, id, worker, actor string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, w, err := s.runningWorker(id, worker)
	if err != nil {
		return nil, err
	}
	if w.State == WorkerSuspended {
		return nil, fmt.Errorf("%w: worker %s/%s is already suspended", ErrState, id, worker)
	}
	return e, s.suspend(ctx, e, w, actor, "requested")
}

// suspend pauses a running worker, which also revokes its proxy token.
// Called with s.mu held.
func (s *Service) suspend(ctx context.Context, e *Engagement, w *Worker, actor, reason string) error {
	if err := s.cfg.Runtime.Pause(ctx, w.Handle); err != nil {
		return fmt.Errorf("suspend %s/%s: %w", e.ID, w.Name, err)
	}
	if err := s.log(ctx, e.ID, actor, "worker.suspended", map[string]any{
		"worker": w.Name, "reason": reason, "token_revoked": true,
	}); err != nil {
		return err
	}
	w.State = WorkerSuspended
	return s.store.save(e)
}

// Terminate stops and removes a worker's container. Its workspace stays
// until the engagement closes.
func (s *Service) Terminate(ctx context.Context, id, worker, actor string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, w, err := s.runningWorker(id, worker)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Runtime.Remove(ctx, w.Handle); err != nil {
		return nil, fmt.Errorf("terminate %s/%s: %w", id, worker, err)
	}
	if err := s.log(ctx, id, actor, "worker.terminated", map[string]any{"worker": worker, "reason": "terminated"}); err != nil {
		return nil, err
	}
	w.State = WorkerTerminated
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	return e, s.maybeReview(ctx, e)
}

// Close tears an engagement down from any state: every container and
// network is removed, and its sandboxes are archived read-only.
func (s *Service) Close(ctx context.Context, id string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if !CanTransition(e.State, Closed) {
		return nil, fmt.Errorf("%w: %s is already closed", ErrState, id)
	}
	for _, name := range slices.Sorted(maps.Keys(e.Workers)) {
		w := e.Workers[name]
		if err := s.cfg.Runtime.Remove(ctx, w.Handle); err != nil {
			return nil, fmt.Errorf("close %s: remove %s: %w", id, name, err)
		}
		if !w.State.active() {
			continue
		}
		if err := s.log(ctx, id, audit.ActorBroker, "worker.terminated", map[string]any{
			"worker": name, "reason": "engagement closed",
		}); err != nil {
			return nil, err
		}
		w.State = WorkerTerminated
	}
	expires, err := s.layout.Archive(id, s.cfg.Now(), s.cfg.Retention)
	if err != nil {
		return nil, err
	}
	if err := s.log(ctx, id, audit.ActorPO, "engagement.closed", map[string]any{
		"state": string(Closed), "previous_state": string(e.State),
		"archive_expires": expires.Format(time.RFC3339),
	}); err != nil {
		return nil, err
	}
	e.State, e.ArchiveExpires = Closed, &expires
	return e, s.store.save(e)
}

// PurgeArchives deletes archived sandboxes past their retention.
func (s *Service) PurgeArchives() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.layout.Purge(s.cfg.Now())
}

// reconcile resumes watching workers after a broker restart, and records
// any that stopped while no broker was watching.
func (s *Service) reconcile() error {
	engagements, err := s.store.list()
	if err != nil {
		return err
	}
	for _, e := range engagements {
		for name, w := range e.Workers {
			if w.TokenHash != "" {
				s.tokens[w.TokenHash] = workerRef{engagement: e.ID, worker: name}
			}
		}
		if e.State != Running {
			continue
		}
		for name, w := range e.Workers {
			if !w.State.active() {
				continue
			}
			st, err := s.cfg.Runtime.Status(s.bg, w.Handle)
			if err != nil {
				return fmt.Errorf("reconcile %s/%s: %w", e.ID, name, err)
			}
			if st.Exists && (st.Running || st.Paused) {
				s.watch(e.ID, name, w.Handle)
				if err := s.cfg.Runtime.ConnectProxy(s.bg, w.Handle); err != nil {
					s.cfg.Logger.Error("reconcile: connect proxy", "engagement", e.ID, "worker", name, "err", err)
				}
				continue
			}
			if err := s.workerExited(e.ID, name, st.ExitCode); err != nil {
				return err
			}
		}
	}
	return nil
}
