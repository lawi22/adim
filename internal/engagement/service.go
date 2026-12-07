package engagement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/canonjson"
	"github.com/lawi22/adim/internal/checks"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/pmapi"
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
	// SizeLimits bound what a promotion may change.
	SizeLimits checks.SizeLimits
	// GitleaksImage is the pinned secret scanner image.
	GitleaksImage string
	// Images maps the catalog's image names to the references the
	// runtime runs, e.g. adim/agent-go to a digest-pinned release image.
	// Names it lacks are run as written; nil means DefaultImages.
	Images map[string]string
	// CheckLimits bound each check container.
	CheckLimits runtime.Limits
	// ListenPM opens the socket an engagement's PM reaches adimd on; nil
	// means a unix socket under StateDir, owned by the PM's uid.
	ListenPM func(engagement string, uid int) (net.Listener, error)
	// PMPoll is how often a PM's wait checks for changes.
	PMPoll time.Duration
	// OnClose runs, in the background, after an engagement closes; adimd
	// anchors the audit log there.
	OnClose func(engagement string)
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
	// checking holds each engagement's running checks.
	checking map[string]*checkRun
	// pmServers serve each engagement's PM socket.
	pmServers map[string]*http.Server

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
	if cfg.SizeLimits == (checks.SizeLimits{}) {
		cfg.SizeLimits = checks.DefaultSizeLimits
	}
	if cfg.GitleaksImage == "" {
		cfg.GitleaksImage = checks.DefaultGitleaksImage
	}
	if cfg.Images == nil {
		cfg.Images = DefaultImages
	}
	if cfg.CheckLimits == (runtime.Limits{}) {
		cfg.CheckLimits = cfg.Limits
	}
	if cfg.ListenPM == nil {
		cfg.ListenPM = listenPM(cfg.StateDir, cfg.NoChown)
	}
	bg, stop := context.WithCancel(context.Background())
	s := &Service{
		cfg:       cfg,
		store:     store{dir: cfg.StateDir},
		layout:    sandbox.Layout{Root: cfg.StateDir},
		tokens:    map[string]workerRef{},
		checking:  map[string]*checkRun{},
		pmServers: map[string]*http.Server{},
		bg:        bg,
		stop:      stop,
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
	for id := range s.pmServers {
		s.stopPM(id)
	}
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

// Repos lists the target repos an engagement can be created on.
func (s *Service) Repos() ([]string, error) { return s.cfg.Repos.List() }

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
	baseline, err := sandbox.Scan(s.layout.Abs(s.layout.BaselineRel(id)))
	if err != nil {
		return nil, err
	}
	e := &Engagement{ID: id, Repo: repo, Commit: commit, State: Draft, CreatedAt: s.cfg.Now().UTC(), BaselineHash: baseline.Hash()}
	if err := s.log(ctx, id, audit.ActorPO, "engagement.created", map[string]any{
		"repo": repo, "commit": commit, "state": string(Draft), "baseline_sha256": e.BaselineHash,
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
	e.Proposal, e.Proposals, e.State, e.Denial = p, p.Number, Proposed, ""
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
		if m.Role == manifest.PMRole || m.Worker == manifest.PMWorker {
			return nil, fmt.Errorf("%w: the PM is not proposed; the PO starts it with `adim pm start`", ErrInvalid)
		}
		seen[m.Worker] = true
		out = append(out, proposedManifest{Resolved: r, raw: b})
	}
	if err := checkHandoff(out); err != nil {
		return nil, err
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
	e.State, e.Proposal, e.Denial = Draft, nil, reason
	return e, s.store.save(e)
}

// Provision starts every worker of an approved engagement. Each manifest
// is re-read from disk, re-validated against the catalog and re-hashed,
// and must match a manifest.approved entry in the verified audit log.
// Workers that take inputs from others wait, pending, until those finish.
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
		if !approved[w][r.Hash] {
			return nil, fmt.Errorf("refusing to provision %s/%s: no approval in the audit log for manifest %s", id, w, r.Hash)
		}
		resolved[w] = r
	}

	if e.Workers == nil {
		e.Workers = map[string]*Worker{}
	}
	e.Iteration = 1
	for _, w := range e.Proposal.Workers {
		r := resolved[w]
		m := r.Manifest
		uid, err := s.allocateUID()
		if err != nil {
			s.rollback(ctx, e)
			_ = s.store.save(e)
			return nil, err
		}
		e.Workers[w] = &Worker{
			Name: w, Role: m.Role, UID: uid, ManifestHash: r.Hash, Manifest: proposalManifest(e.Proposal.Number, w),
			State: WorkerPending, Model: m.Model, TokenBudget: int64(m.TokenBudget), InputsFrom: m.InputsFrom,
		}
		// Saved before the next UID is allocated, which reads the store.
		if err := s.store.save(e); err != nil {
			return nil, err
		}
		if len(m.InputsFrom) > 0 {
			continue
		}
		if err := s.startWorker(ctx, e, e.Workers[w], r); err != nil {
			s.rollback(ctx, e)
			_ = s.store.save(e)
			return nil, err
		}
		if err := s.store.save(e); err != nil {
			return nil, err
		}
	}
	if err := s.log(ctx, id, audit.ActorBroker, "engagement.started", map[string]any{
		"workers": e.Proposal.Workers, "state": string(Running), "iteration": e.Iteration,
	}); err != nil {
		return nil, err
	}
	e.State = Running
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	for _, w := range e.Proposal.Workers {
		if e.Workers[w].State.active() {
			s.watch(id, w, e.Workers[w].Handle)
		}
	}
	return e, nil
}

// approvedManifests scans the verified audit log for the PO's approval of
// proposal hash on engagement id, every amendment approved since, and the
// PM's approval. It returns, per worker, the manifest hashes the PO
// approved. With hash empty, no proposal approval is required. A broken
// chain refuses everything.
func (s *Service) approvedManifests(id, hash string) (map[string]map[string]bool, error) {
	found := false
	approved := map[string]map[string]bool{}
	add := func(worker, h string) {
		if approved[worker] == nil {
			approved[worker] = map[string]bool{}
		}
		approved[worker][h] = true
	}
	_, err := audit.ReadFile(s.cfg.AuditPath, func(en audit.Entry) error {
		if en.Engagement != id || en.Actor != audit.ActorPO {
			return nil
		}
		switch en.Event {
		case "manifest.approved":
			var d struct {
				Hash      string            `json:"manifests_sha256"`
				Manifests map[string]string `json:"manifests"`
			}
			if json.Unmarshal(en.Data, &d) == nil && d.Hash == hash && hash != "" {
				found = true
				for w, h := range d.Manifests {
					if w != manifest.PMWorker {
						add(w, h)
					}
				}
			}
		case "pm.approved":
			var d struct {
				Hash string `json:"manifest_sha256"`
			}
			if json.Unmarshal(en.Data, &d) == nil && d.Hash != "" {
				add(manifest.PMWorker, d.Hash)
			}
		case "amendment.approved":
			var d struct {
				Worker string `json:"worker"`
				Hash   string `json:"manifest_sha256"`
			}
			if json.Unmarshal(en.Data, &d) == nil && d.Worker != "" && d.Worker != manifest.PMWorker && d.Hash != "" {
				add(d.Worker, d.Hash)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("refusing to provision: %w", err)
	}
	if !found && hash != "" {
		return nil, fmt.Errorf("refusing to provision %s: no PO approval of proposal %s in the audit log", id, hash)
	}
	return approved, nil
}

// workerManifest re-reads, re-validates and re-hashes the manifest a
// worker runs under, and checks that the PO approved exactly it.
func (s *Service) workerManifest(e *Engagement, w *Worker) (*manifest.Resolved, error) {
	proposal := ""
	if w.Name != manifest.PMWorker {
		if e.Proposal == nil {
			return nil, fmt.Errorf("refusing to provision %s/%s: no proposal", e.ID, w.Name)
		}
		proposal = e.Proposal.Hash
	}
	approved, err := s.approvedManifests(e.ID, proposal)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(s.store.engagementDir(e.ID), w.Manifest))
	if err != nil {
		return nil, fmt.Errorf("read manifest %s/%s: %w", e.ID, w.Name, err)
	}
	m, err := manifest.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("stored manifest %s/%s: %w", e.ID, w.Name, err)
	}
	r, err := s.cfg.Catalog.Validate(m)
	if err != nil {
		return nil, fmt.Errorf("stored manifest %s/%s: %w", e.ID, w.Name, err)
	}
	if m.Engagement != e.ID || m.Worker != w.Name || r.Hash != w.ManifestHash {
		return nil, fmt.Errorf("stored manifest %s/%s does not match the one approved", e.ID, w.Name)
	}
	if !approved[w.Name][r.Hash] {
		return nil, fmt.Errorf("refusing to provision %s/%s: no approval in the audit log for manifest %s", e.ID, w.Name, r.Hash)
	}
	return r, nil
}

// startWorker provisions a worker's container for the current iteration,
// under the UID it was given. Its workspace is created from the baseline
// the first time and kept afterwards. Called with s.mu held.
func (s *Service) startWorker(ctx context.Context, e *Engagement, w *Worker, r *manifest.Resolved) error {
	m := r.Manifest
	token, tokenHash, err := newToken()
	if err != nil {
		return err
	}
	env := map[string]string{
		"ADIM_ENGAGEMENT": e.ID, "ADIM_WORKER": m.Worker, "ADIM_ROLE": m.Role, "ADIM_MODEL": m.Model,
		"ADIM_PROXY_URL": s.cfg.ProxyURL, "ADIM_PROXY_TOKEN": token,
		"ADIM_BRIEF": e.Brief, "ADIM_PURPOSE": m.Purpose, "ADIM_ITERATION": strconv.Itoa(e.Iteration),
	}
	if e.Feedback != "" {
		env["ADIM_FEEDBACK"] = e.Feedback
	}
	spec := runtime.Spec{
		Engagement: e.ID,
		Worker:     m.Worker,
		UID:        w.UID,
		Image:      s.image(r.Image),
		Env:        env,
		Limits:     s.cfg.Limits,
	}
	if slices.Contains(m.Read, manifest.MountBaseline) {
		spec.Mounts = append(spec.Mounts, runtime.Mount{
			Subpath: s.layout.BaselineRel(e.ID), Target: runtime.TargetBaseline, ReadOnly: true,
		})
	}
	if slices.Contains(m.Read, manifest.MountInputs) {
		spec.Mounts = append(spec.Mounts, runtime.Mount{
			Subpath: s.layout.InputsRel(e.ID, m.Worker), Target: runtime.TargetInputs, ReadOnly: true,
		})
	}
	if slices.Contains(m.Read, manifest.MountSandboxes) {
		spec.Mounts = append(spec.Mounts, runtime.Mount{
			Subpath: s.layout.SandboxRel(e.ID), Target: runtime.TargetSandboxes, ReadOnly: true,
		})
	}
	if m.Role == manifest.PMRole {
		if err := s.servePM(e, w); err != nil {
			return err
		}
		spec.Mounts = append(spec.Mounts, runtime.Mount{
			Subpath: s.layout.PMSocketRel(e.ID), Target: runtime.TargetPMSocket, ReadOnly: true,
		})
		env["ADIM_PM_SOCKET"] = pmapi.SocketPath
	}
	if slices.Contains(m.Write, manifest.MountWorkspace) {
		rel := s.layout.WorkspaceRel(e.ID, m.Worker)
		if _, err := os.Lstat(s.layout.Abs(rel)); errors.Is(err, fs.ErrNotExist) {
			owner := w.UID
			if s.cfg.NoChown {
				owner = -1
			}
			if err := sandbox.CopyTree(s.layout.Abs(s.layout.BaselineRel(e.ID)), s.layout.Abs(rel), owner, owner); err != nil {
				return fmt.Errorf("prepare workspace for %s: %w", m.Worker, err)
			}
		} else if err != nil {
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
	if w.TokenHash != "" {
		delete(s.tokens, w.TokenHash)
	}
	w.Handle, w.State, w.ExitCode = h, WorkerRunning, nil
	w.Model, w.TokenBudget, w.Deadline, w.TokenHash = m.Model, int64(m.TokenBudget), deadline, tokenHash
	w.TokensUsed, w.Calls, w.Denials, w.Iteration = 0, 0, 0, e.Iteration
	s.tokens[tokenHash] = workerRef{engagement: e.ID, worker: m.Worker}
	return s.log(ctx, e.ID, audit.ActorBroker, "worker.provisioned", map[string]any{
		"worker": m.Worker, "role": m.Role, "uid": w.UID, "image": r.Image, "image_ref": s.image(r.Image),
		"manifest_sha256": r.Hash, "container_id": h.ContainerID, "network": h.Network,
		"model": m.Model, "token_budget": m.TokenBudget, "deadline": deadline.Format(time.RFC3339),
		"iteration": e.Iteration,
	})
}

// rollback removes workers provisioned by a failed Provision.
func (s *Service) rollback(ctx context.Context, e *Engagement) {
	for _, w := range e.Workers {
		if !w.State.live() {
			continue
		}
		if w.State.active() {
			if err := s.cfg.Runtime.Remove(context.WithoutCancel(ctx), w.Handle); err != nil {
				s.cfg.Logger.Error("rollback: remove worker", "engagement", e.ID, "worker", w.Name, "err", err)
				continue
			}
		}
		w.State = WorkerTerminated
		if err := s.log(context.WithoutCancel(ctx), e.ID, audit.ActorBroker, "worker.terminated", map[string]any{
			"worker": w.Name, "reason": "provisioning failed",
		}); err != nil {
			s.cfg.Logger.Error("rollback: audit", "err", err)
		}
	}
}

// allocateUID returns the next UID in the reserved range not held by any
// worker of an open engagement: a worker keeps its UID across iterations,
// so a UID is never shared while its workspace exists. Called with s.mu
// held.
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
		if e.State == Closed {
			continue
		}
		for _, w := range e.agents() {
			inUse[w.UID] = true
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
		if err := s.workerExited(id, worker, h, code); err != nil {
			s.cfg.Logger.Error("worker exited", "engagement", id, "worker", worker, "err", err)
		}
	})
}

// workerExited records that a worker's container stopped on its own.
func (s *Service) workerExited(id, worker string, h runtime.Handle, code int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	e, err := s.store.load(id)
	if err != nil {
		return err
	}
	w := e.agent(worker)
	if w == nil || !w.State.active() || w.Handle.ContainerID != h.ContainerID {
		return nil // terminated, closed or re-provisioned by the broker; already logged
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
	// A PM that was still finishing the previous iteration when the PO
	// rejected it starts again for the new one.
	if w == e.PM && e.State == Running && w.Iteration < e.Iteration {
		if err := s.restartPM(s.bg, e); err != nil {
			s.cfg.Logger.Error("restart pm", "engagement", id, "err", err)
		}
	}
	return s.advance(s.bg, e)
}

// advance starts pending workers whose inputs are ready, then moves the
// engagement to review once no worker is left. Called with s.mu held.
func (s *Service) advance(ctx context.Context, e *Engagement) error {
	if e.State != Running {
		return nil
	}
	if err := s.startReady(ctx, e); err != nil {
		return err
	}
	return s.maybeReview(ctx, e)
}

// maybeReview moves a running engagement to review once no worker is
// left running, suspended or pending, and starts the checks. Called with
// s.mu held.
func (s *Service) maybeReview(ctx context.Context, e *Engagement) error {
	if e.State != Running {
		return nil
	}
	for _, w := range e.Workers {
		if w.State.live() {
			return nil
		}
	}
	if err := s.log(ctx, e.ID, audit.ActorBroker, "engagement.in_review", map[string]any{
		"state": string(InReview), "iteration": e.Iteration,
	}); err != nil {
		return err
	}
	e.State = InReview
	e.Review = &Review{Iteration: e.Iteration, State: ReviewChecking}
	if err := s.store.save(e); err != nil {
		return err
	}
	s.startChecks(e.ID, e.Iteration)
	return nil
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
	if !w.State.live() {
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
	if w.State != WorkerRunning {
		return nil, fmt.Errorf("%w: worker %s/%s is %s, not running", ErrState, id, worker, w.State)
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

// Terminate stops and removes a worker's container, or cancels a pending
// worker. Its workspace stays until the engagement closes.
func (s *Service) Terminate(ctx context.Context, id, worker, actor string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, w, err := s.runningWorker(id, worker)
	if err != nil {
		return nil, err
	}
	if w.State.active() {
		if err := s.cfg.Runtime.Remove(ctx, w.Handle); err != nil {
			return nil, fmt.Errorf("terminate %s/%s: %w", id, worker, err)
		}
	}
	if err := s.log(ctx, id, actor, "worker.terminated", map[string]any{"worker": worker, "reason": "terminated"}); err != nil {
		return nil, err
	}
	w.State = WorkerTerminated
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	return e, s.advance(ctx, e)
}

// Close tears an engagement down from any state: every container and
// network is removed, and its sandboxes are archived read-only.
func (s *Service) Close(ctx context.Context, id string) (*Engagement, error) {
	// Checks interrupted by the close are waited for after the lock is
	// released (deferred calls run last-in first-out), so no check
	// container outlives the close.
	var done <-chan struct{}
	defer func() { s.afterChecks(id, done) }()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if !CanTransition(e.State, Closed) {
		return nil, fmt.Errorf("%w: %s is already closed", ErrState, id)
	}
	done = s.stopChecks(id)
	return e, s.teardown(ctx, e, audit.ActorPO, "")
}

// teardown removes every container of an engagement, archives its
// sandboxes and closes it. Called with s.mu held.
func (s *Service) teardown(ctx context.Context, e *Engagement, actor, reason string) error {
	s.stopChecks(e.ID)
	// Checks interrupted by the close leave no container behind.
	if err := s.cfg.Runtime.RemoveChecks(ctx, e.ID); err != nil {
		return fmt.Errorf("close %s: %w", e.ID, err)
	}
	for _, w := range e.agents() {
		name := w.Name
		if w.Handle.ContainerID != "" || w.Handle.Network != "" {
			if err := s.cfg.Runtime.Remove(ctx, w.Handle); err != nil {
				return fmt.Errorf("close %s: remove %s: %w", e.ID, name, err)
			}
		}
		if !w.State.live() {
			continue
		}
		if err := s.log(ctx, e.ID, audit.ActorBroker, "worker.terminated", map[string]any{
			"worker": name, "reason": "engagement closed",
		}); err != nil {
			return err
		}
		w.State = WorkerTerminated
	}
	s.stopPM(e.ID)
	expires, err := s.layout.Archive(e.ID, s.cfg.Now(), s.cfg.Retention)
	if err != nil {
		return err
	}
	data := map[string]any{
		"state": string(Closed), "previous_state": string(e.State),
		"archive_expires": expires.Format(time.RFC3339),
	}
	if reason != "" {
		data["reason"] = reason
	}
	if err := s.log(ctx, e.ID, actor, "engagement.closed", data); err != nil {
		return err
	}
	e.State, e.ArchiveExpires = Closed, &expires
	if err := s.store.save(e); err != nil {
		return err
	}
	if s.cfg.OnClose != nil {
		id := e.ID
		s.wg.Go(func() { s.cfg.OnClose(id) })
	}
	return nil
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
		for _, w := range e.agents() {
			if w.TokenHash != "" {
				s.tokens[w.TokenHash] = workerRef{engagement: e.ID, worker: w.Name}
			}
		}
		if err := s.reconcilePM(e); err != nil {
			return err
		}
		if e.State == InReview && e.Review != nil && e.Review.State == ReviewChecking {
			// The broker stopped mid-check: run them again.
			s.startChecks(e.ID, e.Iteration)
			continue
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
			if err := s.workerExited(e.ID, name, w.Handle, st.ExitCode); err != nil {
				return err
			}
		}
		// Pending workers whose sources finished while no broker ran.
		e, err := s.store.load(e.ID)
		if err != nil {
			return err
		}
		if err := s.advance(s.bg, e); err != nil {
			return fmt.Errorf("reconcile %s: %w", e.ID, err)
		}
	}
	return nil
}

// DefaultImages maps the built-in catalog's images to the ones `make
// images` builds, for a broker started without an image table.
var DefaultImages = map[string]string{"adim/agent-go": "adim/agent-go:dev"}

// image is the reference the runtime runs for the catalog image name.
func (s *Service) image(name string) string {
	if ref, ok := s.cfg.Images[name]; ok {
		return ref
	}
	return name
}
