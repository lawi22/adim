package engagement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/canonjson"
	"github.com/lawi22/adim/internal/checks"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/promote"
	"github.com/lawi22/adim/internal/sandbox"
)

// Review limits.
const (
	// MaxDiffLines is how many lines of each file's diff the review shows.
	MaxDiffLines = 2000
	// maxLoggedFindings bounds the findings in one check.result entry.
	maxLoggedFindings = 50
)

// reviewRecord is what the checks of one iteration found. Promotion takes
// exactly the changes recorded here.
type reviewRecord struct {
	Iteration int                          `json:"iteration"`
	Diffs     map[string]*sandbox.TreeDiff `json:"diffs"`
	Changes   []sandbox.Sourced            `json:"changes"`
	Results   []checks.Result              `json:"results"`
}

// checkPlan is what the checks need from broker state, collected under
// the lock so the slow part can run without it.
type checkPlan struct {
	baselineWant string
	writers      []string
	snapshots    map[string]map[string]string // worker -> source -> hash
	tests        []testCommand
}

type testCommand struct {
	image string
	cmd   []string
}

// checkRun is one engagement's checks in the background.
type checkRun struct {
	cancel context.CancelFunc
	done   chan struct{} // closed once its check containers are gone
}

// stopChecks cancels an engagement's checks and returns a channel closed
// once they have stopped, or nil if none run. Called with s.mu held; wait
// on the channel only after releasing it, as the checks need it to end.
func (s *Service) stopChecks(id string) <-chan struct{} {
	r := s.checking[id]
	if r == nil {
		return nil
	}
	r.cancel()
	delete(s.checking, id)
	return r.done
}

// waitChecks waits, within reason, for checks stopped by stopChecks.
func waitChecks(done <-chan struct{}) {
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(time.Minute):
	}
}

// afterChecks waits for checks stopped by a close, then removes any check
// container they left, such as one whose create was still in flight.
// Called without s.mu.
func (s *Service) afterChecks(id string, done <-chan struct{}) {
	if done == nil {
		return
	}
	waitChecks(done)
	if err := s.cfg.Runtime.RemoveChecks(context.Background(), id); err != nil {
		s.cfg.Logger.Warn("remove check containers", "engagement", id, "err", err)
	}
}

// startChecks runs the checks of an iteration in the background. Called
// with s.mu held, or before the service is shared.
func (s *Service) startChecks(id string, iteration int) {
	if r := s.checking[id]; r != nil {
		r.cancel()
	}
	ctx, cancel := context.WithCancel(s.bg)
	run := &checkRun{cancel: cancel, done: make(chan struct{})}
	s.checking[id] = run
	s.wg.Go(func() {
		defer close(run.done)
		defer cancel()
		rec, err := s.runChecks(ctx, id, iteration)
		if err := s.finishChecks(ctx, id, iteration, rec, err); err != nil {
			s.cfg.Logger.Error("record checks", "engagement", id, "iteration", iteration, "err", err)
		}
	})
}

func (s *Service) planChecks(id string) (*checkPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	p := &checkPlan{baselineWant: e.BaselineHash, snapshots: map[string]map[string]string{}}
	seen := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(e.Workers)) {
		w := e.Workers[name]
		r, err := s.workerManifest(e, w)
		if err != nil {
			return nil, err
		}
		if slices.Contains(r.Manifest.Write, manifest.MountWorkspace) {
			p.writers = append(p.writers, name)
		}
		if len(w.Snapshots) > 0 {
			p.snapshots[name] = maps.Clone(w.Snapshots)
		}
		if len(r.TestCommand) > 0 {
			key := r.Image + "\x00" + strings.Join(r.TestCommand, "\x00")
			if !seen[key] {
				seen[key] = true
				p.tests = append(p.tests, testCommand{image: s.image(r.Image), cmd: r.TestCommand})
			}
		}
	}
	return p, nil
}

// runChecks diffs every workspace against the baseline and runs the
// checks. It only reads sandboxes; the secret scan and the tests run in
// check containers.
func (s *Service) runChecks(ctx context.Context, id string, iteration int) (*reviewRecord, error) {
	p, err := s.planChecks(id)
	if err != nil {
		return nil, err
	}
	baseDir := s.layout.Abs(s.layout.BaselineRel(id))
	base, err := sandbox.Scan(baseDir)
	if err != nil {
		return nil, err
	}
	rec := &reviewRecord{Iteration: iteration, Diffs: map[string]*sandbox.TreeDiff{}}
	dirs := map[string]string{}
	issues := map[string][]sandbox.Issue{}
	for _, w := range p.writers {
		dir := s.layout.Abs(s.layout.WorkspaceRel(id, w))
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			continue // never started
		}
		ws, err := sandbox.Scan(dir)
		if err != nil {
			return nil, err
		}
		d := sandbox.Diff(base, ws)
		rec.Diffs[w], dirs[w], issues[w] = d, dir, d.Issues
	}
	changes, conflicts := sandbox.Merge(rec.Diffs, dirs)
	rec.Changes = changes

	snaps := map[string][2]string{}
	for w, srcs := range p.snapshots {
		for src, want := range srcs {
			t, err := sandbox.Scan(filepath.Join(s.layout.Abs(s.layout.InputsRel(id, w)), src))
			if err != nil {
				return nil, err
			}
			snaps[w+"/inputs/"+src] = [2]string{want, t.Hash()}
		}
	}
	rec.Results = append(rec.Results,
		checks.CheckPaths(checks.PathInput{
			BaselineWant: p.baselineWant, BaselineGot: base.Hash(), Snapshots: snaps, Issues: issues, Conflicts: conflicts,
		}),
		checks.CheckSize(changes, s.cfg.SizeLimits),
	)

	// A close or a rejection may cancel the checks; stop before writing
	// into sandboxes that may be gone.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	runner := &checks.Runner{Runtime: s.cfg.Runtime, Engagement: id, Limits: s.cfg.CheckLimits, Layout: s.layout}
	reviewRel := s.layout.ReviewRel(id, iteration)
	if err := os.RemoveAll(s.layout.Abs(reviewRel)); err != nil {
		return nil, fmt.Errorf("prepare review: %w", err)
	}
	scanRel := path.Join(reviewRel, "scan")
	pre, err := runner.PrepareScan(scanRel, changes)
	if err != nil {
		return nil, err
	}
	secrets, err := runner.ScanSecrets(ctx, s.cfg.GitleaksImage, scanRel, pre)
	if err != nil {
		return nil, err
	}
	rec.Results = append(rec.Results, secrets)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	candidateRel := path.Join(reviewRel, "candidate")
	if err := sandbox.CopyTree(baseDir, s.layout.Abs(candidateRel), -1, -1); err != nil {
		return nil, fmt.Errorf("build candidate: %w", err)
	}
	if err := sandbox.Apply(s.layout.Abs(candidateRel), changes); err != nil {
		return nil, fmt.Errorf("build candidate: %w", err)
	}
	if len(p.tests) == 0 {
		rec.Results = append(rec.Results, checks.Result{
			Name: checks.Tests, Status: checks.Skipped, Summary: "no profile in this engagement defines a test_command",
		})
	}
	for i, tc := range p.tests {
		name := checks.Tests
		if i > 0 {
			name = fmt.Sprintf("%s-%d", checks.Tests, i+1)
		}
		res, err := runner.RunTests(ctx, name, tc.image, tc.cmd, candidateRel)
		if err != nil {
			return nil, err
		}
		rec.Results = append(rec.Results, res)
	}
	return rec, nil
}

func checksHash(results []checks.Result) (string, error) {
	b, err := json.Marshal(results)
	if err != nil {
		return "", err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return "", err
	}
	c, err := canonjson.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:]), nil
}

// finishChecks records the outcome of runChecks, unless the engagement
// moved on in the meantime.
func (s *Service) finishChecks(ctx context.Context, id string, iteration int, rec *reviewRecord, runErr error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.closed {
		return nil // cancelled by a rejection, a close or a shutdown
	}
	delete(s.checking, id)
	e, err := s.store.load(id)
	if err != nil {
		return err
	}
	if e.State != InReview || e.Review == nil || e.Review.Iteration != iteration {
		return nil
	}
	if runErr != nil {
		s.cfg.Logger.Error("checks failed to run", "engagement", id, "err", runErr)
		if err := s.log(ctx, id, audit.ActorBroker, "check.result", map[string]any{
			"iteration": iteration, "check": "review", "status": ReviewError, "error": checks.Clean(runErr.Error()),
		}); err != nil {
			return err
		}
		e.Review.State, e.Review.Error = ReviewError, checks.Clean(runErr.Error())
		return s.store.save(e)
	}
	hash, err := checksHash(rec.Results)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(s.store.reviewPath(id, iteration), b); err != nil {
		return err
	}
	for _, r := range rec.Results {
		findings := r.Findings
		if len(findings) > maxLoggedFindings {
			findings = findings[:maxLoggedFindings]
		}
		if findings == nil {
			findings = []checks.Finding{}
		}
		if err := s.log(ctx, id, audit.ActorBroker, "check.result", map[string]any{
			"iteration": iteration, "check": r.Name, "status": string(r.Status), "summary": r.Summary,
			"findings": findings, "findings_total": len(r.Findings),
		}); err != nil {
			return err
		}
	}
	e.Review.State, e.Review.ChecksHash, e.Review.Error = ReviewDone, hash, ""
	return s.store.save(e)
}

func (s *Service) loadReview(e *Engagement) (*reviewRecord, error) {
	if e.Review == nil || e.Review.State != ReviewDone {
		return nil, fmt.Errorf("%w: the checks of %s have not finished", ErrState, e.ID)
	}
	b, err := os.ReadFile(s.store.reviewPath(e.ID, e.Review.Iteration))
	if err != nil {
		return nil, fmt.Errorf("read review: %w", err)
	}
	var rec reviewRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("read review: %w", err)
	}
	if h, err := checksHash(rec.Results); err != nil || h != e.Review.ChecksHash {
		return nil, fmt.Errorf("the stored review of %s does not match its recorded hash", e.ID)
	}
	for i := range rec.Changes {
		rec.Changes[i].Dir = s.layout.Abs(s.layout.WorkspaceRel(e.ID, rec.Changes[i].Worker))
	}
	return &rec, nil
}

// Recheck runs the checks of the current iteration again, for example
// after a check container failed to start.
func (s *Service) Recheck(ctx context.Context, id string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.State != InReview || e.Review == nil {
		return nil, fmt.Errorf("%w: %s is %s; only an engagement in review is checked", ErrState, id, e.State)
	}
	if e.Review.State == ReviewChecking {
		return nil, fmt.Errorf("%w: the checks of %s are still running", ErrState, id)
	}
	if err := s.log(ctx, id, audit.ActorPO, "check.result", map[string]any{
		"iteration": e.Iteration, "check": "review", "status": "rerun_requested",
	}); err != nil {
		return nil, err
	}
	e.Review = &Review{Iteration: e.Iteration, State: ReviewChecking}
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	s.startChecks(id, e.Iteration)
	return e, nil
}

// ReviewView is the broker-rendered review the PO decides on.
type ReviewView struct {
	Engagement string           `json:"engagement"`
	Repo       string           `json:"repo"`
	Commit     string           `json:"commit"`
	State      State            `json:"state"`
	Brief      string           `json:"brief"`
	Iteration  int              `json:"iteration"`
	Feedback   string           `json:"feedback,omitempty"`
	Checks     *Review          `json:"checks,omitempty"`
	Results    []checks.Result  `json:"results,omitempty"`
	Workers    []WorkerActivity `json:"workers"`
	Denials    []DenialView     `json:"denials"`
	Files      []FileDiff       `json:"files,omitempty"`
	// Report is the PM's report on this iteration, citations resolved.
	Report *ReportRecord `json:"report,omitempty"`
}

// WorkerActivity is one worker's use of what it was granted.
type WorkerActivity struct {
	Name        string      `json:"name"`
	Role        string      `json:"role"`
	State       WorkerState `json:"state"`
	ExitCode    *int        `json:"exit_code,omitempty"`
	Model       string      `json:"model"`
	TokensUsed  int64       `json:"tokens_used"`
	TokenBudget int64       `json:"token_budget"`
	TotalTokens int64       `json:"total_tokens"`
	Calls       int64       `json:"calls"`
	Denials     int64       `json:"denials"`
	Deadline    time.Time   `json:"deadline"`
	InputsFrom  []string    `json:"inputs_from,omitempty"`
}

// DenialView is one denied attempt, from the audit log. Its fields come
// from the agent or the proxy, so they are tainted.
type DenialView struct {
	Seq        uint64 `json:"seq"`
	TS         string `json:"ts"`
	Worker     string `json:"worker"`
	Tool       string `json:"tool,omitempty"`
	Resource   string `json:"resource"`
	Reason     string `json:"reason"`
	ReportedBy string `json:"reported_by"`
}

// FileDiff is one changed file.
type FileDiff struct {
	Path      string         `json:"path"`
	Status    sandbox.Status `json:"status"`
	Worker    string         `json:"worker"`
	Diff      string         `json:"diff"`
	Truncated bool           `json:"truncated,omitempty"`
}

// Review renders the current review of an engagement from broker state,
// the stored check results, the sandboxes and the audit log.
func (s *Service) Review(id string) (*ReviewView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.Review == nil {
		return nil, fmt.Errorf("%w: %s has not been reviewed yet; it is %s", ErrState, id, e.State)
	}
	v := &ReviewView{
		Engagement: id, Repo: e.Repo, Commit: e.Commit, State: e.State, Brief: e.Brief,
		Iteration: e.Iteration, Feedback: e.Feedback, Checks: e.Review, Denials: []DenialView{},
	}
	for _, name := range slices.Sorted(maps.Keys(e.Workers)) {
		w := e.Workers[name]
		v.Workers = append(v.Workers, WorkerActivity{
			Name: name, Role: w.Role, State: w.State, ExitCode: w.ExitCode, Model: w.Model,
			TokensUsed: w.TokensUsed, TokenBudget: w.TokenBudget, TotalTokens: w.TotalTokens,
			Calls: w.Calls, Denials: w.Denials, Deadline: w.Deadline, InputsFrom: w.InputsFrom,
		})
	}
	if v.Denials, err = s.denials(id); err != nil {
		return nil, err
	}
	if v.Report, err = s.loadReport(id, e.Iteration); err != nil {
		return nil, err
	}
	if e.Review.State != ReviewDone {
		return v, nil
	}
	rec, err := s.loadReview(e)
	if err != nil {
		return nil, err
	}
	v.Results = rec.Results
	if e.State == InReview {
		baseDir := s.layout.Abs(s.layout.BaselineRel(id))
		for _, c := range rec.Changes {
			v.Files = append(v.Files, renderChange(baseDir, c))
		}
	}
	return v, nil
}

func (s *Service) denials(id string) ([]DenialView, error) {
	out := []DenialView{}
	_, err := audit.ReadFile(s.cfg.AuditPath, func(en audit.Entry) error {
		if en.Engagement != id || en.Event != "access.denied" {
			return nil
		}
		var d DenialView
		if json.Unmarshal(en.Data, &d) == nil { // an entry the view cannot read is skipped
			d.Seq, d.TS = en.Seq, en.TS
			out = append(out, d)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read denials: %w", err)
	}
	return out, nil
}

// renderChange diffs one change for the PO. Content is read through
// os.Root and checked against the recorded hashes; it is only displayed.
func renderChange(baseDir string, c sandbox.Sourced) FileDiff {
	fd := FileDiff{Path: c.Path, Status: c.Status, Worker: c.Worker}
	side := func(e *sandbox.Entry, read func() ([]byte, error)) ([]byte, string) {
		switch {
		case e == nil:
			return nil, ""
		case e.Kind == sandbox.KindSymlink:
			return []byte("symlink -> " + e.Target + "\n"), ""
		}
		b, err := read()
		if err != nil {
			return nil, err.Error()
		}
		return b, ""
	}
	old, oerr := side(c.Old, func() ([]byte, error) { return sandbox.ReadEntry(baseDir, c.Path, *c.Old) })
	cur, nerr := side(c.New, func() ([]byte, error) { return sandbox.ReadChanged(c) })
	if oerr != "" || nerr != "" {
		fd.Diff = "cannot show this file: " + strings.TrimSpace(oerr+" "+nerr) + "\n"
		return fd
	}
	if c.Old != nil && old == nil {
		old = []byte{}
	}
	if c.New != nil && cur == nil {
		cur = []byte{}
	}
	d := sandbox.Unified(c.Path, old, cur)
	if lines := strings.SplitAfter(d, "\n"); len(lines) > MaxDiffLines {
		d, fd.Truncated = strings.Join(lines[:MaxDiffLines], ""), true
	}
	fd.Diff = d
	return fd
}

// PromoteRequest is the PO's decision to promote exactly what was shown.
type PromoteRequest struct {
	Iteration  int      `json:"iteration"`
	ChecksHash string   `json:"checks_sha256"`
	Overrides  []string `json:"overrides"`
}

// Promote commits the reviewed change to a new branch in the target repo,
// with its provenance, then closes the engagement. It is reachable only
// from the PO API.
func (s *Service) Promote(ctx context.Context, id string, req PromoteRequest) (*Engagement, error) {
	// Deferred calls run last-in first-out: the lock is released before
	// the wait for stopped checks.
	var done <-chan struct{}
	defer func() { s.afterChecks(id, done) }()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.State != InReview || e.Review == nil {
		return nil, fmt.Errorf("%w: %s is %s; only an engagement in review is promoted", ErrState, id, e.State)
	}
	if req.Iteration != e.Iteration || req.ChecksHash != e.Review.ChecksHash {
		return nil, fmt.Errorf("%w: the review changed since it was shown; review it again", ErrState)
	}
	rec, err := s.loadReview(e)
	if err != nil {
		return nil, err
	}
	if err := checkOverrides(rec.Results, req.Overrides); err != nil {
		return nil, err
	}
	if len(rec.Changes) == 0 {
		return nil, fmt.Errorf("%w: iteration %d changed nothing; there is nothing to promote", ErrState, e.Iteration)
	}
	repo, err := s.cfg.Repos.Path(e.Repo)
	if err != nil {
		return nil, err
	}
	head := s.cfg.Audit.Head()
	workers := slices.Sorted(maps.Keys(e.Workers))
	branch := "adim/" + id
	commit, err := promote.Commit(ctx, promote.Request{
		Repo: repo, Base: e.Commit, Branch: branch, Changes: rec.Changes, Time: s.cfg.Now(),
		Message: promote.Message(e.Brief, promote.Trailers{
			Engagement: id, Workers: workers, ApprovedBy: audit.ActorPO, AuditHead: head.Hash,
		}),
	})
	if err != nil {
		return nil, err
	}
	overrides := req.Overrides
	if overrides == nil {
		overrides = []string{}
	}
	if err := s.log(ctx, id, audit.ActorPO, "engagement.promoted", map[string]any{
		"iteration": e.Iteration, "branch": branch, "commit": commit, "workers": workers,
		"checks_sha256": e.Review.ChecksHash, "overrides": overrides,
		"audit_head": head.Hash, "audit_head_seq": head.Seq, "state": string(Promoted),
	}); err != nil {
		return nil, err
	}
	e.State = Promoted
	e.Promotion = &Promotion{Branch: branch, Commit: commit, AuditHead: head.Hash}
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	done = s.stopChecks(id)
	return e, s.teardown(ctx, e, audit.ActorBroker, "promoted")
}

// checkOverrides refuses a promotion past a failed check the PO did not
// override, or one that cannot be overridden.
func checkOverrides(results []checks.Result, overrides []string) error {
	failed := map[string]bool{}
	var missing, fixed []string
	for _, r := range results {
		if r.Status != checks.Fail {
			continue
		}
		failed[r.Name] = true
		if !checks.Overridable(r.Name) {
			fixed = append(fixed, r.Name)
		} else if !slices.Contains(overrides, r.Name) {
			missing = append(missing, r.Name)
		}
	}
	if len(fixed) > 0 {
		return fmt.Errorf("%w: %s failed and cannot be overridden; reject the iteration or close the engagement",
			ErrState, strings.Join(fixed, ", "))
	}
	for _, o := range overrides {
		if !failed[o] {
			return fmt.Errorf("%w: override %q names no failed check", ErrInvalid, o)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: failed checks: %s; promote with -override for each to accept them",
			ErrState, strings.Join(missing, ", "))
	}
	return nil
}
