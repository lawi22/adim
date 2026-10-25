package engagement

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/sandbox"
)

// checkHandoff checks the inputs_from of every proposed manifest: each
// source is another proposed worker that writes a workspace, and no
// worker waits on itself through a cycle.
func checkHandoff(parsed []proposedManifest) error {
	byName := map[string]*manifest.Manifest{}
	for _, pm := range parsed {
		byName[pm.Manifest.Worker] = pm.Manifest
	}
	for _, pm := range parsed {
		m := pm.Manifest
		for _, src := range m.InputsFrom {
			from := byName[src]
			if from == nil {
				return fmt.Errorf("%w: worker %s: inputs_from names %s, which is not in this proposal", ErrInvalid, m.Worker, src)
			}
			if !slices.Contains(from.Write, manifest.MountWorkspace) {
				return fmt.Errorf("%w: worker %s: inputs_from names %s, which writes no workspace", ErrInvalid, m.Worker, src)
			}
		}
	}
	// Depth-first search for a cycle.
	const (
		unseen = iota
		visiting
		done
	)
	state := map[string]int{}
	var visit func(string) error
	visit = func(w string) error {
		switch state[w] {
		case visiting:
			return fmt.Errorf("%w: inputs_from forms a cycle through %s", ErrInvalid, w)
		case done:
			return nil
		}
		state[w] = visiting
		for _, src := range byName[w].InputsFrom {
			if err := visit(src); err != nil {
				return err
			}
		}
		state[w] = done
		return nil
	}
	for _, w := range slices.Sorted(maps.Keys(byName)) {
		if err := visit(w); err != nil {
			return err
		}
	}
	return nil
}

// startReady starts every pending worker whose sources are done: each
// source's workspace is copied into the worker's inputs, then the worker
// is provisioned. A worker that cannot start is terminated, so the
// engagement still reaches review. Called with s.mu held.
func (s *Service) startReady(ctx context.Context, e *Engagement) error {
	for _, name := range slices.Sorted(maps.Keys(e.Workers)) {
		w := e.Workers[name]
		if w.State != WorkerPending || !s.sourcesDone(e, w) {
			continue
		}
		err := s.startWithInputs(ctx, e, w)
		if err == nil {
			if err := s.store.save(e); err != nil {
				return err
			}
			s.watch(e.ID, name, w.Handle)
			continue
		}
		s.cfg.Logger.Error("start pending worker", "engagement", e.ID, "worker", name, "err", err)
		if err := s.log(ctx, e.ID, audit.ActorBroker, "worker.terminated", map[string]any{
			"worker": name, "reason": "could not start: " + err.Error(),
		}); err != nil {
			return err
		}
		w.State = WorkerTerminated
		if err := s.store.save(e); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) sourcesDone(e *Engagement, w *Worker) bool {
	for _, src := range w.InputsFrom {
		if sw := e.Workers[src]; sw != nil && sw.State.live() {
			return false
		}
	}
	return true
}

func (s *Service) startWithInputs(ctx context.Context, e *Engagement, w *Worker) error {
	r, err := s.workerManifest(e, w)
	if err != nil {
		return err
	}
	if w.Snapshots == nil {
		w.Snapshots = map[string]string{}
	}
	inputs := s.layout.Abs(s.layout.InputsRel(e.ID, w.Name))
	for _, src := range w.InputsFrom {
		from := s.layout.Abs(s.layout.WorkspaceRel(e.ID, src))
		if _, err := os.Lstat(from); errors.Is(err, fs.ErrNotExist) {
			// The source never started, so its output is empty. Its
			// workspace is not created here: it would then never get its
			// copy of the baseline.
			from = s.layout.Abs(s.layout.EmptyRel(e.ID))
			if err := os.MkdirAll(from, 0o755); err != nil { //nolint:gosec // G301: workers run as other uids and must read it.
				return fmt.Errorf("snapshot %s: %w", src, err)
			}
		}
		t, skipped, err := sandbox.Snapshot(from, filepath.Join(inputs, src))
		if err != nil {
			return fmt.Errorf("snapshot %s for %s: %w", src, w.Name, err)
		}
		hash := t.Hash()
		if err := s.log(ctx, e.ID, audit.ActorBroker, "inputs.snapshot", map[string]any{
			"worker": w.Name, "from": src, "tree_sha256": hash, "files": len(t.Entries),
			"skipped": len(skipped), "iteration": e.Iteration,
		}); err != nil {
			return err
		}
		w.Snapshots[src] = hash
	}
	return s.startWorker(ctx, e, w, r)
}
