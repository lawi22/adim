package engagement

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/lawi22/adim/internal/audit"
)

// Reject sends an engagement in review back to its workers with the PO's
// feedback, as the next iteration. Workers that exited start again in
// their own sandboxes, under the same UID and the manifest they ran
// under, with a new token and a fresh time and token budget: the PO's
// rejection authorizes that. Terminated workers stay terminated.
func (s *Service) Reject(ctx context.Context, id, feedback string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if e.State != InReview {
		return nil, fmt.Errorf("%w: %s is %s; only an engagement in review can be rejected", ErrState, id, e.State)
	}
	if err := checkBrief(feedback); err != nil {
		return nil, fmt.Errorf("feedback: %w", err)
	}
	var restart []string
	for _, name := range slices.Sorted(maps.Keys(e.Workers)) {
		if e.Workers[name].State == WorkerExited {
			restart = append(restart, name)
		}
	}
	if len(restart) == 0 {
		return nil, fmt.Errorf("%w: no worker of %s can continue; close the engagement instead", ErrState, id)
	}
	if err := s.log(ctx, id, audit.ActorPO, "iteration.rejected", map[string]any{
		"iteration": e.Iteration, "next_iteration": e.Iteration + 1, "feedback": feedback,
		"workers": restart, "state": string(Running),
	}); err != nil {
		return nil, err
	}
	if cancel := s.checking[id]; cancel != nil {
		cancel()
		delete(s.checking, id)
	}
	e.Iteration++
	e.Feedback, e.State, e.Review = feedback, Running, nil
	for _, name := range restart {
		w := e.Workers[name]
		if err := s.cfg.Runtime.Remove(ctx, w.Handle); err != nil {
			return nil, fmt.Errorf("reject %s: remove %s: %w", id, name, err)
		}
		w.State, w.ExitCode = WorkerPending, nil
		if err := s.store.save(e); err != nil {
			return nil, err
		}
	}
	// The PM reports on every iteration: it starts again with the
	// feedback, before the workers, so it is waiting when they start.
	if err := s.restartPM(ctx, e); err != nil {
		s.cfg.Logger.Error("restart pm", "engagement", id, "err", err)
	}
	// Workers without inputs start now; the rest once their sources finish.
	for _, name := range restart {
		w := e.Workers[name]
		if len(w.InputsFrom) > 0 {
			continue
		}
		if err := s.restartWorker(ctx, e, w); err != nil {
			s.cfg.Logger.Error("restart worker", "engagement", id, "worker", name, "err", err)
			if err := s.log(ctx, id, audit.ActorBroker, "worker.terminated", map[string]any{
				"worker": name, "reason": "could not start: " + err.Error(),
			}); err != nil {
				return nil, err
			}
			w.State = WorkerTerminated
		}
		if err := s.store.save(e); err != nil {
			return nil, err
		}
		if w.State == WorkerRunning {
			s.watch(id, name, w.Handle)
		}
	}
	return e, s.advance(ctx, e)
}

func (s *Service) restartWorker(ctx context.Context, e *Engagement, w *Worker) error {
	r, err := s.workerManifest(e, w)
	if err != nil {
		return err
	}
	return s.startWorker(ctx, e, w, r)
}
