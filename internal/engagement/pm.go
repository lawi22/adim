package engagement

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/pmapi"
)

// pmManifestFile is the PM's stored manifest, relative to the engagement.
const pmManifestFile = "pm.yaml"

// PMView is the broker-rendered PM the PO decides to start.
type PMView struct {
	Engagement  string `json:"engagement"`
	Brief       string `json:"brief"`
	Hash        string `json:"manifest_sha256"`
	BlastRadius string `json:"blast_radius"`
}

// pmManifest generates and validates the engagement's PM manifest.
func (s *Service) pmManifest(id string) ([]byte, *manifest.Resolved, error) {
	raw, err := s.cfg.Catalog.PMManifest(id)
	if err != nil {
		return nil, nil, err
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("pm manifest: %w", err)
	}
	r, err := s.cfg.Catalog.Validate(m)
	if err != nil {
		return nil, nil, fmt.Errorf("pm manifest: %w", err)
	}
	return raw, r, nil
}

// PM renders the PM the PO would start on a draft engagement.
func (s *Service) PM(id string) (*PMView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if err := pmStartable(e); err != nil {
		return nil, err
	}
	_, r, err := s.pmManifest(id)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	if err := manifest.RenderBlastRadius(&b, r); err != nil {
		return nil, err
	}
	return &PMView{Engagement: id, Brief: e.Brief, Hash: r.Hash, BlastRadius: b.String()}, nil
}

func pmStartable(e *Engagement) error {
	switch {
	case e.State != Draft:
		return fmt.Errorf("%w: %s is %s; the PM starts on a draft engagement", ErrState, e.ID, e.State)
	case e.Brief == "":
		return fmt.Errorf("%w: set a brief before starting the PM", ErrState)
	case e.PM != nil && e.PM.State.live():
		return fmt.Errorf("%w: the PM of %s is already %s", ErrState, e.ID, e.PM.State)
	}
	return nil
}

// ApprovePM records the PO's approval of the PM manifest with the given
// hash and starts the PM. hash must be the one the PO was shown.
func (s *Service) ApprovePM(ctx context.Context, id, hash string) (*Engagement, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.store.load(id)
	if err != nil {
		return nil, err
	}
	if err := pmStartable(e); err != nil {
		return nil, err
	}
	raw, r, err := s.pmManifest(id)
	if err != nil {
		return nil, err
	}
	if r.Hash != hash {
		return nil, fmt.Errorf("%w: the PM manifest is %s, not %s; review it again before approving", ErrState, r.Hash, hash)
	}
	if err := writeAtomic(filepath.Join(s.store.engagementDir(id), pmManifestFile), raw); err != nil {
		return nil, err
	}
	m := r.Manifest
	if err := s.log(ctx, id, audit.ActorPO, "pm.approved", map[string]any{
		"manifest_sha256": r.Hash, "model": m.Model, "token_budget": m.TokenBudget, "ttl_minutes": m.TTLMinutes,
	}); err != nil {
		return nil, err
	}
	if e.PM == nil {
		uid, err := s.allocateUID()
		if err != nil {
			return nil, err
		}
		e.PM = &Worker{Name: manifest.PMWorker, Role: manifest.PMRole, UID: uid}
	}
	pm := e.PM
	pm.ManifestHash, pm.Manifest, pm.State = r.Hash, pmManifestFile, WorkerPending
	pm.Model, pm.TokenBudget = m.Model, int64(m.TokenBudget)
	if err := s.store.save(e); err != nil {
		return nil, err
	}
	if err := s.startPM(ctx, e); err != nil {
		return nil, err
	}
	return e, nil
}

// startPM provisions the PM under its approved manifest, re-read and
// checked against the audit log. Called with s.mu held.
func (s *Service) startPM(ctx context.Context, e *Engagement) error {
	pm := e.PM
	r, err := s.workerManifest(e, pm)
	if err == nil {
		err = s.startWorker(ctx, e, pm, r)
	}
	if err != nil {
		s.stopPM(e.ID)
		if lerr := s.log(ctx, e.ID, audit.ActorBroker, "worker.terminated", map[string]any{
			"worker": pm.Name, "reason": "could not start: " + err.Error(),
		}); lerr != nil {
			return lerr
		}
		pm.State = WorkerTerminated
		_ = s.store.save(e)
		return err
	}
	if err := s.store.save(e); err != nil {
		return err
	}
	s.watch(e.ID, pm.Name, pm.Handle)
	return nil
}

// restartPM starts the PM again for a new iteration, if it finished.
// Called with s.mu held.
func (s *Service) restartPM(ctx context.Context, e *Engagement) error {
	pm := e.PM
	if pm == nil || pm.State != WorkerExited {
		return nil
	}
	if err := s.cfg.Runtime.Remove(ctx, pm.Handle); err != nil {
		return fmt.Errorf("restart pm: %w", err)
	}
	s.stopPM(e.ID)
	pm.State, pm.ExitCode = WorkerPending, nil
	return s.startPM(ctx, e)
}

// servePM serves the engagement's PM socket, if it is not served yet.
// Called with s.mu held.
func (s *Service) servePM(e *Engagement, pm *Worker) error {
	if s.pmServers[e.ID] != nil {
		return nil
	}
	ln, err := s.cfg.ListenPM(e.ID, pm.UID)
	if err != nil {
		return fmt.Errorf("pm socket for %s: %w", e.ID, err)
	}
	srv := &http.Server{
		Handler:           pmapi.NewServer(s.pmBackend(e.ID), s.cfg.Logger, s.cfg.PMPoll),
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.pmServers[e.ID] = srv
	s.wg.Go(func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.cfg.Logger.Error("pm socket", "engagement", e.ID, "err", err)
		}
	})
	return nil
}

// stopPM closes the engagement's PM socket. Called with s.mu held.
func (s *Service) stopPM(id string) {
	if srv := s.pmServers[id]; srv != nil {
		_ = srv.Close()
		delete(s.pmServers, id)
	}
}

// reconcilePM resumes serving and watching a PM left running by a
// previous broker, or records that it stopped.
func (s *Service) reconcilePM(e *Engagement) error {
	pm := e.PM
	if pm == nil || !pm.State.active() || e.State == Closed {
		return nil
	}
	st, err := s.cfg.Runtime.Status(s.bg, pm.Handle)
	if err != nil {
		return fmt.Errorf("reconcile %s/pm: %w", e.ID, err)
	}
	if st.Exists && (st.Running || st.Paused) {
		if err := s.servePM(e, pm); err != nil {
			return err
		}
		s.watch(e.ID, pm.Name, pm.Handle)
		return nil
	}
	return s.workerExited(e.ID, pm.Name, pm.Handle, st.ExitCode)
}

// listenPM returns the default PM socket listener: a unix socket under
// the state dir, owned by the PM's uid and closed to everyone else.
func listenPM(stateDir string, noChown bool) func(string, int) (net.Listener, error) {
	return func(id string, uid int) (net.Listener, error) {
		dir := filepath.Join(stateDir, "pm", id)
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: the PM, another uid, must reach the socket in it.
			return nil, err
		}
		path := filepath.Join(dir, pmapi.SocketName)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		ln, err := net.Listen("unix", path)
		if err != nil {
			return nil, err
		}
		mode := os.FileMode(0o600)
		if noChown {
			mode = 0o666
		} else if err := os.Chown(path, uid, uid); err != nil {
			_ = ln.Close()
			return nil, err
		}
		if err := os.Chmod(path, mode); err != nil {
			_ = ln.Close()
			return nil, err
		}
		return ln, nil
	}
}
