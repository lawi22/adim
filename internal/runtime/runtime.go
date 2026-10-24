// Package runtime provisions hardened worker containers through Docker.
//
// Each worker gets its own container and its own internal network, runs
// as a broker-allocated UID, and sees only named mounts that are subpaths
// of the broker's state volume. No container created here can reach the
// Docker socket, the host or another worker.
package runtime

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// Labels set on every container and network the broker creates.
const (
	LabelManaged    = "adim.managed"
	LabelEngagement = "adim.engagement"
	LabelWorker     = "adim.worker"
	LabelUID        = "adim.uid"
)

// ProxyAlias is the name workers reach the model proxy by, on their own
// network.
const ProxyAlias = "adim-proxy"

// MinUID is the lowest UID a worker may run as.
const MinUID = 1000

// Mount targets inside a worker container.
const (
	TargetBaseline  = "/baseline"
	TargetWorkspace = "/workspace"
	TargetInputs    = "/inputs"
)

// Mount is a subpath of the state volume mounted into a worker.
type Mount struct {
	Subpath  string // relative to the state volume, under "sandboxes/"
	Target   string // one of the Target constants
	ReadOnly bool
}

// Limits bound a worker's resources.
type Limits struct {
	MemoryBytes int64
	NanoCPUs    int64
	Pids        int64
	TmpfsBytes  int64
}

// DefaultLimits are used when the broker is not configured otherwise.
var DefaultLimits = Limits{
	MemoryBytes: 2 << 30,
	NanoCPUs:    2e9,
	Pids:        512,
	TmpfsBytes:  512 << 20,
}

// Spec describes one worker container.
type Spec struct {
	Engagement string
	Worker     string
	UID        int
	Image      string
	// Cmd replaces the image's entrypoint and command. The broker never
	// sets it; it exists for integration tests.
	Cmd    []string
	Env    map[string]string
	Mounts []Mount
	Limits Limits
}

// Handle identifies a provisioned worker.
type Handle struct {
	ContainerID string `json:"container_id"`
	Network     string `json:"network"`
}

// Status is a worker container's state as Docker reports it.
type Status struct {
	Exists   bool
	Running  bool
	Paused   bool
	ExitCode int
}

// Runtime is what the broker needs from a container engine.
type Runtime interface {
	Provision(ctx context.Context, s Spec) (Handle, error)
	Pause(ctx context.Context, h Handle) error
	// Remove deletes the container and its network. It succeeds if they
	// are already gone.
	Remove(ctx context.Context, h Handle) error
	// Wait blocks until the container stops and returns its exit code.
	Wait(ctx context.Context, h Handle) (int, error)
	Status(ctx context.Context, h Handle) (Status, error)
	// ConnectProxy attaches the model proxy to the worker's network if it
	// is not attached already, e.g. after the proxy was recreated.
	ConnectProxy(ctx context.Context, h Handle) error
}

// Name returns the container and network name for a worker.
func Name(engagement, worker string) string {
	return "adim-" + engagement + "-" + worker
}

// Validate checks a spec before anything is created.
func (s *Spec) Validate() error {
	if s.UID < MinUID {
		return fmt.Errorf("worker %s: uid %d is below %d", s.Worker, s.UID, MinUID)
	}
	if s.Image == "" {
		return fmt.Errorf("worker %s: no image", s.Worker)
	}
	if s.Limits.MemoryBytes <= 0 || s.Limits.NanoCPUs <= 0 || s.Limits.Pids <= 0 || s.Limits.TmpfsBytes <= 0 {
		return fmt.Errorf("worker %s: every resource limit must be positive", s.Worker)
	}
	seen := map[string]bool{}
	for _, m := range s.Mounts {
		if seen[m.Target] {
			return fmt.Errorf("worker %s: %s mounted twice", s.Worker, m.Target)
		}
		seen[m.Target] = true
		switch m.Target {
		case TargetWorkspace:
		case TargetBaseline, TargetInputs:
			if !m.ReadOnly {
				return fmt.Errorf("worker %s: %s must be read-only", s.Worker, m.Target)
			}
		default:
			return fmt.Errorf("worker %s: mount target %q is not allowed", s.Worker, m.Target)
		}
		if clean := path.Clean(m.Subpath); clean != m.Subpath || !strings.HasPrefix(clean, "sandboxes/") {
			return fmt.Errorf("worker %s: mount subpath %q is not a clean path under sandboxes/", s.Worker, m.Subpath)
		}
	}
	for k := range s.Env {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("worker %s: invalid environment variable %q", s.Worker, k)
		}
	}
	return nil
}

func (s *Spec) labels() map[string]string {
	return map[string]string{
		LabelManaged:    "true",
		LabelEngagement: s.Engagement,
		LabelWorker:     s.Worker,
		LabelUID:        strconv.Itoa(s.UID),
	}
}

// ErrNotFound is returned for containers that no longer exist.
var ErrNotFound = errors.New("container not found")
