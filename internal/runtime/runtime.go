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
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Labels set on every container and network the broker creates.
const (
	LabelManaged    = "adim.managed"
	LabelEngagement = "adim.engagement"
	LabelWorker     = "adim.worker"
	LabelUID        = "adim.uid"
	LabelCheck      = "adim.check"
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
	// TargetSandboxes is every sandbox of the engagement, for the PM.
	TargetSandboxes = "/sandboxes"
	// TargetPMSocket holds the PM's socket to adimd.
	TargetPMSocket = "/run/adim"
	// TargetCheck is where a check container sees what it checks.
	TargetCheck = "/check"
)

// CheckUID is the user check containers run as. Checks get no writable
// mounts, so they need no identity of their own.
const CheckUID = 65534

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

// CheckSpec describes a one-shot check container: offline, hardened like
// a worker, with only read-only mounts. Its image and command come from
// the catalog or the broker, never from an agent.
type CheckSpec struct {
	Engagement string
	Name       string // which check, e.g. "secrets"; a label and part of the container name
	Image      string
	Cmd        []string // entrypoint and arguments
	WorkDir    string
	Mounts     []Mount
	Limits     Limits
	Timeout    time.Duration
	MaxOutput  int // bytes of combined stdout and stderr kept
}

// CheckResult is how a check container ended.
type CheckResult struct {
	ExitCode  int
	Output    []byte
	Truncated bool // output went past MaxOutput; the middle was dropped
	TimedOut  bool
}

// Validate checks a check spec before anything is created.
func (c *CheckSpec) Validate() error {
	if !checkNameRe.MatchString(c.Name) {
		return fmt.Errorf("check %q: invalid name", c.Name)
	}
	if c.Image == "" || len(c.Cmd) == 0 {
		return fmt.Errorf("check %s: no image or command", c.Name)
	}
	if c.Timeout <= 0 || c.MaxOutput <= 0 {
		return fmt.Errorf("check %s: timeout and output limit must be positive", c.Name)
	}
	if c.Limits.MemoryBytes <= 0 || c.Limits.NanoCPUs <= 0 || c.Limits.Pids <= 0 || c.Limits.TmpfsBytes <= 0 {
		return fmt.Errorf("check %s: every resource limit must be positive", c.Name)
	}
	for _, m := range c.Mounts {
		if !m.ReadOnly {
			return fmt.Errorf("check %s: mount %s must be read-only", c.Name, m.Target)
		}
		if m.Target != TargetCheck && !strings.HasPrefix(m.Target, TargetCheck+"/") || path.Clean(m.Target) != m.Target {
			return fmt.Errorf("check %s: mount target %q is not under %s", c.Name, m.Target, TargetCheck)
		}
		if clean := path.Clean(m.Subpath); clean != m.Subpath || !strings.HasPrefix(clean, "sandboxes/") {
			return fmt.Errorf("check %s: mount subpath %q is not a clean path under sandboxes/", c.Name, m.Subpath)
		}
	}
	return nil
}

var checkNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// Runtime is what the broker needs from a container engine.
type Runtime interface {
	Provision(ctx context.Context, s Spec) (Handle, error)
	Pause(ctx context.Context, h Handle) error
	Unpause(ctx context.Context, h Handle) error
	// Remove deletes the container and its network. It succeeds if they
	// are already gone.
	Remove(ctx context.Context, h Handle) error
	// Wait blocks until the container stops and returns its exit code.
	Wait(ctx context.Context, h Handle) (int, error)
	Status(ctx context.Context, h Handle) (Status, error)
	// ConnectProxy attaches the model proxy to the worker's network if it
	// is not attached already, e.g. after the proxy was recreated.
	ConnectProxy(ctx context.Context, h Handle) error
	// RunCheck runs a check container to completion and removes it.
	RunCheck(ctx context.Context, c CheckSpec) (*CheckResult, error)
	// RemoveChecks force-removes every check container of an engagement,
	// for a close that interrupts its checks.
	RemoveChecks(ctx context.Context, engagement string) error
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
		root := "sandboxes/"
		switch m.Target {
		case TargetWorkspace:
		case TargetBaseline, TargetInputs, TargetSandboxes:
			if !m.ReadOnly {
				return fmt.Errorf("worker %s: %s must be read-only", s.Worker, m.Target)
			}
		case TargetPMSocket:
			if !m.ReadOnly {
				return fmt.Errorf("worker %s: %s must be read-only", s.Worker, m.Target)
			}
			root = "pm/"
		default:
			return fmt.Errorf("worker %s: mount target %q is not allowed", s.Worker, m.Target)
		}
		if clean := path.Clean(m.Subpath); clean != m.Subpath || !strings.HasPrefix(clean, root) {
			return fmt.Errorf("worker %s: mount subpath %q is not a clean path under %s", s.Worker, m.Subpath, root)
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
