// Package runtimetest provides an in-memory runtime.Runtime for tests.
package runtimetest

import (
	"context"
	"fmt"
	"sync"

	"github.com/lawi22/adim/internal/runtime"
)

// Container is a fake container.
type Container struct {
	Spec   runtime.Spec
	Gone   bool
	Paused bool
	done   chan struct{}
	code   int
}

// Fake records what the broker asks for, without Docker. It validates
// every spec exactly as the Docker runtime does.
type Fake struct {
	mu         sync.Mutex
	containers map[string]*Container
	order      []string
	// FailWorker makes provisioning of the named worker fail.
	FailWorker string
	// CheckFunc answers RunCheck; nil passes every check with no output.
	CheckFunc  func(runtime.CheckSpec) (*runtime.CheckResult, error)
	checks     []runtime.CheckSpec
	proxyCalls int
}

var _ runtime.Runtime = (*Fake)(nil)

// New returns an empty fake runtime.
func New() *Fake { return &Fake{containers: map[string]*Container{}} }

// Provision records the spec and returns a handle.
func (f *Fake) Provision(_ context.Context, s runtime.Spec) (runtime.Handle, error) {
	if err := s.Validate(); err != nil {
		return runtime.Handle{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if s.Worker == f.FailWorker {
		return runtime.Handle{}, fmt.Errorf("fake: refusing %s", s.Worker)
	}
	id := "c-" + s.Engagement + "-" + s.Worker
	for n := 2; f.containers[id] != nil; n++ {
		id = fmt.Sprintf("c-%s-%s#%d", s.Engagement, s.Worker, n)
	}
	f.containers[id] = &Container{Spec: s, done: make(chan struct{})}
	f.order = append(f.order, id)
	return runtime.Handle{ContainerID: id, Network: runtime.Name(s.Engagement, s.Worker)}, nil
}

// Get returns a snapshot of a container, or nil.
func (f *Fake) Get(id string) *Container {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.containers[id]
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

// Created returns the IDs of every container provisioned, in order.
func (f *Fake) Created() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.order...)
}

// Pause marks a container paused.
func (f *Fake) Pause(_ context.Context, h runtime.Handle) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.containers[h.ContainerID]
	if c == nil || c.Gone {
		return runtime.ErrNotFound
	}
	c.Paused = true
	return nil
}

// Unpause clears a container's paused mark.
func (f *Fake) Unpause(_ context.Context, h runtime.Handle) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.containers[h.ContainerID]
	if c == nil || c.Gone {
		return runtime.ErrNotFound
	}
	c.Paused = false
	return nil
}

// RunCheck validates and records the spec, then answers with CheckFunc.
func (f *Fake) RunCheck(_ context.Context, c runtime.CheckSpec) (*runtime.CheckResult, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.checks = append(f.checks, c)
	fn := f.CheckFunc
	f.mu.Unlock()
	if fn == nil {
		return &runtime.CheckResult{}, nil
	}
	return fn(c)
}

// RemoveChecks does nothing: fake checks finish before RunCheck returns.
func (f *Fake) RemoveChecks(context.Context, string) error { return nil }

// Checks returns every check spec run, in order.
func (f *Fake) Checks() []runtime.CheckSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]runtime.CheckSpec(nil), f.checks...)
}

// Remove marks a container gone and wakes its waiters.
func (f *Fake) Remove(_ context.Context, h runtime.Handle) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.containers[h.ContainerID]; c != nil && !c.Gone {
		c.Gone = true
		closeOnce(c.done)
	}
	return nil
}

// Wait blocks until the container exits or is removed.
func (f *Fake) Wait(ctx context.Context, h runtime.Handle) (int, error) {
	f.mu.Lock()
	c := f.containers[h.ContainerID]
	f.mu.Unlock()
	if c == nil {
		return 0, runtime.ErrNotFound
	}
	select {
	case <-c.done:
		f.mu.Lock()
		defer f.mu.Unlock()
		if c.Gone {
			return 0, runtime.ErrNotFound
		}
		return c.code, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// Status reports a container's state.
func (f *Fake) Status(_ context.Context, h runtime.Handle) (runtime.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.containers[h.ContainerID]
	if c == nil || c.Gone {
		return runtime.Status{}, nil
	}
	select {
	case <-c.done:
		return runtime.Status{Exists: true, ExitCode: c.code}, nil
	default:
		return runtime.Status{Exists: true, Running: !c.Paused, Paused: c.Paused}, nil
	}
}

// ConnectProxy counts the calls; the fake has no networks.
func (f *Fake) ConnectProxy(_ context.Context, h runtime.Handle) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.containers[h.ContainerID]; c == nil || c.Gone {
		return runtime.ErrNotFound
	}
	f.proxyCalls++
	return nil
}

// ProxyConnects returns how often ConnectProxy was called.
func (f *Fake) ProxyConnects() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.proxyCalls
}

// Exit makes a container stop with code.
func (f *Fake) Exit(id string, code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.containers[id]
	c.code = code
	closeOnce(c.done)
}

func closeOnce(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}
