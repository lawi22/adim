package runtime

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

// Docker is a Runtime backed by the Docker Engine API.
type Docker struct {
	c   *client.Client
	cfg DockerConfig
}

// DockerConfig configures the Docker runtime.
type DockerConfig struct {
	// StateVolume is the named volume holding the broker's state, from
	// which worker mounts are subpaths.
	StateVolume string
	// VolumePrefix is where the broker's state dir sits inside that
	// volume: empty when the volume is mounted as the state dir itself,
	// as in adimd.
	VolumePrefix string
	// ProxyContainer is the model proxy's container, attached to every
	// worker network under ProxyAlias. Empty runs workers without one.
	ProxyContainer string
}

// NewDocker connects to Docker using the standard environment
// (DOCKER_HOST, or the default socket).
func NewDocker(cfg DockerConfig) (*Docker, error) {
	if cfg.StateVolume == "" {
		return nil, errors.New("docker runtime: no state volume")
	}
	if p := cfg.VolumePrefix; p != "" && (path.Clean(p) != p || path.IsAbs(p) || strings.HasPrefix(p, "..")) {
		return nil, fmt.Errorf("docker runtime: volume prefix %q is not a clean relative path", p)
	}
	c, err := client.New(client.FromEnv) // negotiates the API version by default
	if err != nil {
		return nil, fmt.Errorf("docker client: %w", err)
	}
	return &Docker{c: c, cfg: cfg}, nil
}

// Client exposes the Docker client, for inspection in tests.
func (d *Docker) Client() *client.Client { return d.c }

// Close releases the client.
func (d *Docker) Close() error { return d.c.Close() }

// Ping checks that Docker is reachable.
func (d *Docker) Ping(ctx context.Context) error {
	if _, err := d.c.Ping(ctx, client.PingOptions{NegotiateAPIVersion: true}); err != nil {
		return fmt.Errorf("docker ping: %w", err)
	}
	return nil
}

// Provision creates the worker's internal network and hardened container,
// and starts it. On failure it removes whatever it created.
func (d *Docker) Provision(ctx context.Context, s Spec) (Handle, error) {
	if err := s.Validate(); err != nil {
		return Handle{}, err
	}
	name := Name(s.Engagement, s.Worker)
	h := Handle{Network: name}
	if _, err := d.c.NetworkCreate(ctx, name, client.NetworkCreateOptions{
		Driver:   "bridge",
		Internal: true,
		Labels:   s.labels(),
	}); err != nil {
		return Handle{}, fmt.Errorf("create network %s: %w", name, err)
	}
	if err := d.ConnectProxy(ctx, h); err != nil {
		_ = d.Remove(context.WithoutCancel(ctx), h)
		return Handle{}, err
	}
	cfg, hostCfg := containerConfig(&s), HostConfig(&s, d.cfg.StateVolume, d.cfg.VolumePrefix)
	res, err := d.c.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name:       name,
		Config:     cfg,
		HostConfig: hostCfg,
		NetworkingConfig: &network.NetworkingConfig{
			EndpointsConfig: map[string]*network.EndpointSettings{name: {}},
		},
	})
	if err != nil {
		_ = d.Remove(context.WithoutCancel(ctx), h)
		return Handle{}, fmt.Errorf("create container %s: %w", name, err)
	}
	h.ContainerID = res.ID
	if _, err := d.c.ContainerStart(ctx, res.ID, client.ContainerStartOptions{}); err != nil {
		_ = d.Remove(context.WithoutCancel(ctx), h)
		return Handle{}, fmt.Errorf("start container %s: %w", name, err)
	}
	return h, nil
}

func containerConfig(s *Spec) *container.Config {
	env := make([]string, 0, len(s.Env)+1)
	for k, v := range s.Env {
		env = append(env, k+"="+v)
	}
	env = append(env, "HOME=/tmp")
	slices.Sort(env)
	uid := strconv.Itoa(s.UID)
	workdir := "/tmp"
	if slices.ContainsFunc(s.Mounts, func(m Mount) bool { return m.Target == TargetWorkspace }) {
		workdir = TargetWorkspace
	}
	var entrypoint, cmd []string
	if len(s.Cmd) > 0 {
		entrypoint, cmd = s.Cmd[:1], s.Cmd[1:]
	}
	return &container.Config{
		Image:      s.Image,
		Entrypoint: entrypoint,
		Cmd:        cmd,
		Env:        env,
		User:       uid + ":" + uid,
		WorkingDir: workdir,
		Hostname:   s.Worker,
		Labels:     s.labels(),
	}
}

// HostConfig returns the hardened host configuration for a worker. It is
// exported so its hardening can be tested without Docker.
func HostConfig(s *Spec, stateVolume, volumePrefix string) *container.HostConfig {
	mounts := make([]mount.Mount, 0, len(s.Mounts))
	for _, m := range s.Mounts {
		mounts = append(mounts, mount.Mount{
			Type:          mount.TypeVolume,
			Source:        stateVolume,
			Target:        m.Target,
			ReadOnly:      m.ReadOnly,
			VolumeOptions: &mount.VolumeOptions{NoCopy: true, Subpath: path.Join(volumePrefix, m.Subpath)},
		})
	}
	pids := s.Limits.Pids
	return &container.HostConfig{
		NetworkMode:    container.NetworkMode(Name(s.Engagement, s.Worker)),
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true", "seccomp=builtin"},
		ReadonlyRootfs: true,
		// exec, because Docker defaults tmpfs to noexec and go test runs
		// the binaries it builds under /tmp; the workspace is exec-able
		// anyway. nosuid and nodev stay.
		Tmpfs:     map[string]string{"/tmp": "rw,exec,nosuid,nodev,size=" + strconv.FormatInt(s.Limits.TmpfsBytes, 10)},
		IpcMode:   container.IPCModePrivate,
		Mounts:    mounts,
		LogConfig: container.LogConfig{Type: "json-file", Config: map[string]string{"max-size": "10m", "max-file": "2"}},
		Resources: container.Resources{
			Memory:     s.Limits.MemoryBytes,
			MemorySwap: s.Limits.MemoryBytes, // no swap
			NanoCPUs:   s.Limits.NanoCPUs,
			PidsLimit:  &pids,
		},
	}
}

// Pause freezes every process in the worker's container.
func (d *Docker) Pause(ctx context.Context, h Handle) error {
	if _, err := d.c.ContainerPause(ctx, h.ContainerID, client.ContainerPauseOptions{}); err != nil {
		if cerrdefs.IsNotFound(err) {
			return ErrNotFound
		}
		return fmt.Errorf("pause %s: %w", h.ContainerID, err)
	}
	return nil
}

// ConnectProxy attaches the proxy container to the worker's network,
// unless it is attached already or no proxy is configured.
func (d *Docker) ConnectProxy(ctx context.Context, h Handle) error {
	if d.cfg.ProxyContainer == "" || h.Network == "" {
		return nil
	}
	res, err := d.c.NetworkInspect(ctx, h.Network, client.NetworkInspectOptions{})
	if cerrdefs.IsNotFound(err) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("inspect network %s: %w", h.Network, err)
	}
	for _, ep := range res.Network.Containers {
		if ep.Name == d.cfg.ProxyContainer {
			return nil
		}
	}
	if _, err := d.c.NetworkConnect(ctx, h.Network, client.NetworkConnectOptions{
		Container:      d.cfg.ProxyContainer,
		EndpointConfig: &network.EndpointSettings{Aliases: []string{ProxyAlias}},
	}); err != nil {
		return fmt.Errorf("connect proxy %s to %s: %w", d.cfg.ProxyContainer, h.Network, err)
	}
	return nil
}

// Remove force-removes the container, detaches the proxy from the
// network, and removes the network.
func (d *Docker) Remove(ctx context.Context, h Handle) error {
	if h.ContainerID != "" {
		if _, err := d.c.ContainerRemove(ctx, h.ContainerID, client.ContainerRemoveOptions{Force: true}); err != nil && !cerrdefs.IsNotFound(err) {
			return fmt.Errorf("remove container %s: %w", h.ContainerID, err)
		}
	}
	if h.Network != "" && d.cfg.ProxyContainer != "" {
		// Docker refuses to remove a network with endpoints; a proxy that
		// is gone or was never attached is fine.
		_, err := d.c.NetworkDisconnect(ctx, h.Network, client.NetworkDisconnectOptions{Container: d.cfg.ProxyContainer, Force: true})
		if err != nil && !cerrdefs.IsNotFound(err) && !strings.Contains(err.Error(), "is not connected") {
			return fmt.Errorf("disconnect proxy from %s: %w", h.Network, err)
		}
	}
	if h.Network != "" {
		if _, err := d.c.NetworkRemove(ctx, h.Network, client.NetworkRemoveOptions{}); err != nil && !cerrdefs.IsNotFound(err) {
			return fmt.Errorf("remove network %s: %w", h.Network, err)
		}
	}
	return nil
}

// Wait blocks until the container is no longer running.
func (d *Docker) Wait(ctx context.Context, h Handle) (int, error) {
	res := d.c.ContainerWait(ctx, h.ContainerID, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	select {
	case r := <-res.Result:
		if r.Error != nil {
			return 0, fmt.Errorf("wait %s: %s", h.ContainerID, r.Error.Message)
		}
		return int(r.StatusCode), nil
	case err := <-res.Error:
		if cerrdefs.IsNotFound(err) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("wait %s: %w", h.ContainerID, err)
	}
}

// Status reports whether the container exists and is running.
func (d *Docker) Status(ctx context.Context, h Handle) (Status, error) {
	res, err := d.c.ContainerInspect(ctx, h.ContainerID, client.ContainerInspectOptions{})
	if cerrdefs.IsNotFound(err) {
		return Status{}, nil
	}
	if err != nil {
		return Status{}, fmt.Errorf("inspect %s: %w", h.ContainerID, err)
	}
	st := res.Container.State
	if st == nil {
		return Status{Exists: true}, nil
	}
	return Status{Exists: true, Running: st.Running, Paused: st.Paused, ExitCode: st.ExitCode}, nil
}
