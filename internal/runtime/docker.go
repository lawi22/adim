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
	c            *client.Client
	stateVolume  string
	volumePrefix string
}

// NewDocker connects to Docker using the standard environment
// (DOCKER_HOST, or the default socket). stateVolume is the named volume
// holding the broker's state, from which worker mounts are subpaths.
// volumePrefix is where the broker's state dir sits inside that volume:
// empty when the volume is mounted as the state dir itself, as in adimd.
func NewDocker(stateVolume, volumePrefix string) (*Docker, error) {
	if stateVolume == "" {
		return nil, errors.New("docker runtime: no state volume")
	}
	if volumePrefix != "" && (path.Clean(volumePrefix) != volumePrefix || path.IsAbs(volumePrefix) || strings.HasPrefix(volumePrefix, "..")) {
		return nil, fmt.Errorf("docker runtime: volume prefix %q is not a clean relative path", volumePrefix)
	}
	c, err := client.New(client.FromEnv) // negotiates the API version by default
	if err != nil {
		return nil, fmt.Errorf("docker client: %w", err)
	}
	return &Docker{c: c, stateVolume: stateVolume, volumePrefix: volumePrefix}, nil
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
	cfg, hostCfg := containerConfig(&s), HostConfig(&s, d.stateVolume, d.volumePrefix)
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
		Tmpfs:          map[string]string{"/tmp": "rw,nosuid,nodev,size=" + strconv.FormatInt(s.Limits.TmpfsBytes, 10)},
		IpcMode:        container.IPCModePrivate,
		Mounts:         mounts,
		LogConfig:      container.LogConfig{Type: "json-file", Config: map[string]string{"max-size": "10m", "max-file": "2"}},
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

// Remove force-removes the container, then its network.
func (d *Docker) Remove(ctx context.Context, h Handle) error {
	if h.ContainerID != "" {
		if _, err := d.c.ContainerRemove(ctx, h.ContainerID, client.ContainerRemoveOptions{Force: true}); err != nil && !cerrdefs.IsNotFound(err) {
			return fmt.Errorf("remove container %s: %w", h.ContainerID, err)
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
