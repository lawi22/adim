//go:build integration

package stack

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

func dockerClient(t *testing.T) *client.Client {
	t.Helper()
	c, err := client.New(client.FromEnv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// runIn runs cmd in a throwaway alpine container with volume at /v and
// returns its output.
func runIn(t *testing.T, c *client.Client, volume, user string, cmd ...string) string {
	t.Helper()
	ctx := context.Background()
	res, err := c.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config:     &container.Config{Image: "alpine:3.22", Cmd: cmd, User: user},
		HostConfig: &container.HostConfig{Mounts: []mount.Mount{{Type: mount.TypeVolume, Source: volume, Target: "/v"}}, NetworkMode: "none"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = c.ContainerRemove(ctx, res.ID, client.ContainerRemoveOptions{Force: true}) }()
	if _, err := c.ContainerStart(ctx, res.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatal(err)
	}
	wait := c.ContainerWait(ctx, res.ID, client.ContainerWaitOptions{})
	select {
	case err := <-wait.Error:
		t.Fatal(err)
	case <-wait.Result:
	}
	logs, err := c.ContainerLogs(ctx, res.ID, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logs.Close() }()
	var out bytes.Buffer
	if _, err := stdcopy.StdCopy(&out, &out, logs); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out.String())
}

// TestFillVolume: files land with the owner and mode asked for, so the
// key is readable by the proxy's user and no other.
func TestFillVolume(t *testing.T) {
	c := dockerClient(t)
	ctx := context.Background()
	const vol = "adim-itest-fill"
	if _, err := c.VolumeCreate(ctx, client.VolumeCreateOptions{Name: vol}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = c.VolumeRemove(context.Background(), vol, client.VolumeRemoveOptions{Force: true}) })
	s := &Stack{C: c}
	if err := s.fillVolume(ctx, vol, "adim/proxy:dev", []file{{APIKeyFile, []byte("not-a-key\n"), ProxyUID, 0o400}}); err != nil {
		t.Fatal(err)
	}
	if got := runIn(t, c, vol, "", "stat", "-c", "%u %a", "/v/"+APIKeyFile); got != "65532 400" {
		t.Errorf("owner and mode = %q, want 65532 400", got)
	}
	if got := runIn(t, c, vol, "65532", "cat", "/v/"+APIKeyFile); got != "not-a-key" {
		t.Errorf("the proxy's user reads %q", got)
	}
	if got := runIn(t, c, vol, "70000", "sh", "-c", "cat /v/"+APIKeyFile+" || echo denied"); !strings.Contains(got, "denied") {
		t.Errorf("another uid reads the key: %q", got)
	}
}

func ids(t *testing.T, c *client.Client) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, name := range []string{BrokerName, ProxyName} {
		res, err := c.ContainerInspect(context.Background(), name, client.ContainerInspectOptions{})
		if err != nil {
			t.Fatalf("inspect %s: %v", name, err)
		}
		if !res.Container.State.Running {
			t.Errorf("%s is %s", name, res.Container.State.Status)
		}
		out[name] = res.Container.ID
	}
	return out
}

// TestUpDown runs the demo stack (its own volumes) from local images:
// up creates it hardened, a second up changes nothing, a changed secret
// recreates adimd only, the real stack refuses to start beside it, and
// down removes the containers but keeps the volumes.
func TestUpDown(t *testing.T) {
	c := dockerClient(t)
	ctx := context.Background()
	s := &Stack{C: c}
	if items, err := s.list(ctx, ""); err != nil || len(items) > 0 {
		t.Skipf("an adim stack exists on this engine; not touching it (%d, %v)", len(items), err)
	}
	v := VolumesFor(Demo)
	t.Cleanup(func() {
		ctx := context.Background()
		_ = s.Down(ctx, nil, true)
		for _, name := range []string{v.State, v.ProxySock, v.BrokerConfig} {
			_, _ = c.VolumeRemove(ctx, name, client.VolumeRemoveOptions{Force: true})
		}
	})
	o := Options{Mode: Demo, Images: Local(), DockerSocket: "/var/run/docker.sock", Scripted: "toy-fix"}
	sec := Secrets{TokenHash: []byte(strings.Repeat("ab", 32) + "\n")}
	if err := s.Up(ctx, o, sec, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second) // let a crash show
	first := ids(t, c)

	p, err := c.ContainerInspect(ctx, ProxyName, client.ContainerInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	hc := p.Container.HostConfig
	if !hc.ReadonlyRootfs || len(hc.CapDrop) != 1 || hc.CapDrop[0] != "ALL" || len(hc.SecurityOpt) == 0 {
		t.Errorf("the proxy is not hardened: %+v", hc)
	}
	for _, m := range p.Container.Mounts {
		if strings.Contains(m.Source, "docker.sock") || m.Name == v.State {
			t.Errorf("invariant 1/3: the proxy mounts %+v", m)
		}
	}

	if err := s.Up(ctx, o, sec, func(context.Context) (bool, error) {
		t.Error("busy asked although nothing changes")
		return false, nil
	}); err != nil {
		t.Fatal(err)
	}
	if again := ids(t, c); again[BrokerName] != first[BrokerName] || again[ProxyName] != first[ProxyName] {
		t.Error("an unchanged up recreated containers")
	}

	if err := s.Up(ctx, o, Secrets{TokenHash: []byte(strings.Repeat("cd", 32) + "\n")}, func(context.Context) (bool, error) { return true, nil }); err == nil {
		t.Error("up recreated adimd while busy")
	}
	sec.TokenHash = []byte(strings.Repeat("cd", 32) + "\n")
	if err := s.Up(ctx, o, sec, func(context.Context) (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	if after := ids(t, c); after[BrokerName] == first[BrokerName] || after[ProxyName] != first[ProxyName] {
		t.Errorf("a new token hash should recreate adimd only: %v -> %v", first, after)
	}

	// A rebuilt image under an unchanged ref recreates its container.
	const rebuilt = "adim/proxy-itest:dev"
	t.Cleanup(func() {
		_, _ = c.ImageRemove(context.Background(), rebuilt, client.ImageRemoveOptions{Force: true})
	})
	if _, err := c.ImageTag(ctx, client.ImageTagOptions{Source: o.Images.Proxy, Target: rebuilt}); err != nil {
		t.Fatal(err)
	}
	o.Images.Proxy = rebuilt
	if err := s.Up(ctx, o, sec, func(context.Context) (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	before := ids(t, c)
	base, err := c.ContainerCreate(ctx, client.ContainerCreateOptions{Config: &container.Config{Image: rebuilt}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.ContainerCommit(ctx, base.ID, client.ContainerCommitOptions{Reference: rebuilt, Changes: []string{"LABEL adim.itest=rebuilt"}})
	_, _ = c.ContainerRemove(ctx, base.ID, client.ContainerRemoveOptions{Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Up(ctx, o, sec, func(context.Context) (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	if after := ids(t, c); after[ProxyName] == before[ProxyName] || after[BrokerName] != before[BrokerName] {
		t.Errorf("a rebuilt proxy image should recreate the proxy only: %v -> %v", before, after)
	}

	real := Options{Mode: Real, Images: Local(), DockerSocket: "/var/run/docker.sock", Scripted: "toy-fix"}
	if err := s.Up(ctx, real, sec, nil); err == nil || !strings.Contains(err.Error(), "demo stack is running") {
		t.Errorf("real up beside the demo: %v", err)
	}

	if err := s.Down(ctx, func(context.Context) (bool, error) { return true, nil }, false); err == nil {
		t.Error("down while busy, without force, succeeded")
	}
	if err := s.Down(ctx, nil, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{BrokerName, ProxyName} {
		if _, err := c.ContainerInspect(ctx, name, client.ContainerInspectOptions{}); !cerrdefs.IsNotFound(err) {
			t.Errorf("%s still exists after down: %v", name, err)
		}
	}
	if _, err := c.VolumeInspect(ctx, v.State, client.VolumeInspectOptions{}); err != nil {
		t.Errorf("down removed the state volume: %v", err)
	}
}

// TestResetDemo: resetting the demo removes the earlier demo's agents,
// their networks and its volumes, and leaves another stack's agents
// alone.
func TestResetDemo(t *testing.T) {
	c := dockerClient(t)
	ctx := context.Background()
	s := &Stack{C: c}
	if items, err := s.list(ctx, ""); err != nil || len(items) > 0 {
		t.Skipf("an adim stack exists on this engine; not touching it (%d, %v)", len(items), err)
	}
	const other = "adim-itest-other-state"
	demo := VolumesFor(Demo).State
	for _, v := range []string{demo, other} {
		if _, err := c.VolumeCreate(ctx, client.VolumeCreateOptions{Name: v}); err != nil {
			t.Fatal(err)
		}
	}
	agent := func(name, volume string) string {
		if _, err := c.NetworkCreate(ctx, name, client.NetworkCreateOptions{Driver: "bridge", Internal: true}); err != nil {
			t.Fatal(err)
		}
		res, err := c.ContainerCreate(ctx, client.ContainerCreateOptions{
			Name: name,
			Config: &container.Config{Image: "alpine:3.22", Cmd: []string{"sleep", "60"}, Labels: map[string]string{
				"adim.managed": "true", "adim.worker": "coder-1", "adim.engagement": "eng-0001",
			}},
			HostConfig: &container.HostConfig{
				Mounts:      []mount.Mount{{Type: mount.TypeVolume, Source: volume, Target: "/v"}},
				NetworkMode: container.NetworkMode(name),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.ID
	}
	demoAgent := agent("adim-itest-demo-coder", demo)
	otherAgent := agent("adim-itest-other-coder", other)
	t.Cleanup(func() {
		ctx := context.Background()
		for _, id := range []string{demoAgent, otherAgent} {
			_, _ = c.ContainerRemove(ctx, id, client.ContainerRemoveOptions{Force: true})
		}
		for _, n := range []string{"adim-itest-demo-coder", "adim-itest-other-coder"} {
			_, _ = c.NetworkRemove(ctx, n, client.NetworkRemoveOptions{})
		}
		for _, v := range []string{demo, other} {
			_, _ = c.VolumeRemove(ctx, v, client.VolumeRemoveOptions{Force: true})
		}
	})

	if err := s.resetDemo(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ContainerInspect(ctx, demoAgent, client.ContainerInspectOptions{}); !cerrdefs.IsNotFound(err) {
		t.Errorf("the demo's agent survived: %v", err)
	}
	if _, err := c.NetworkInspect(ctx, "adim-itest-demo-coder", client.NetworkInspectOptions{}); !cerrdefs.IsNotFound(err) {
		t.Errorf("the demo agent's network survived: %v", err)
	}
	if _, err := c.VolumeInspect(ctx, demo, client.VolumeInspectOptions{}); !cerrdefs.IsNotFound(err) {
		t.Errorf("the demo state volume survived: %v", err)
	}
	if _, err := c.ContainerInspect(ctx, otherAgent, client.ContainerInspectOptions{}); err != nil {
		t.Errorf("another stack's agent was removed: %v", err)
	}
	if _, err := c.VolumeInspect(ctx, other, client.VolumeInspectOptions{}); err != nil {
		t.Errorf("another stack's volume was removed: %v", err)
	}
}
