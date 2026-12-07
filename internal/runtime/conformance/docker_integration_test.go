//go:build integration

package conformance

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/lawi22/adim/internal/runtime"
)

// proxyName is a stand-in model proxy: something listening where agents
// reach the proxy, attached to their networks by the runtime.
const proxyName = "adim-conformance-proxy"

// TestDocker holds the Docker backend to the conformance suite
// (invariant 12). Run it with `make integration`.
func TestDocker(t *testing.T) {
	root, volume := os.Getenv("ADIM_ITEST_STATE"), os.Getenv("ADIM_ITEST_VOLUME")
	probe := os.Getenv("ADIM_ITEST_PROBE")
	if root == "" || volume == "" || probe == "" {
		t.Fatal("run integration tests with `make integration`")
	}
	ctx := context.Background()
	dir := filepath.Join(root, fmt.Sprintf("conformance-%d", time.Now().UnixNano()))
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: as the broker's state dir.
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	prefix, err := filepath.Rel(root, dir)
	if err != nil {
		t.Fatal(err)
	}
	d, err := runtime.NewDocker(runtime.DockerConfig{StateVolume: volume, VolumePrefix: prefix, ProxyContainer: proxyName})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	c := d.Client()

	_, _ = c.ContainerRemove(ctx, proxyName, client.ContainerRemoveOptions{Force: true})
	res, err := c.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name:   proxyName,
		Config: &container.Config{Image: "alpine:3.22", Cmd: []string{"nc", "-lk", "-p", "8080"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = c.ContainerRemove(context.Background(), res.ID, client.ContainerRemoveOptions{Force: true})
	})
	if _, err := c.ContainerStart(ctx, res.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatal(err)
	}

	Run(t, Harness{
		Runtime:   d,
		StateDir:  dir,
		Image:     "alpine:3.22",
		Probe:     probe,
		ProxyAddr: runtime.ProxyAlias + ":8080",
		Chown:     true,
		Addr: func(ctx context.Context, h runtime.Handle) (string, error) {
			res, err := c.ContainerInspect(ctx, h.ContainerID, client.ContainerInspectOptions{})
			if err != nil {
				return "", err
			}
			ep, ok := res.Container.NetworkSettings.Networks[h.Network]
			if !ok || !ep.IPAddress.IsValid() {
				return "", fmt.Errorf("container %s has no address on %s", h.ContainerID, h.Network)
			}
			return ep.IPAddress.String(), nil
		},
	})
}
