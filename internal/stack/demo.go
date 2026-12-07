package stack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"github.com/lawi22/adim/internal/runtime"
)

// DemoRepoName is the name the demo's toy repo is connected under.
const DemoRepoName = "toy-repo"

// toyRepoInImage is where the broker image keeps examples/toy-repo.
const toyRepoInImage = "/usr/share/adim/toy-repo"

// Demo starts the scripted demo from nothing: it removes any earlier
// demo (its containers, its agents and its volumes, never the real
// stack's), commits the toy repo into repoDir, an empty host folder, as
// uid:gid, and brings the demo stack up with it connected.
func (s *Stack) Demo(ctx context.Context, o Options, sec Secrets, repoDir string, uid, gid int) error {
	if o.Mode != Demo {
		return errors.New("demo: options are not for the demo stack")
	}
	if !filepath.IsAbs(repoDir) {
		return fmt.Errorf("demo: repo dir %q is not absolute", repoDir)
	}
	o.Repos = []Repo{{Name: DemoRepoName, Path: repoDir}}
	if err := o.Validate(); err != nil {
		return err
	}
	if err := s.resetDemo(ctx); err != nil {
		return err
	}
	if _, err := s.ensureImages(ctx, o.Images); err != nil {
		return err
	}
	s.say("committing the toy repo in %s", repoDir)
	if err := s.toyRepo(ctx, o.Images.Broker, repoDir, uid, gid); err != nil {
		return err
	}
	return s.Up(ctx, o, sec, nil)
}

// resetDemo removes an earlier demo. It refuses while the real stack
// runs: the demo would reuse its container names.
func (s *Stack) resetDemo(ctx context.Context) error {
	items, err := s.list(ctx, Real)
	if err != nil {
		return err
	}
	if len(items) > 0 {
		return errors.New("the real stack is running; run `adim down` first (your state is kept)")
	}
	v := VolumesFor(Demo)
	items, err = s.list(ctx, Demo)
	if err != nil {
		return err
	}
	// Agents and checks of the earlier demo: they mount its state volume.
	res, err := s.C.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: make(client.Filters).
		Add("label", runtime.LabelManaged+"=true").Add("volume", v.State)})
	if err != nil {
		return fmt.Errorf("list demo agents: %w", err)
	}
	items = append(items, res.Items...)
	if len(items) > 0 {
		s.say("removing the earlier demo")
	}
	for _, it := range items {
		if _, err := s.C.ContainerRemove(ctx, it.ID, client.ContainerRemoveOptions{Force: true}); err != nil && !cerrdefs.IsNotFound(err) {
			return fmt.Errorf("remove %s: %w", nameOf(it), err)
		}
		// A worker's network carries its container's name.
		if it.Labels[runtime.LabelWorker] != "" {
			if _, err := s.C.NetworkRemove(ctx, nameOf(it), client.NetworkRemoveOptions{}); err != nil && !cerrdefs.IsNotFound(err) {
				return fmt.Errorf("remove network %s: %w", nameOf(it), err)
			}
		}
	}
	for _, name := range []string{v.State, v.ProxySock, v.BrokerConfig} {
		if _, err := s.C.VolumeRemove(ctx, name, client.VolumeRemoveOptions{}); err != nil && !cerrdefs.IsNotFound(err) {
			return fmt.Errorf("remove volume %s: %w", name, err)
		}
	}
	return nil
}

// toyRepo copies the toy repo out of the broker image into dir and
// commits it there, with the image's git: the PO's machine needs none.
func (s *Stack) toyRepo(ctx context.Context, image, dir string, uid, gid int) error {
	const script = `set -e
cp -R ` + toyRepoInImage + `/. /out/
cd /out
git init -q -b main
git add .
git -c user.name=adim -c user.email=adim@example.com commit -q -m "toy repo with a seeded bug"`
	res, err := s.C.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image:      image,
			Entrypoint: []string{"sh", "-c", script},
			User:       strconv.Itoa(uid) + ":" + strconv.Itoa(gid),
			Env:        []string{"HOME=/tmp"},
			Labels:     map[string]string{"adim.demo-repo": "true"},
		},
		HostConfig: &container.HostConfig{
			Mounts:      []mount.Mount{{Type: mount.TypeBind, Source: dir, Target: "/out"}},
			NetworkMode: "none",
		},
	})
	if err != nil {
		return fmt.Errorf("toy repo: %w", err)
	}
	defer func() {
		_, _ = s.C.ContainerRemove(context.WithoutCancel(ctx), res.ID, client.ContainerRemoveOptions{Force: true})
	}()
	if _, err := s.C.ContainerStart(ctx, res.ID, client.ContainerStartOptions{}); err != nil {
		return fmt.Errorf("toy repo: %w", err)
	}
	wait := s.C.ContainerWait(ctx, res.ID, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	var code int64
	select {
	case err := <-wait.Error:
		return fmt.Errorf("toy repo: %w", err)
	case r := <-wait.Result:
		code = r.StatusCode
	}
	if code == 0 {
		return nil
	}
	var out bytes.Buffer
	if logs, err := s.C.ContainerLogs(ctx, res.ID, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true}); err == nil {
		_, _ = stdcopy.StdCopy(&out, &out, logs)
		_ = logs.Close()
	}
	return fmt.Errorf("toy repo: git exited %d: %s", code, bytes.TrimSpace(out.Bytes()))
}
