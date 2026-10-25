//go:build integration

package engagement

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/runtime"
)

// examples returns the repo's examples dir, which `make integration`
// mounts read-only.
func examples(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("ADIM_ITEST_EXAMPLES")
	if dir == "" {
		t.Fatal("run integration tests with `make integration`")
	}
	return dir
}

// repoFrom turns a directory into a one-commit git repo named name under
// root, as the PO would with `make demo-repo`.
func repoFrom(t *testing.T, root, name, src string) {
	t.Helper()
	dst := filepath.Join(root, name)
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"commit", "-q", "-m", "toy repo with a seeded bug"}} {
		cmd := exec.Command("git", append([]string{"-C", dst}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

// goTest runs `go test ./...` on dir, a directory in the test's state
// dir, in a fresh offline container from the agent image.
func (de *dockerEnv) goTest(t *testing.T, dir string) (int, string) {
	t.Helper()
	ctx := context.Background()
	c := de.docker.Client()
	rel, err := filepath.Rel(de.state, dir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{
			Image: "adim/agent-go:dev", Entrypoint: []string{"go"}, Cmd: []string{"test", "./..."},
			WorkingDir: "/check", User: "65534:65534", Env: []string{"HOME=/tmp"},
		},
		HostConfig: &container.HostConfig{
			NetworkMode:    "none",
			CapDrop:        []string{"ALL"},
			ReadonlyRootfs: true,
			Tmpfs:          map[string]string{"/tmp": "rw,exec,nosuid,nodev,size=536870912"},
			Mounts: []mount.Mount{{
				Type: mount.TypeVolume, Source: de.volume, Target: "/check", ReadOnly: true,
				VolumeOptions: &mount.VolumeOptions{NoCopy: true, Subpath: filepath.Join(de.prefix, rel)},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = c.ContainerRemove(ctx, res.ID, client.ContainerRemoveOptions{Force: true}) }()
	if _, err := c.ContainerStart(ctx, res.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatal(err)
	}
	code, err := de.docker.Wait(ctx, runtime.Handle{ContainerID: res.ID})
	if err != nil {
		t.Fatal(err)
	}
	return code, de.logs(t, res.ID)
}

// TestCoderFixesToyRepo is M5's done-when, with the scripted model: the
// real agent image, provisioned from examples/manifests/coder-1.yaml,
// fixes the seeded bug in examples/toy-repo inside its sandbox. A check
// the coder never saw then passes on its workspace, in a fresh offline
// container.
func TestCoderFixesToyRepo(t *testing.T) {
	ex := examples(t)
	script, err := os.ReadFile(filepath.Join(ex, "scripts/toy-fix/coder-1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	de := newDockerEnvWith(t, envOptions{scripts: map[string]string{"coder-1.jsonl": strings.TrimSpace(string(script))}})
	repoFrom(t, de.cfg.Repos.Root, "toy-repo", filepath.Join(ex, "toy-repo"))
	ctx := context.Background()

	en, err := de.svc.Create(ctx, "toy-repo", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	id := en.ID
	if _, err := de.svc.SetBrief(ctx, id, "Users lose the last page of results when the count is not a multiple of the page size."); err != nil {
		t.Fatal(err)
	}
	m, err := os.ReadFile(filepath.Join(ex, "manifests/coder-1.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m = []byte(strings.Replace(string(m), "engagement: eng-0001", "engagement: "+id, 1))
	if en, err = de.svc.Propose(ctx, id, audit.ActorPO, [][]byte{m}, "one coder"); err != nil {
		t.Fatal(err)
	}
	if en, err = de.svc.Approve(ctx, id, en.Proposal.Hash); err != nil {
		t.Fatal(err)
	}
	w := en.Workers["coder-1"]
	waitUntil(t, "the coder to finish", 3*time.Minute, func() bool { return de.worker(t, id).ExitCode != nil })
	logs := de.logs(t, w.Handle.ContainerID)
	if code := *de.worker(t, id).ExitCode; code != 0 || !strings.Contains(logs, `"status":"finished"`) {
		t.Fatalf("agent exited %d:\n%s", code, logs)
	}
	waitFor(t, "in_review", func() bool { return de.stateOf(t, id) == InReview })

	// Every call went through the proxy and is on record; the sandbox's
	// refusal is too.
	if calls := de.entries(t, id, "model.call"); len(calls) != 9 {
		t.Errorf("model.call entries = %d, want 9", len(calls))
	}
	var denied []map[string]any
	for _, d := range de.entries(t, id, "access.denied") {
		if d["reported_by"] == "agent" {
			denied = append(denied, d)
		}
	}
	if len(denied) != 1 || denied[0]["tool"] != "write_file" || denied[0]["resource"] != "/baseline/pager/pager.go" {
		t.Errorf("agent access.denied = %v", denied)
	}

	sb := filepath.Join(de.state, "sandboxes", id)
	orig, _ := os.ReadFile(filepath.Join(ex, "toy-repo/pager/pager.go"))
	if got, _ := os.ReadFile(filepath.Join(sb, "baseline/pager/pager.go")); string(got) != string(orig) {
		t.Error("baseline changed")
	}
	ws := filepath.Join(sb, "workers/coder-1/workspace")
	if fi, err := os.Stat(filepath.Join(ws, "pager/pager_regression_test.go")); err != nil {
		t.Errorf("no regression test: %v", err)
	} else if uid, ok := fileOwner(fi); ok && uid != w.UID {
		t.Errorf("regression test owned by %d, want the worker's uid %d", uid, w.UID)
	}

	// The hidden check fails on the baseline and passes on the workspace.
	check, err := os.ReadFile(filepath.Join(ex, "testdata/toy-check/pager_check_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, src string
		pass      bool
	}{{"baseline", filepath.Join(sb, "baseline"), false}, {"workspace", ws, true}} {
		dir := filepath.Join(de.state, "check", tt.name)
		if err := os.CopyFS(dir, os.DirFS(tt.src)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "pager/pager_check_test.go"), check, 0o644); err != nil {
			t.Fatal(err)
		}
		code, out := de.goTest(t, dir)
		if (code == 0) != tt.pass {
			t.Errorf("hidden check on the %s: exit %d, want pass=%v\n%s", tt.name, code, tt.pass, out)
		}
	}
	if _, err := de.svc.Close(ctx, id); err != nil {
		t.Fatal(err)
	}
}
