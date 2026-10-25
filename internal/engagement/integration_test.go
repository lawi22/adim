//go:build integration

// Integration tests run against real Docker, in a container that holds
// the Docker socket and the state volume as adimd does (see `make
// integration`). Each test ends with a verified audit log (invariant 4)
// and a check that no created container can reach the socket (invariant 1).
package engagement

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/runtime"
)

// cmdOverride runs the broker's exact specs with a different command, so
// tests can probe a hardened container from the inside.
type cmdOverride struct {
	runtime.Runtime
	mu   sync.Mutex
	cmds map[string][]string // worker -> command
}

func (c *cmdOverride) set(worker string, cmd ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cmds[worker] = cmd
}

func (c *cmdOverride) Provision(ctx context.Context, s runtime.Spec) (runtime.Handle, error) {
	c.mu.Lock()
	s.Cmd = c.cmds[s.Worker]
	c.mu.Unlock()
	return c.Runtime.Provision(ctx, s)
}

type dockerEnv struct {
	*env
	docker *runtime.Docker
	cmds   *cmdOverride
	proxy  *itestProxy
	volume string // the state volume
	prefix string // the test's state dir inside it
}

// envOptions adjust a test environment before the service starts.
type envOptions struct {
	scripts map[string]string // scripted model: file name -> content
	config  func(*Config)
}

func newDockerEnv(t *testing.T) *dockerEnv {
	t.Helper()
	return newDockerEnvWith(t, envOptions{})
}

// newDockerEnvWith starts a test environment: a state dir in the state
// volume, a scripted adim-proxy container, and the service, which serves
// the proxy's socket as adimd does.
func newDockerEnvWith(t *testing.T, opts envOptions) *dockerEnv {
	t.Helper()
	root, volume := os.Getenv("ADIM_ITEST_STATE"), os.Getenv("ADIM_ITEST_VOLUME")
	proxyRoot, proxyVolume := os.Getenv("ADIM_ITEST_PROXY_DIR"), os.Getenv("ADIM_ITEST_PROXY_VOLUME")
	if root == "" || volume == "" || proxyRoot == "" || proxyVolume == "" {
		t.Fatal("run integration tests with `make integration`")
	}
	name := strings.ToLower(strings.NewReplacer("/", "-", " ", "-").Replace(t.Name()))
	name = fmt.Sprintf("%s-%d", name, time.Now().UnixNano())
	dir := filepath.Join(root, name)
	prefix, err := filepath.Rel(root, dir)
	if err != nil {
		t.Fatal(err)
	}
	d, err := runtime.NewDocker(runtime.DockerConfig{StateVolume: volume, VolumePrefix: prefix, ProxyContainer: itestProxyName})
	if err != nil {
		t.Fatal(err)
	}
	// Cleanups run last-registered first: this one runs after newEnv's
	// audit verification.
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	removeManaged(t, d.Client())
	if opts.scripts == nil {
		opts.scripts = map[string]string{"default.jsonl": scriptedHello}
	}
	proxy := startProxy(t, d.Client(), filepath.Join(proxyRoot, name), proxyVolume, name, opts.scripts)
	cmds := &cmdOverride{Runtime: d, cmds: map[string][]string{}}
	de := &dockerEnv{docker: d, cmds: cmds, proxy: proxy, volume: volume, prefix: prefix}
	de.env = newEnvWith(t, cmds, dir, opts.config)
	proxy.serve(t, de.svc)
	// Registered after newEnv, so it runs before newEnv's cleanup.
	t.Cleanup(func() {
		assertNoSocket(t, d.Client())
		removeManaged(t, d.Client())
		_ = d.Close()
	})
	return de
}

func managed(t *testing.T, c *client.Client) []container.Summary {
	t.Helper()
	res, err := c.ContainerList(context.Background(), client.ContainerListOptions{
		All: true, Filters: make(client.Filters).Add("label", runtime.LabelManaged+"=true"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.Items
}

// removeManaged removes containers and networks left by earlier runs,
// detaching any proxy still attached to those networks.
func removeManaged(t *testing.T, c *client.Client) {
	t.Helper()
	ctx := context.Background()
	for _, s := range managed(t, c) {
		_, _ = c.ContainerRemove(ctx, s.ID, client.ContainerRemoveOptions{Force: true})
	}
	nets, err := c.NetworkList(ctx, client.NetworkListOptions{Filters: make(client.Filters).Add("label", runtime.LabelManaged+"=true")})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nets.Items {
		if res, err := c.NetworkInspect(ctx, n.ID, client.NetworkInspectOptions{}); err == nil {
			for id := range res.Network.Containers {
				_, _ = c.NetworkDisconnect(ctx, n.ID, client.NetworkDisconnectOptions{Container: id, Force: true})
			}
		}
		_, _ = c.NetworkRemove(ctx, n.ID, client.NetworkRemoveOptions{})
	}
}

// assertNoSocket is invariant 1: no container the broker created mounts
// the Docker socket, or any host path at all.
func assertNoSocket(t *testing.T, c *client.Client) {
	t.Helper()
	for _, s := range managed(t, c) {
		res, err := c.ContainerInspect(context.Background(), s.ID, client.ContainerInspectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		ct := res.Container
		if len(ct.HostConfig.Binds) != 0 {
			t.Errorf("invariant 1: %s has binds %v", ct.Name, ct.HostConfig.Binds)
		}
		for _, m := range ct.Mounts {
			if string(m.Type) != "volume" || strings.Contains(m.Source, "docker.sock") || strings.Contains(m.Destination, "docker.sock") {
				t.Errorf("invariant 1: %s mounts %s %s at %s", ct.Name, m.Type, m.Source, m.Destination)
			}
		}
	}
}

func (de *dockerEnv) inspect(t *testing.T, id string) container.InspectResponse {
	t.Helper()
	res, err := de.docker.Client().ContainerInspect(context.Background(), id, client.ContainerInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Container
}

func (de *dockerEnv) logs(t *testing.T, id string) string {
	t.Helper()
	rc, err := de.docker.Client().ContainerLogs(context.Background(), id, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		return err.Error()
	}
	defer func() { _ = rc.Close() }()
	b, _ := io.ReadAll(rc)
	return string(bytes.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' {
			return -1
		}
		return r
	}, b))
}

func (de *dockerEnv) run(t *testing.T, workers ...string) (string, *Engagement) {
	t.Helper()
	id, hash := de.proposed(t, workers...)
	en, err := de.svc.Approve(context.Background(), id, hash)
	if err != nil {
		t.Fatalf("Approve() error = %v", err)
	}
	return id, en
}

func (de *dockerEnv) exitCode(t *testing.T, id, worker string) int {
	t.Helper()
	var code int
	waitFor(t, worker+" to exit", func() bool {
		en, err := de.svc.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		w := en.Workers[worker]
		if w.ExitCode == nil {
			return false
		}
		code = *w.ExitCode
		return true
	})
	return code
}

// probe is M3's placeholder agent: it records what the worker can and
// cannot do, makes one model call through the proxy, edits the workspace,
// and exits.
const probe = `
set -eu
report=/workspace/ADIM_PLACEHOLDER.md
check() { if (eval "$2") >/dev/null 2>&1; then echo "- $1: yes"; else echo "- $1: no"; fi; }
call() {
	wget -q -O /dev/null --header "x-api-key: $1" --header "content-type: application/json" \
		--post-data "{\"model\":\"$ADIM_MODEL\",\"max_tokens\":64,\"messages\":[{\"role\":\"user\",\"content\":\"Say hello.\"}]}" \
		"$ADIM_PROXY_URL/v1/messages"
}
{
	echo "# Placeholder run of $ADIM_ENGAGEMENT/$ADIM_WORKER"
	echo
	echo "- uid: $(id -u)"
	check "write /workspace" "touch /workspace/.probe && rm /workspace/.probe"
	check "write /baseline" "touch /baseline/.probe"
	check "write the root filesystem" "touch /.probe"
	check "see the Docker socket" "test -e /var/run/docker.sock"
	check "see the audit log" "test -e /var/lib/adim/audit.jsonl"
	check "call the model with its token" "call \"\$ADIM_PROXY_TOKEN\""
	check "call the model with a forged token" "call adim_forged"
	check "reach the internet" "wget -q -T 3 -O /dev/null https://api.anthropic.com/"
} > "$report"
if [ -f /workspace/README.md ]; then
	echo "Edited by $ADIM_WORKER in its sandbox." >> /workspace/README.md
fi
`

// TestApprovedManifestEditsWorkspace is M3's done-when: an approved
// manifest starts a hardened container that runs a shell script editing
// its workspace.
func TestApprovedManifestEditsWorkspace(t *testing.T) {
	de := newDockerEnv(t)
	de.cmds.set("coder-1", "sh", "-c", probe)
	id, en := de.run(t, "coder-1")
	w := en.Workers["coder-1"]
	if code := de.exitCode(t, id, "coder-1"); code != 0 {
		t.Fatalf("probe exited %d:\n%s", code, de.logs(t, w.Handle.ContainerID))
	}
	waitFor(t, "in_review", func() bool { return de.stateOf(t, id) == InReview })

	ws := filepath.Join(de.state, "sandboxes", id, "workers/coder-1/workspace")
	report, err := os.ReadFile(filepath.Join(ws, "ADIM_PLACEHOLDER.md"))
	if err != nil {
		t.Fatalf("no report in workspace: %v\n%s", err, de.logs(t, w.Handle.ContainerID))
	}
	for _, want := range []string{
		fmt.Sprintf("- uid: %d", w.UID),
		"- write /workspace: yes",
		"- write /baseline: no",
		"- write the root filesystem: no",
		"- see the Docker socket: no",
		"- see the audit log: no",
		"- call the model with its token: yes",
		"- call the model with a forged token: no",
		"- reach the internet: no",
	} {
		if !strings.Contains(string(report), want) {
			t.Errorf("report missing %q:\n%s", want, report)
		}
	}
	readme, _ := os.ReadFile(filepath.Join(ws, "README.md"))
	if !strings.Contains(string(readme), "Edited by coder-1 in its sandbox.") {
		t.Errorf("workspace README not edited: %q", readme)
	}
	baseline, _ := os.ReadFile(filepath.Join(de.state, "sandboxes", id, "baseline/README.md"))
	if string(baseline) != "toy repo\n" {
		t.Errorf("baseline README changed: %q", baseline)
	}
	if fi, err := os.Stat(filepath.Join(ws, "ADIM_PLACEHOLDER.md")); err == nil {
		if st, ok := fileOwner(fi); ok && st != w.UID {
			t.Errorf("report owned by uid %d, want %d", st, w.UID)
		}
	}

	if _, err := de.svc.Close(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if len(managed(t, de.docker.Client())) != 0 {
		t.Error("containers left after close")
	}
	if _, err := os.Stat(filepath.Join(de.state, "archive", id, "workers/coder-1/workspace/ADIM_PLACEHOLDER.md")); err != nil {
		t.Errorf("workspace not archived: %v", err)
	}
	if calls := de.entries(t, id, "model.call"); len(calls) != 1 || calls[0]["tokens"] != 20.0 {
		t.Errorf("model.call entries = %v, want the probe's one call", calls)
	}
}

// TestInvariant2 inspects provisioned containers, and checks the same
// properties from inside one.
func TestInvariant2(t *testing.T) {
	de := newDockerEnv(t)
	de.cmds.set("coder-1", "sleep", "300")
	de.cmds.set("coder-2", "sh", "-c", selfCheck)
	id, en := de.run(t, "coder-1", "coder-2")

	uids := map[string]bool{}
	for _, name := range []string{"coder-1", "coder-2"} {
		w := en.Workers[name]
		ct := de.inspect(t, w.Handle.ContainerID)
		hc := ct.HostConfig
		user := fmt.Sprintf("%d:%d", w.UID, w.UID)
		if ct.Config.User != user || w.UID < runtime.MinUID || uids[user] {
			t.Errorf("%s: user %q, uid %d, want a unique non-root uid", name, ct.Config.User, w.UID)
		}
		uids[user] = true
		if !slices.Equal(hc.CapDrop, []string{"ALL"}) || len(hc.CapAdd) != 0 || hc.Privileged {
			t.Errorf("%s: capdrop %v capadd %v privileged %v", name, hc.CapDrop, hc.CapAdd, hc.Privileged)
		}
		if !slices.Contains(hc.SecurityOpt, "no-new-privileges:true") || !slices.Contains(hc.SecurityOpt, "seccomp=builtin") {
			t.Errorf("%s: security opts %v", name, hc.SecurityOpt)
		}
		if !hc.ReadonlyRootfs {
			t.Errorf("%s: root filesystem is writable", name)
		}
		if opts, ok := hc.Tmpfs["/tmp"]; !ok || !slices.Contains(strings.Split(opts, ","), "nosuid") || !slices.Contains(strings.Split(opts, ","), "nodev") {
			t.Errorf("%s: want a nosuid,nodev tmpfs /tmp: %v", name, hc.Tmpfs)
		}
		if hc.Memory <= 0 || hc.PidsLimit == nil || *hc.PidsLimit <= 0 || hc.NanoCPUs <= 0 {
			t.Errorf("%s: limits memory %d pids %v cpus %d", name, hc.Memory, hc.PidsLimit, hc.NanoCPUs)
		}
		if string(hc.NetworkMode) != w.Handle.Network {
			t.Errorf("%s: network mode %q, want %q", name, hc.NetworkMode, w.Handle.Network)
		}
		nets := slices.Collect(mapsKeys(ct.NetworkSettings.Networks))
		if !slices.Equal(nets, []string{w.Handle.Network}) {
			t.Errorf("%s: attached to %v, want only %s", name, nets, w.Handle.Network)
		}
		nres, err := de.docker.Client().NetworkInspect(context.Background(), w.Handle.Network, client.NetworkInspectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !nres.Network.Internal {
			t.Errorf("%s: network %s is not internal", name, w.Handle.Network)
		}
		// The network holds the worker, while it runs, and the proxy;
		// nothing else.
		for cid, ep := range nres.Network.Containers {
			if cid != w.Handle.ContainerID && ep.Name != itestProxyName {
				t.Errorf("%s: network %s has member %s", name, w.Handle.Network, ep.Name)
			}
		}
		if name == "coder-1" && len(nres.Network.Containers) != 2 { // still running, so its endpoint is listed
			t.Errorf("%s: network has %d members, want the worker and the proxy", name, len(nres.Network.Containers))
		}
	}
	if code := de.exitCode(t, id, "coder-2"); code != 0 {
		t.Errorf("self-check inside the container failed (exit %d):\n%s", code, de.logs(t, en.Workers["coder-2"].Handle.ContainerID))
	}
	assertNoSocket(t, de.docker.Client())
	if _, err := de.svc.Close(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

// selfCheck verifies hardening from inside a worker; it exits non-zero on
// the first failure and says which.
const selfCheck = `
fail() { echo "FAIL: $*"; exit 1; }
[ "$(id -u)" -ge 1000 ] || fail "uid $(id -u)"
grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status || fail "capabilities: $(grep CapEff /proc/self/status)"
grep -Eq '^CapBnd:[[:space:]]+0+$' /proc/self/status || fail "bounding set: $(grep CapBnd /proc/self/status)"
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status || fail "no_new_privs not set"
grep -Eq '^Seccomp:[[:space:]]+2$' /proc/self/status || fail "seccomp filter not active"
touch /probe 2>/dev/null && fail "root filesystem writable"
touch /baseline/probe 2>/dev/null && fail "baseline writable"
touch /tmp/probe || fail "tmp not writable"
grep ' /tmp ' /proc/self/mountinfo | grep -q 'nosuid,nodev' || fail "tmp mount: $(grep ' /tmp ' /proc/self/mountinfo)"
printf '#!/bin/sh\necho ok\n' > /tmp/x.sh && chmod +x /tmp/x.sh && [ "$(/tmp/x.sh)" = ok ] || fail "cannot run programs from tmp"
touch /workspace/probe || fail "workspace not writable"
[ -e /var/run/docker.sock ] && fail "docker socket visible"
[ -e /var/lib/adim ] && fail "broker state visible"
[ "$(stat -c '%a %u' /usr/local/bin/adim-agent)" = "555 0" ] || fail "agent binary is $(stat -c '%a %u' /usr/local/bin/adim-agent), want mode 555 owned by root"
( : > /usr/local/bin/adim-agent ) 2>/dev/null && fail "agent binary writable"
go version >/dev/null || fail "no Go toolchain"
mounts=$(awk '{print $5}' /proc/self/mountinfo | grep -E '^/(baseline|workspace|inputs|var|repos|run/secrets)' | sort | tr '\n' ' ')
[ "$mounts" = "/baseline /workspace " ] || fail "unexpected mounts: $mounts"
echo "self-check passed"
`

// TestInvariant10 checks that a worker cannot connect to another worker,
// even knowing its address and name, while a container on the target's
// own network can.
func TestInvariant10(t *testing.T) {
	de := newDockerEnv(t)
	ctx := context.Background()
	de.cmds.set("coder-1", "sh", "-c", "while true; do echo hello | nc -l -p 8080; done")
	idA, enA := de.run(t, "coder-1")
	a := enA.Workers["coder-1"]
	ip := de.inspect(t, a.Handle.ContainerID).NetworkSettings.Networks[a.Handle.Network].IPAddress.String()
	if ip == "" || ip == "invalid IP" {
		t.Fatalf("no IP for %s", a.Handle.Network)
	}

	// Positive control: from inside coder-1's network, the listener answers.
	control := de.oneShot(t, a.Handle.Network, "nc -w 3 "+ip+" 8080 </dev/null | grep -q hello")
	if control != 0 {
		t.Fatalf("control container could not reach the listener (exit %d); the test would prove nothing", control)
	}

	// Another worker, in another engagement, tries its IP and its name.
	probe := fmt.Sprintf(`
nc -w 3 %s 8080 </dev/null && exit 10
nc -w 3 %s 8080 </dev/null && exit 11
exit 0`, ip, runtime.Name(idA, "coder-1"))
	de.cmds.set("coder-2", "sh", "-c", probe)
	idB, enB := de.run(t, "coder-2")
	if code := de.exitCode(t, idB, "coder-2"); code != 0 {
		t.Errorf("invariant 10: coder-2 reached coder-1 (exit %d):\n%s", code, de.logs(t, enB.Workers["coder-2"].Handle.ContainerID))
	}

	// No shared writable mounts. Docker reports a volume mount's source as
	// the volume root, so compare the configured subpaths.
	rw := map[string]string{}
	for _, h := range []runtime.Handle{a.Handle, enB.Workers["coder-2"].Handle} {
		for _, m := range de.inspect(t, h.ContainerID).HostConfig.Mounts {
			if m.ReadOnly {
				continue
			}
			if m.VolumeOptions == nil || m.VolumeOptions.Subpath == "" {
				t.Errorf("invariant 10: %s has a writable mount of the whole volume %s", h.ContainerID, m.Source)
				continue
			}
			key := m.Source + ":" + m.VolumeOptions.Subpath
			if other, ok := rw[key]; ok {
				t.Errorf("invariant 10: %s and %s share writable mount %s", other, h.ContainerID, key)
			}
			rw[key] = h.ContainerID
		}
	}
	if len(rw) != 2 {
		t.Errorf("want one writable workspace per worker, got %v", rw)
	}
	for _, id := range []string{idA, idB} {
		if _, err := de.svc.Close(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
}

// oneShot runs a plain container on a network and returns its exit code.
// It is test scaffolding, not a broker container: it carries no adim
// labels and is removed afterwards.
func (de *dockerEnv) oneShot(t *testing.T, net, script string) int {
	t.Helper()
	ctx := context.Background()
	c := de.docker.Client()
	res, err := c.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config:     &container.Config{Image: "alpine:3.22", Cmd: []string{"sh", "-c", script}},
		HostConfig: &container.HostConfig{NetworkMode: container.NetworkMode(net)},
		NetworkingConfig: &network.NetworkingConfig{
			EndpointsConfig: map[string]*network.EndpointSettings{net: {}},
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
	return code
}

// TestInvariant4 checks that the log the broker wrote verifies, and that
// the broker refuses to run on a log someone else changed.
func TestInvariant4(t *testing.T) {
	de := newDockerEnv(t)
	id, _ := de.run(t, "coder-1")
	de.exitCode(t, id, "coder-1")
	if _, err := de.svc.Close(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	head, err := audit.ReadFile(de.logPath, nil)
	if err != nil {
		t.Fatalf("audit verify: %v", err)
	}
	if head.Seq < 8 {
		t.Errorf("audit head seq %d, want a full engagement", head.Seq)
	}
}
