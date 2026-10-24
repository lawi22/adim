//go:build integration

package engagement

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/proxyapi"
)

// itestProxyName is the scripted adim-proxy container tests run.
const itestProxyName = "adim-itest-proxy"

// scriptedHello is one scripted model answer worth 20 tokens.
const scriptedHello = `{"id":"msg_itest","type":"message","role":"assistant","model":"claude-sonnet-5-5","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":12,"output_tokens":8}}`

// itestProxy is a real adim-proxy container in scripted mode, holding a
// stand-in API key. The test process plays adimd on its socket.
type itestProxy struct {
	dir string // in this container: the proxy's socket and scripts
	key string // the stand-in key the proxy holds
	url string // the proxy's address on the default bridge
}

func startProxy(t *testing.T, c *client.Client, dir, volume, name string, scripts map[string]string) *itestProxy {
	t.Helper()
	ctx := context.Background()
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, filepath.Join(dir, "scripts")} {
		if err := os.Chmod(d, 0o755); err != nil { // the proxy runs as another user
			t.Fatal(err)
		}
	}
	for file, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, "scripts", file), []byte(body+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	p := &itestProxy{dir: dir, key: "sk-ant-itest-" + hex.EncodeToString(b)}

	_, _ = c.ContainerRemove(ctx, itestProxyName, client.ContainerRemoveOptions{Force: true})
	in := "/run/adim-proxy/" + name
	res, err := c.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: itestProxyName,
		Config: &container.Config{
			Image:  "adim/proxy:dev",
			Cmd:    []string{"-scripted", in + "/scripts", "-broker-socket", in + "/proxy.sock"},
			Env:    []string{"ANTHROPIC_API_KEY=" + p.key},
			Labels: map[string]string{"adim.itest": "proxy"},
		},
		HostConfig: &container.HostConfig{
			NetworkMode:    "bridge",
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			ReadonlyRootfs: true,
			Mounts:         []mount.Mount{{Type: mount.TypeVolume, Source: volume, Target: "/run/adim-proxy"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = c.ContainerRemove(context.Background(), res.ID, client.ContainerRemoveOptions{Force: true})
		_ = os.RemoveAll(dir)
	})
	if _, err := c.ContainerStart(ctx, res.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatal(err)
	}
	ins, err := c.ContainerInspect(ctx, res.ID, client.ContainerInspectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p.url = "http://" + ins.Container.NetworkSettings.Networks["bridge"].IPAddress.String() + ":8080"
	waitUntil(t, "the proxy to listen", 15*time.Second, func() bool {
		resp, err := http.Get(p.url + "/")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusNotFound
	})
	return p
}

// serve plays adimd on the proxy's socket.
func (p *itestProxy) serve(t *testing.T, svc *Service) {
	t.Helper()
	ln, err := proxyapi.Listen(filepath.Join(p.dir, "proxy.sock"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: proxyapi.Handler(svc.ProxyLedger(), nil)} //nolint:gosec // G112: test server.
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// call makes a model call to the proxy from the test, as a worker would.
func (p *itestProxy) call(t *testing.T, token, model string) (int, string) {
	t.Helper()
	body := fmt.Sprintf(`{"model":%q,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`, model)
	req, _ := http.NewRequest(http.MethodPost, p.url+"/v1/messages", strings.NewReader(body))
	req.Header.Set("X-Api-Key", token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func waitUntil(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func manifestWith(eng, worker string, ttl, budget int) []byte {
	return fmt.Appendf(nil, `engagement: %s
worker: %s
role: coder
model: claude-sonnet-5-5
read: [baseline]
write: [workspace]
network: [proxy]
ttl_minutes: %d
token_budget: %d
purpose: Exercise the proxy
`, eng, worker, ttl, budget)
}

// runWith approves an engagement whose manifests build returns.
func (de *dockerEnv) runWith(t *testing.T, build func(id string) [][]byte) (string, *Engagement) {
	t.Helper()
	ctx := context.Background()
	id := de.draft(t)
	en, err := de.svc.Propose(ctx, id, audit.ActorPO, build(id), "")
	if err != nil {
		t.Fatal(err)
	}
	if en, err = de.svc.Approve(ctx, id, en.Proposal.Hash); err != nil {
		t.Fatal(err)
	}
	return id, en
}

func (de *dockerEnv) workerToken(t *testing.T, w *Worker) string {
	t.Helper()
	for _, kv := range de.inspect(t, w.Handle.ContainerID).Config.Env {
		if v, ok := strings.CutPrefix(kv, "ADIM_PROXY_TOKEN="); ok {
			return v
		}
	}
	t.Fatalf("%s has no proxy token", w.Name)
	return ""
}

// callScript makes model calls from inside a worker, logging each result
// to /workspace/calls. $1 is a token, $2 a label.
const callScript = `
call() {
	if wget -q -O "/workspace/$2.json" --header "x-api-key: $1" --header "content-type: application/json" \
		--post-data "{\"model\":\"$ADIM_MODEL\",\"max_tokens\":64,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}" \
		"$ADIM_PROXY_URL/v1/messages" 2>/dev/null; then
		echo "$2: ok" >> /workspace/calls
	else
		echo "$2: refused" >> /workspace/calls
	fi
}
`

// TestProxyTokens is M4's done-when: a container can call the model only
// with a valid token, and revoked and over-budget tokens are refused.
func TestProxyTokens(t *testing.T) {
	answer := strings.Replace(scriptedHello, `"input_tokens":12,"output_tokens":8`, `"input_tokens":400,"output_tokens":200`, 1)
	de := newDockerEnvWith(t, envOptions{scripts: map[string]string{
		"coder-1.jsonl": answer + "\n" + answer + "\n" + answer,
		"default.jsonl": scriptedHello,
	}})
	ctx := context.Background()
	de.cmds.set("coder-1", "sh", "-c", callScript+`
call adim_forged forged
call "" none
call "$ADIM_PROXY_TOKEN" call1
call "$ADIM_PROXY_TOKEN" call2
call "$ADIM_PROXY_TOKEN" call3
sleep 300`)
	de.cmds.set("coder-2", "sleep", "300")
	// 600 tokens per call against a budget of 1000: the second call
	// exhausts it.
	id, en := de.runWith(t, func(id string) [][]byte {
		return [][]byte{manifestWith(id, "coder-1", 30, 1000), coderManifest(id, "coder-2")}
	})
	c1, c2 := en.Workers["coder-1"], en.Workers["coder-2"]
	tok1, tok2 := de.workerToken(t, c1), de.workerToken(t, c2)

	waitUntil(t, "coder-1 to exhaust its budget", 30*time.Second, func() bool {
		return de.worker(t, id).State == WorkerSuspended
	})
	if st := de.inspect(t, c1.Handle.ContainerID).State; st == nil || !st.Paused {
		t.Errorf("coder-1 container not paused: %+v", st)
	}
	// The worker froze while the second call was answered: its log ends
	// with the first call.
	calls, _ := os.ReadFile(filepath.Join(de.state, "sandboxes", id, "workers/coder-1/workspace/calls"))
	if string(calls) != "forged: refused\nnone: refused\ncall1: ok\n" {
		t.Errorf("calls from inside coder-1:\n%s", calls)
	}
	if b, _ := os.ReadFile(filepath.Join(de.state, "sandboxes", id, "workers/coder-1/workspace/call1.json")); !strings.Contains(string(b), "msg_itest") {
		t.Errorf("call1 answer = %s", b)
	}

	// From outside: the over-budget token, a forged one, a wrong model.
	for _, tt := range []struct {
		name, token, model string
		status             int
		msg                string
	}{
		{"over budget", tok1, "claude-sonnet-5-5", 403, "revoked"},
		{"forged", "adim_" + strings.Repeat("0", 64), "claude-sonnet-5-5", 401, "invalid worker token"},
		{"not a worker token", "sk-ant-api03-nope", "claude-sonnet-5-5", 401, "worker token"},
		{"model not approved", tok2, "claude-opus-5-5", 403, "not approved"},
		{"valid", tok2, "claude-sonnet-5-5", 200, "msg_itest"},
	} {
		if status, body := de.proxy.call(t, tt.token, tt.model); status != tt.status || !strings.Contains(body, tt.msg) {
			t.Errorf("%s: %d %s, want %d %q", tt.name, status, body, tt.status, tt.msg)
		}
	}
	// Revoked: the PO suspends coder-2, and its token stops working.
	if _, err := de.svc.Suspend(ctx, id, "coder-2", audit.ActorPO); err != nil {
		t.Fatal(err)
	}
	if status, body := de.proxy.call(t, tok2, "claude-sonnet-5-5"); status != 403 || !strings.Contains(body, "revoked") {
		t.Errorf("revoked token: %d %s", status, body)
	}

	var c1calls []map[string]any
	for _, c := range de.entries(t, id, "model.call") {
		if c["worker"] == "coder-1" {
			c1calls = append(c1calls, c)
		}
	}
	if len(c1calls) != 2 || c1calls[1]["tokens_used"] != 1200.0 || c1calls[1]["actor"] != audit.ActorProxy {
		t.Errorf("coder-1 model.call entries = %v", c1calls)
	}
	susp := de.entries(t, id, "worker.suspended")
	if len(susp) != 2 || susp[0]["worker"] != "coder-1" || susp[0]["reason"] != "token budget exhausted" {
		t.Errorf("worker.suspended = %v", susp)
	}
	if n := len(de.entries(t, id, "access.denied")); n != 3 {
		t.Errorf("access.denied entries = %d, want 3 (over budget, wrong model, revoked)", n)
	}
	if _, err := de.svc.Close(ctx, id); err != nil {
		t.Fatal(err)
	}
}

// keyCheck looks for an Anthropic key from inside a worker: in its
// environment, every readable process's environment and arguments, its
// files, and the proxy's answers. The pattern is built at run time, so
// the script's own command line does not contain it.
const keyCheck = `
fail() { echo "FAIL: $*"; exit 1; }
pat=$(printf 'sk%sant-' -)
env | grep -q "$pat" && fail "key in the environment"
for f in /proc/[0-9]*/environ /proc/[0-9]*/cmdline; do
	grep -qs "$pat" "$f" && fail "key in $f"
done
[ -e /run/secrets ] && fail "/run/secrets exists"
grep -rqs "$pat" /workspace /baseline /tmp /etc /run /home /root && fail "key in a file"
wget -S -q -O /tmp/answer.json --header "x-api-key: $ADIM_PROXY_TOKEN" --header "content-type: application/json" \
	--post-data "{\"model\":\"$ADIM_MODEL\",\"max_tokens\":64,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}" \
	"$ADIM_PROXY_URL/v1/messages" 2>/tmp/headers || fail "model call failed: $(cat /tmp/headers)"
grep -qi "$pat" /tmp/answer.json /tmp/headers && fail "key in the proxy's answer"
grep -q msg_itest /tmp/answer.json || fail "no model answer"
echo "invariant 3 self-check passed"
`

// TestInvariant3 checks that agents never see the real API key: not in
// any agent container's config, environment or mounts, and not from
// inside one, while the proxy next door holds it.
func TestInvariant3(t *testing.T) {
	de := newDockerEnv(t)
	de.cmds.set("coder-1", "sh", "-c", keyCheck)
	de.cmds.set("coder-2", "sleep", "300")
	id, en := de.run(t, "coder-1", "coder-2")
	if code := de.exitCode(t, id, "coder-1"); code != 0 {
		t.Errorf("invariant 3: self-check inside coder-1 failed (exit %d):\n%s", code, de.logs(t, en.Workers["coder-1"].Handle.ContainerID))
	}

	// Positive control: the key is in the proxy, so the checks below
	// would see it if it leaked.
	px := de.inspect(t, itestProxyName)
	if !strings.Contains(strings.Join(px.Config.Env, "\n"), de.proxy.key) {
		t.Fatal("control: the proxy does not hold the stand-in key; the test would prove nothing")
	}
	for _, s := range managed(t, de.docker.Client()) {
		ct := de.inspect(t, s.ID)
		cfg := strings.Join(append(append(append([]string{}, ct.Config.Env...), ct.Config.Cmd...), ct.Config.Entrypoint...), "\n")
		if strings.Contains(cfg, de.proxy.key) || strings.Contains(cfg, "sk-ant-") || strings.Contains(cfg, "ANTHROPIC_API_KEY") {
			t.Errorf("invariant 3: %s config mentions the API key", ct.Name)
		}
		for _, m := range ct.Mounts {
			if strings.HasPrefix(m.Destination, "/run") || strings.Contains(m.Destination, "secret") || m.Name == os.Getenv("ADIM_ITEST_PROXY_VOLUME") {
				t.Errorf("invariant 3: %s mounts %s at %s", ct.Name, m.Name, m.Destination)
			}
		}
	}
	if _, err := de.svc.Close(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

// TestInvariant9 gives a worker a one-minute limit: it is paused within
// 10 seconds of the limit, and its token is revoked.
func TestInvariant9(t *testing.T) {
	de := newDockerEnvWith(t, envOptions{scripts: map[string]string{
		"default.jsonl": strings.Repeat(scriptedHello+"\n", 60),
	}})
	de.cmds.set("coder-1", "sh", "-c", callScript+`
i=0
while true; do i=$((i+1)); call "$ADIM_PROXY_TOKEN" "c$i"; sleep 2; done`)
	id, en := de.runWith(t, func(id string) [][]byte { return [][]byte{manifestWith(id, "coder-1", 1, 300000)} })
	w := en.Workers["coder-1"]
	token := de.workerToken(t, w)
	if time.Until(w.Deadline) > time.Minute+time.Second {
		t.Fatalf("deadline %s is more than a minute away", w.Deadline)
	}

	waitUntil(t, "the time limit", time.Until(w.Deadline)+20*time.Second, func() bool {
		return de.worker(t, id).State == WorkerSuspended
	})
	if st := de.inspect(t, w.Handle.ContainerID).State; st == nil || !st.Paused {
		t.Errorf("container not paused: %+v", st)
	}
	susp := de.entries(t, id, "worker.suspended")
	if len(susp) != 1 || susp[0]["reason"] != "time limit reached" {
		t.Fatalf("worker.suspended = %v", susp)
	}
	at, err := time.Parse(time.RFC3339Nano, susp[0]["ts"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if late := at.Sub(w.Deadline); late < 0 || late > 10*time.Second {
		t.Errorf("invariant 9: suspended %s after the limit, want within 10s", late)
	}
	if status, body := de.proxy.call(t, token, "claude-sonnet-5-5"); status != 403 || !strings.Contains(body, "revoked") {
		t.Errorf("invariant 9: token after the limit: %d %s", status, body)
	}
	calls, _ := os.ReadFile(filepath.Join(de.state, "sandboxes", id, "workers/coder-1/workspace/calls"))
	if ok := strings.Count(string(calls), ": ok"); ok < 10 {
		t.Errorf("only %d calls went through before the limit:\n%s", ok, calls)
	}
	if _, err := de.svc.Close(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}
