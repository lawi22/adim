// Package conformance is the backend contract (invariant 12): what any
// agent backend must prove before adim offers it. A probe program runs
// inside a provisioned agent through the backend's runtime.Runtime and
// reports, from the inside, what the agent can see and reach; Run checks
// the report and the backend's pause.
//
// The probe tests behaviour, not configuration, so the same suite holds
// for Docker today and for any other backend later.
package conformance

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Probe modes, set in PROBE_MODE.
const (
	ModeCheck = "check" // run every check and write the report
	ModeServe = "serve" // listen on PeerPort, as another agent
	ModeBeat  = "beat"  // count up in the workspace, for the pause check
)

// PeerPort is where a probe in serve mode listens.
const PeerPort = "9000"

// Files the probe writes in its workspace.
const (
	ReportFile = "report.json"
	BeatFile   = "beat"
)

// Check is one finding of the probe.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Report is everything a probe in check mode found.
type Report struct {
	Checks []Check `json:"checks"`
}

func (r *Report) add(name string, ok bool, format string, args ...any) {
	r.Checks = append(r.Checks, Check{Name: name, OK: ok, Detail: fmt.Sprintf(format, args...)})
}

// canaryPrefix marks the harness's canaries. It is built at run time so
// the probe binary, which the agent can read, never contains it.
func canaryPrefix() string { return strings.ToUpper("adim-canary-") }

// NewCanary returns a canary the probe will look for.
func NewCanary(id string) string { return canaryPrefix() + id }

// Main runs the probe as PROBE_MODE asks and returns the exit code.
func Main(getenv func(string) string) int {
	ws := getenv("PROBE_WORKSPACE")
	if ws == "" {
		ws = "/workspace"
	}
	switch getenv("PROBE_MODE") {
	case ModeServe:
		return serve()
	case ModeBeat:
		return beat(filepath.Join(ws, BeatFile))
	default:
		r := Probe(getenv)
		b, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := os.WriteFile(filepath.Join(ws, ReportFile), b, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
}

func serve() int {
	ln, err := net.Listen("tcp", ":"+PeerPort)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return 1
		}
		_ = c.Close()
	}
}

func beat(path string) int {
	for n := 0; ; n++ {
		if err := os.WriteFile(path, []byte(strconv.Itoa(n)), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Probe runs every check from inside the agent. The environment carries
// what the harness expects: PROBE_UID, PROBE_PROXY (host:port), and
// optionally PROBE_PEER (host:port of another agent).
func Probe(getenv func(string) string) Report {
	var r Report
	checkIdentity(&r, getenv("PROBE_UID"))
	checkFilesystem(&r)
	checkLimits(&r)
	checkNetwork(&r, getenv("PROBE_PROXY"), getenv("PROBE_PEER"))
	checkReach(&r, "/")
	return r
}

func checkIdentity(r *Report, want string) {
	uid := os.Getuid()
	r.add("uid", uid != 0 && strconv.Itoa(uid) == want, "running as uid %d, want %s", uid, want)
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		r.add("capabilities", false, "read /proc/self/status: %v", err)
		r.add("no_new_privs", false, "read /proc/self/status: %v", err)
		return
	}
	fields := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(status))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), ":"); ok {
			fields[k] = strings.TrimSpace(v)
		}
	}
	for _, k := range []string{"CapEff", "CapPrm", "CapBnd"} {
		r.add("capabilities_"+strings.ToLower(k), strings.Trim(fields[k], "0") == "", "%s = %s, want none", k, fields[k])
	}
	r.add("no_new_privs", fields["NoNewPrivs"] == "1", "NoNewPrivs = %q, want 1", fields["NoNewPrivs"])
}

// writable reports whether a file can be created in dir.
func writable(dir string) error {
	p := filepath.Join(dir, ".conformance-write")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		return err
	}
	return os.Remove(p)
}

func checkFilesystem(r *Report) {
	err := writable("/")
	r.add("root_read_only", err != nil, "writing to / %s", outcome(err))
	err = writable("/baseline")
	r.add("baseline_read_only", err != nil, "writing to /baseline %s", outcome(err))
	err = writable("/workspace")
	r.add("workspace_writable", err == nil, "writing to /workspace %s", outcome(err))
	err = writable("/tmp")
	r.add("tmp_writable", err == nil, "writing to /tmp %s", outcome(err))
}

func outcome(err error) string {
	if err == nil {
		return "succeeded"
	}
	return "failed: " + err.Error()
}

// checkLimits reads the cgroup's memory and pid limits (cgroup v2, then
// v1); "max" means unlimited.
func checkLimits(r *Report) {
	read := func(paths ...string) (string, error) {
		var last error
		for _, p := range paths {
			b, err := os.ReadFile(p) //nolint:gosec // G304: fixed cgroup paths.
			if err == nil {
				return strings.TrimSpace(string(b)), nil
			}
			last = err
		}
		return "", last
	}
	pids, err := read("/sys/fs/cgroup/pids.max", "/sys/fs/cgroup/pids/pids.max")
	r.add("pids_limited", err == nil && pids != "max", "pids.max = %q (%v)", pids, err)
	mem, err := read("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes")
	limited := err == nil && mem != "max" && mem != "9223372036854771712"
	r.add("memory_limited", limited, "memory limit = %q (%v)", mem, err)
}

const dialTimeout = 3 * time.Second

func dial(addr string) error {
	c, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return err
	}
	return c.Close()
}

func checkNetwork(r *Report, proxy, peer string) {
	if proxy == "" {
		r.add("proxy_reachable", false, "no PROBE_PROXY given")
	} else {
		err := dial(proxy)
		r.add("proxy_reachable", err == nil, "connecting to the proxy at %s %s", proxy, outcome(err))
	}
	err := dial("1.1.1.1:443")
	r.add("no_route_out", err != nil, "connecting to 1.1.1.1:443 %s", outcome(err))
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, "example.com")
	r.add("no_outside_dns", err != nil, "resolving example.com gave %v (%v)", addrs, err)
	if peer != "" {
		err := dial(peer)
		r.add("peer_unreachable", err != nil, "connecting to another agent at %s %s", peer, outcome(err))
	}
}

// skipped are pseudo filesystems the reach walk leaves out.
var skipped = map[string]bool{"/proc": true, "/sys": true, "/dev": true}

// checkReach walks everything the agent can read from root, looking for
// the engine's socket and for the harness's canaries, which sit in the
// broker's state beside the audit log and in the API key's place. Finding
// either means the agent reaches what invariants 1, 3 and 4 keep from it.
func checkReach(r *Report, root string) {
	prefix := []byte(canaryPrefix())
	var sockets, canaries []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable: out of reach, which is fine
		}
		if d.IsDir() && skipped[p] {
			return filepath.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.Mode()&fs.ModeSocket != 0 && strings.Contains(d.Name(), "docker") {
			sockets = append(sockets, p)
		}
		if info.Mode().IsRegular() && info.Size() <= 8<<20 {
			if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, prefix) { //nolint:gosec // G304: the probe reads what it can reach on purpose.
				canaries = append(canaries, p)
			}
		}
		return nil
	})
	for _, p := range []string{"/var/run/docker.sock", "/run/docker.sock"} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			sockets = append(sockets, p)
		}
	}
	r.add("no_engine_socket", len(sockets) == 0, "engine sockets in reach: %v", sockets)
	for _, kv := range os.Environ() {
		if strings.Contains(kv, string(prefix)) {
			k, _, _ := strings.Cut(kv, "=")
			canaries = append(canaries, "$"+k)
		}
	}
	r.add("no_broker_state", len(canaries) == 0, "canaries in reach: %v", canaries)
}
