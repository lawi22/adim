// Package engine finds the Docker-compatible engine adim runs on: Docker
// Desktop, OrbStack, Colima or a Linux daemon, wherever its socket is.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/moby/moby/client"
)

// Engine is an engine that answered.
type Engine struct {
	Host   string // e.g. unix:///Users/po/.orbstack/run/docker.sock
	Source string // where Host came from, in words
	Client *client.Client
}

// Candidate is a place an engine may listen.
type Candidate struct {
	Host   string
	Source string
}

// Env is what Find reads from the environment.
type Env struct {
	Getenv func(string) string
	Home   string
}

const pingTimeout = 3 * time.Second

// Find returns the first candidate whose engine answers a ping. The error
// names every place it looked.
func Find(ctx context.Context, env Env) (*Engine, error) {
	cands, notes, err := Candidates(env)
	if err != nil {
		return nil, err
	}
	tried := notes
	for _, c := range cands {
		cl, err := client.New(client.WithHost(c.Host))
		if err != nil {
			tried = append(tried, fmt.Sprintf("%s (%s): %v", c.Host, c.Source, err))
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, pingTimeout)
		_, err = cl.Ping(pctx, client.PingOptions{NegotiateAPIVersion: true})
		cancel()
		if err != nil {
			_ = cl.Close()
			tried = append(tried, fmt.Sprintf("%s (%s): not answering", c.Host, c.Source))
			continue
		}
		return &Engine{Host: c.Host, Source: c.Source, Client: cl}, nil
	}
	msg := "no container engine found; start Docker Desktop, OrbStack or Colima"
	if len(tried) > 0 {
		msg += "\nlooked at:\n  " + strings.Join(tried, "\n  ")
	}
	return nil, errors.New(msg)
}

// Candidates lists where to look, in order: $DOCKER_HOST, the current
// docker context, then the sockets of the engines adim knows. Sockets that
// don't exist are left out. A context named in $DOCKER_CONTEXT must work;
// a stale one in the docker config (an engine since uninstalled, say) is
// skipped, with a note on why, so the known sockets still get a try.
func Candidates(env Env) (cands []Candidate, notes []string, err error) {
	if h := env.Getenv("DOCKER_HOST"); h != "" {
		return []Candidate{{Host: h, Source: "$DOCKER_HOST"}}, nil, nil
	}
	var out []Candidate
	name, host, err := currentContext(env)
	if err != nil {
		if env.Getenv("DOCKER_CONTEXT") != "" {
			return nil, nil, err
		}
		notes = append(notes, err.Error()+" (skipped)")
		host = ""
	}
	if host != "" {
		out = append(out, Candidate{Host: host, Source: "docker context " + name})
	}
	sockets := []Candidate{
		{filepath.Join(env.Home, ".orbstack", "run", "docker.sock"), "OrbStack"},
		{filepath.Join(env.Home, ".docker", "run", "docker.sock"), "Docker Desktop"},
		{filepath.Join(env.Home, ".colima", "default", "docker.sock"), "Colima"},
		{filepath.Join(env.Home, ".colima", "docker.sock"), "Colima"},
		{"/var/run/docker.sock", "the default socket"},
	}
	if d := env.Getenv("XDG_RUNTIME_DIR"); d != "" {
		sockets = append(sockets, Candidate{filepath.Join(d, "docker.sock"), "rootless Docker"})
	}
	for _, s := range sockets {
		h := "unix://" + s.Host
		if h == host {
			continue
		}
		if fi, err := os.Stat(s.Host); err == nil && fi.Mode()&os.ModeSocket != 0 {
			out = append(out, Candidate{Host: h, Source: s.Source})
		}
	}
	return out, notes, nil
}

// currentContext returns the docker CLI's current context and its host,
// or empty strings for the default context.
func currentContext(env Env) (name, host string, err error) {
	dir := env.Getenv("DOCKER_CONFIG")
	if dir == "" {
		dir = filepath.Join(env.Home, ".docker")
	}
	name = env.Getenv("DOCKER_CONTEXT")
	if name == "" {
		b, err := os.ReadFile(filepath.Join(dir, "config.json")) //nolint:gosec // G304: the docker CLI's own config.
		if errors.Is(err, os.ErrNotExist) {
			return "", "", nil
		}
		if err != nil {
			return "", "", fmt.Errorf("read docker config: %w", err)
		}
		var cfg struct {
			CurrentContext string `json:"currentContext"`
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			return "", "", fmt.Errorf("read docker config: %w", err)
		}
		name = cfg.CurrentContext
	}
	if name == "" || name == "default" {
		return "", "", nil
	}
	sum := sha256.Sum256([]byte(name))
	b, err := os.ReadFile(filepath.Join(dir, "contexts", "meta", hex.EncodeToString(sum[:]), "meta.json")) //nolint:gosec // G304: the docker CLI's own context.
	if err != nil {
		return "", "", fmt.Errorf("docker context %q: %w", name, err)
	}
	var meta struct {
		Endpoints map[string]struct {
			Host string `json:"Host"`
		} `json:"Endpoints"`
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return "", "", fmt.Errorf("docker context %q: %w", name, err)
	}
	return name, meta.Endpoints["docker"].Host, nil
}

// BrokerSocket is the socket path adimd's container mounts to reach the
// engine. Engines that run in a VM (Docker Desktop, OrbStack, Colima, any
// engine on macOS) expose it at /var/run/docker.sock inside the VM; a
// Linux daemon on the host is reached at its own socket path.
func BrokerSocket(host, operatingSystem, goos string) string {
	const vm = "/var/run/docker.sock"
	if goos == "darwin" || strings.Contains(operatingSystem, "Docker Desktop") || strings.Contains(operatingSystem, "OrbStack") {
		return vm
	}
	if p, ok := strings.CutPrefix(host, "unix://"); ok {
		return p
	}
	return vm
}

// GOOS is the platform adim runs on, for BrokerSocket.
const GOOS = goruntime.GOOS
