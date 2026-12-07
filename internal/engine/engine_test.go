package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func envOf(home string, vars map[string]string) Env {
	return Env{Home: home, Getenv: func(k string) string { return vars[k] }}
}

// listen makes a unix socket at path, so Candidates sees it.
func listen(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

func writeContext(t *testing.T, home, name, host string) {
	t.Helper()
	dir := filepath.Join(home, ".docker")
	sum := sha256.Sum256([]byte(name))
	meta := filepath.Join(dir, "contexts", "meta", hex.EncodeToString(sum[:]))
	if err := os.MkdirAll(meta, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"currentContext":"`+name+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(meta, "meta.json"), []byte(`{"Name":"`+name+`","Endpoints":{"docker":{"Host":"`+host+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func hosts(c []Candidate) []string {
	out := make([]string, len(c))
	for i, x := range c {
		out[i] = x.Host
	}
	return out
}

// shortHome is a temp dir short enough for unix socket paths.
func shortHome(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "eng")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func TestCandidates(t *testing.T) {
	t.Run("DOCKER_HOST wins alone", func(t *testing.T) {
		home := shortHome(t)
		listen(t, filepath.Join(home, ".orbstack", "run", "docker.sock"))
		got, _, err := Candidates(envOf(home, map[string]string{"DOCKER_HOST": "tcp://10.0.0.1:2375"}))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(hosts(got), []string{"tcp://10.0.0.1:2375"}) {
			t.Errorf("got %v", hosts(got))
		}
	})
	t.Run("context first, then existing sockets, no duplicates", func(t *testing.T) {
		home := shortHome(t)
		orb := filepath.Join(home, ".orbstack", "run", "docker.sock")
		desk := filepath.Join(home, ".docker", "run", "docker.sock")
		listen(t, orb)
		listen(t, desk)
		writeContext(t, home, "orbstack", "unix://"+orb)
		got, _, err := Candidates(envOf(home, nil))
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"unix://" + orb, "unix://" + desk}
		if g := hosts(got); len(g) < 2 || !slices.Equal(g[:2], want) || slices.Contains(g[2:], "unix://"+orb) {
			t.Errorf("got %v, want %v first", g, want)
		}
		if got[0].Source != "docker context orbstack" {
			t.Errorf("source %q", got[0].Source)
		}
	})
	t.Run("missing sockets are skipped", func(t *testing.T) {
		home := shortHome(t)
		got, _, err := Candidates(envOf(home, nil))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range got {
			if c.Host != "unix:///var/run/docker.sock" {
				t.Errorf("unexpected candidate %v", c)
			}
		}
	})
	t.Run("stale context in the config is skipped with a note", func(t *testing.T) {
		home := shortHome(t)
		orb := filepath.Join(home, ".orbstack", "run", "docker.sock")
		listen(t, orb)
		if err := os.MkdirAll(filepath.Join(home, ".docker"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, ".docker", "config.json"), []byte(`{"currentContext":"gone"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		got, notes, err := Candidates(envOf(home, nil))
		if err != nil {
			t.Fatal(err)
		}
		if g := hosts(got); len(g) == 0 || g[0] != "unix://"+orb {
			t.Errorf("got %v, want OrbStack's socket first", g)
		}
		if len(notes) != 1 || !strings.Contains(notes[0], `"gone"`) {
			t.Errorf("notes %v, want one naming the stale context", notes)
		}
	})
	t.Run("broken context named in DOCKER_CONTEXT is an error", func(t *testing.T) {
		home := shortHome(t)
		if _, _, err := Candidates(envOf(home, map[string]string{"DOCKER_CONTEXT": "gone"})); err == nil {
			t.Error("want an error for an explicit context without metadata")
		}
	})
}

func TestBrokerSocket(t *testing.T) {
	for _, tc := range []struct {
		host, os, goos, want string
	}{
		{"unix:///Users/po/.orbstack/run/docker.sock", "OrbStack", "darwin", "/var/run/docker.sock"},
		{"unix:///Users/po/.docker/run/docker.sock", "Docker Desktop", "darwin", "/var/run/docker.sock"},
		{"unix:///home/po/.docker/desktop/docker.sock", "Docker Desktop", "linux", "/var/run/docker.sock"},
		{"unix:///run/user/1000/docker.sock", "Ubuntu 24.04", "linux", "/run/user/1000/docker.sock"},
		{"unix:///var/run/docker.sock", "Debian GNU/Linux 12", "linux", "/var/run/docker.sock"},
		{"tcp://10.0.0.1:2375", "Debian GNU/Linux 12", "linux", "/var/run/docker.sock"},
	} {
		if got := BrokerSocket(tc.host, tc.os, tc.goos); got != tc.want {
			t.Errorf("BrokerSocket(%q, %q, %q) = %q, want %q", tc.host, tc.os, tc.goos, got, tc.want)
		}
	}
}
