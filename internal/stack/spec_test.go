package stack

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/mount"
)

func testOptions(m Mode) Options {
	o := Options{
		Mode:         m,
		Images:       Local(),
		DockerSocket: "/var/run/docker.sock",
		Repos:        []Repo{{Name: "toy-repo", Path: "/Users/po/src/toy-repo"}},
	}
	if m == Demo {
		o.Scripted = "toy-fix"
	}
	return o
}

func specsOf(t *testing.T, o Options) map[string]Container {
	t.Helper()
	cs, err := Specs(o)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Container{}
	for _, c := range cs {
		out[c.Name] = c
	}
	if len(out) != 2 || out[BrokerName].Config == nil || out[ProxyName].Config == nil {
		t.Fatalf("specs = %v", out)
	}
	return out
}

func mountsInto(c Container) []mount.Mount { return c.Host.Mounts }

// TestSpecs holds the stack's security settings, for both modes and with a
// witness: invariant 1 (only adimd has the Docker socket), invariant 3
// (only the proxy has the API key), the proxy's hardening, and the PO API
// on loopback only.
func TestSpecs(t *testing.T) {
	withWitness := testOptions(Real)
	withWitness.WitnessURL = "http://host.docker.internal:7400"
	for name, o := range map[string]Options{"real": testOptions(Real), "demo": testOptions(Demo), "witness": withWitness} {
		t.Run(name, func(t *testing.T) {
			cs := specsOf(t, o)
			v := VolumesFor(o.Mode)
			for _, c := range cs {
				if c.Host.Privileged {
					t.Errorf("%s is privileged", c.Name)
				}
				if c.Config.Labels[LabelMode] != string(o.Mode) {
					t.Errorf("%s labels = %v", c.Name, c.Config.Labels)
				}
				for _, m := range mountsInto(c) {
					if strings.Contains(m.Source, "docker.sock") || m.Target == "/var/run/docker.sock" {
						if c.Name != BrokerName {
							t.Errorf("invariant 1: %s mounts the Docker socket", c.Name)
						}
					}
					if m.Source == v.ProxyKey && v.ProxyKey != "" && c.Name != ProxyName {
						t.Errorf("invariant 3: %s mounts the API key volume", c.Name)
					}
					if c.Name == ProxyName && (m.Source == v.State || m.Source == v.BrokerConfig || m.Type == mount.TypeBind) {
						t.Errorf("the proxy mounts broker resources: %+v", m)
					}
				}
				for _, e := range c.Config.Env {
					if strings.Contains(strings.ToUpper(e), "ANTHROPIC") {
						t.Errorf("%s gets the key through its environment", c.Name)
					}
				}
			}

			b := cs[BrokerName]
			if !slices.ContainsFunc(b.Host.Mounts, func(m mount.Mount) bool {
				return m.Type == mount.TypeBind && m.Source == "/var/run/docker.sock" && m.Target == "/var/run/docker.sock"
			}) {
				t.Error("adimd does not mount the Docker socket")
			}
			if !slices.ContainsFunc(b.Host.Mounts, func(m mount.Mount) bool {
				return m.Source == v.BrokerConfig && m.ReadOnly
			}) {
				t.Error("adimd's config volume is not read-only")
			}
			if !slices.ContainsFunc(b.Host.Mounts, func(m mount.Mount) bool {
				return m.Source == "/Users/po/src/toy-repo" && m.Target == "/repos/toy-repo"
			}) {
				t.Error("the connected repo is not mounted at /repos/toy-repo")
			}
			for p, bindings := range b.Host.PortBindings {
				for _, pb := range bindings {
					if !pb.HostIP.IsLoopback() {
						t.Errorf("port %v is published on %v, not loopback", p, pb.HostIP)
					}
				}
			}
			if len(b.Host.PortBindings) != 1 {
				t.Errorf("port bindings = %v", b.Host.PortBindings)
			}
			if i := slices.Index(b.Config.Cmd, "-state-volume"); i < 0 || b.Config.Cmd[i+1] != v.State {
				t.Errorf("adimd does not know its state volume: %v", b.Config.Cmd)
			}
			if !slices.Contains(b.Config.Cmd, AgentImageName+"="+o.Images.Agent) {
				t.Errorf("adimd has no image table: %v", b.Config.Cmd)
			}
			if (o.WitnessURL != "") != slices.Contains(b.Config.Cmd, "-witness") {
				t.Errorf("witness flags = %v", b.Config.Cmd)
			}

			p := cs[ProxyName]
			if !p.Host.ReadonlyRootfs || !slices.Equal(p.Host.CapDrop, []string{"ALL"}) || !slices.Contains(p.Host.SecurityOpt, "no-new-privileges:true") {
				t.Errorf("the proxy is not hardened: %+v", p.Host)
			}
			if len(p.Host.PortBindings) != 0 {
				t.Errorf("the proxy publishes ports: %v", p.Host.PortBindings)
			}
			hasKey := slices.ContainsFunc(p.Host.Mounts, func(m mount.Mount) bool { return m.Target == proxyKeyDir })
			if hasKey != o.NeedsKey() {
				t.Errorf("proxy key mount = %v, needs key = %v", hasKey, o.NeedsKey())
			}
			if !o.NeedsKey() && !slices.Contains(p.Config.Cmd, "/scripts/"+o.Scripted) {
				t.Errorf("scripted proxy cmd = %v", p.Config.Cmd)
			}
		})
	}
}

func TestVolumesSeparateModes(t *testing.T) {
	r, d := VolumesFor(Real), VolumesFor(Demo)
	for _, a := range []string{r.State, r.ProxySock, r.BrokerConfig, r.ProxyKey} {
		for _, b := range []string{d.State, d.ProxySock, d.BrokerConfig} {
			if a == b {
				t.Errorf("demo shares volume %s with the real stack", a)
			}
		}
	}
	if r.State != "adim-state" {
		t.Errorf("the real state volume is %s; it must stay adim-state so existing state carries over", r.State)
	}
	if d.ProxyKey != "" {
		t.Error("the demo has a key volume")
	}
}

func TestSpecsValidate(t *testing.T) {
	for name, edit := range map[string]func(*Options){
		"no mode":          func(o *Options) { o.Mode = "" },
		"no image":         func(o *Options) { o.Images.Agent = "" },
		"relative socket":  func(o *Options) { o.DockerSocket = "docker.sock" },
		"demo unscripted":  func(o *Options) { o.Mode, o.Scripted = Demo, "" },
		"bad script set":   func(o *Options) { o.Scripted = "../etc" },
		"bad repo name":    func(o *Options) { o.Repos = []Repo{{Name: "..", Path: "/x"}} },
		"repeated repo":    func(o *Options) { o.Repos = append(o.Repos, o.Repos[0]) },
		"relative repo":    func(o *Options) { o.Repos = []Repo{{Name: "x", Path: "x"}} },
		"traversal script": func(o *Options) { o.Scripted = "a/b" },
	} {
		t.Run(name, func(t *testing.T) {
			o := testOptions(Real)
			edit(&o)
			if _, err := Specs(o); err == nil {
				t.Error("want an error")
			}
		})
	}
}

func TestHashChanges(t *testing.T) {
	c := specsOf(t, testOptions(Real))[BrokerName]
	h1, _ := c.Hash("a")
	h2, _ := c.Hash("b")
	o := testOptions(Real)
	o.Repos = nil
	h3, _ := specsOf(t, o)[BrokerName].Hash("a")
	if h1 == h2 || h1 == h3 {
		t.Error("the hash does not follow the secrets or the repos")
	}
	c.Config.Labels[LabelSpec] = h1
	if h4, _ := c.Hash("a"); h4 != h1 {
		t.Error("the hash changes once stamped on the container")
	}
	cs := specsOf(t, testOptions(Real))
	cs[BrokerName].Config.Labels["x"] = "y"
	if cs[ProxyName].Config.Labels["x"] != "" {
		t.Error("adimd and the proxy share a labels map")
	}
}

func TestSecretsFiles(t *testing.T) {
	o := testOptions(Real)
	if _, err := (Secrets{}).brokerFiles(&o); err == nil {
		t.Error("no token hash: want an error")
	}
	if _, err := (Secrets{TokenHash: []byte("x")}).proxyFiles(&o); err == nil {
		t.Error("real stack without a key: want an error")
	}
	files, err := (Secrets{APIKey: []byte("k")}).proxyFiles(&o)
	if err != nil || len(files) != 1 || files[0].uid != ProxyUID || files[0].mode != 0o400 {
		t.Errorf("key files = %+v, %v", files, err)
	}
	d := testOptions(Demo)
	if files, err := (Secrets{}).proxyFiles(&d); err != nil || files != nil {
		t.Errorf("demo key files = %v, %v", files, err)
	}
	w := testOptions(Real)
	w.WitnessURL = "http://w"
	if _, err := (Secrets{TokenHash: []byte("x")}).brokerFiles(&w); err == nil {
		t.Error("witness without keys: want an error")
	}
}

func TestRegistry(t *testing.T) {
	dir := t.TempDir()
	reg := Registry{File: filepath.Join(dir, "repos.json")}
	repo := filepath.Join(dir, "toy-repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "plain")
	if err := os.Mkdir(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := reg.List(); err != nil || len(got) != 0 {
		t.Fatalf("empty list = %v, %v", got, err)
	}
	r, err := reg.Add(repo, "")
	if err != nil || r.Name != "toy-repo" {
		t.Fatalf("Add = %+v, %v", r, err)
	}
	if _, err := reg.Add(repo, ""); err != nil {
		t.Errorf("adding the same repo again: %v", err)
	}
	if _, err := reg.Add(repo, "other"); err == nil {
		t.Error("same path under a second name: want an error")
	}
	if _, err := reg.Add(plain, ""); err == nil {
		t.Error("a folder without .git: want an error")
	}
	if _, err := reg.Add(repo, "bad/name"); err == nil {
		t.Error("an invalid name: want an error")
	}
	if got, _ := reg.List(); len(got) != 1 {
		t.Errorf("list = %v", got)
	}
	if err := reg.Remove("toy-repo"); err != nil {
		t.Fatal(err)
	}
	if err := reg.Remove("toy-repo"); err == nil {
		t.Error("removing twice: want an error")
	}
}

// TestRegistryNoHome: `adim repo add` may come before `adim init`.
func TestRegistryNoHome(t *testing.T) {
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	reg := Registry{File: filepath.Join(t.TempDir(), "not-yet", "repos.json")}
	if _, err := reg.Add(repo, "r"); err != nil {
		t.Fatal(err)
	}
	if got, err := reg.List(); err != nil || len(got) != 1 {
		t.Errorf("list = %v, %v", got, err)
	}
}

// TestCheckRepos: `up` refuses before it changes anything when a
// connected repo's folder is gone.
func TestCheckRepos(t *testing.T) {
	here := t.TempDir()
	for name, tc := range map[string]struct {
		repos []Repo
		ok    bool
	}{
		"none":    {nil, true},
		"present": {[]Repo{{Name: "a", Path: here}}, true},
		"gone":    {[]Repo{{Name: "a", Path: here}, {Name: "b", Path: filepath.Join(here, "gone")}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			err := Check(tc.repos)
			if (err == nil) != tc.ok {
				t.Fatalf("Check = %v, want ok=%v", err, tc.ok)
			}
			if err != nil && !strings.Contains(err.Error(), "adim repo remove b") {
				t.Errorf("error does not say how to fix it: %v", err)
			}
		})
	}
}
