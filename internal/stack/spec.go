package stack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path"
	"regexp"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
)

// Mode is which stack runs: the PO's real one, or the scripted demo,
// which has volumes of its own and never touches the real audit log.
// Only one runs at a time: they share container names and port 7300.
type Mode string

// The two modes.
const (
	Real Mode = "real"
	Demo Mode = "demo"
)

// Names and labels of the stack's objects.
const (
	BrokerName  = "adim-adimd"
	ProxyName   = "adim-proxy" // adimd attaches it to worker networks by this name
	NetworkName = "adim"
	LabelMode   = "adim.stack" // the Mode
	LabelSpec   = "adim.spec"  // hash of what the container was created from

	brokerPort = "7300"
	// Where things sit inside the containers.
	brokerConfigDir = "/run/adim/config"
	proxyKeyDir     = "/run/adim/key"
	proxySockDir    = "/run/adim-proxy"
	stateDir        = "/var/lib/adim"
	reposDir        = "/repos"
	scriptsDir      = "/scripts" // baked into the proxy image

	// File names in the config and key volumes, and in ADIM_HOME.
	TokenHashFile  = "po_token.sha256" //nolint:gosec // G101: a file name, not a credential.
	AnchorKeyFile  = "anchor_ed25519"
	WitnessKeyFile = "witness_ed25519.pub"
	APIKeyFile     = "anthropic_api_key" //nolint:gosec // G101: a file name, not a credential.

	// ProxyUID is the distroless nonroot user adim-proxy runs as.
	ProxyUID = 65532
)

// Volumes are a mode's named volumes.
type Volumes struct {
	State        string // the broker's state: audit log, sandboxes
	ProxySock    string // the socket the proxy reaches adimd on
	BrokerConfig string // PO token hash and anchor keys, adimd only
	ProxyKey     string // the API key, adim-proxy only; empty in the demo
}

// VolumesFor returns m's volumes. The real state volume keeps the name
// deploy/compose.yaml gave it, so existing state carries over.
func VolumesFor(m Mode) Volumes {
	if m == Demo {
		return Volumes{State: "adim-demo-state", ProxySock: "adim-demo-proxy-sock", BrokerConfig: "adim-demo-broker-config"}
	}
	return Volumes{State: "adim-state", ProxySock: "adim-proxy-sock", BrokerConfig: "adim-broker-config", ProxyKey: "adim-proxy-key"}
}

// Options describe the stack to run.
type Options struct {
	Mode   Mode
	Images Images
	Repos  []Repo
	// DockerSocket is the engine's socket as adimd's container can mount
	// it (engine.BrokerSocket).
	DockerSocket string
	// Scripted names the script set under /scripts the proxy replays
	// instead of calling a model. Required for the demo; a real stack with
	// it needs no API key.
	Scripted string
	// WitnessURL, if set, makes adimd anchor its audit log there.
	WitnessURL string
}

// Container is one container of the stack, ready to create.
type Container struct {
	Name   string
	Config *container.Config
	Host   *container.HostConfig
}

var scriptSetRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Validate reports options Specs cannot build from.
func (o *Options) Validate() error {
	if o.Mode != Real && o.Mode != Demo {
		return fmt.Errorf("stack mode %q: want real or demo", o.Mode)
	}
	if o.Images.Broker == "" || o.Images.Proxy == "" || o.Images.Agent == "" || o.Images.Gitleaks == "" {
		return errors.New("stack: an image is missing")
	}
	if o.DockerSocket == "" || !path.IsAbs(o.DockerSocket) {
		return fmt.Errorf("stack: docker socket %q is not an absolute path", o.DockerSocket)
	}
	if o.Mode == Demo && o.Scripted == "" {
		return errors.New("stack: the demo needs a script set")
	}
	if o.Scripted != "" && !scriptSetRe.MatchString(o.Scripted) {
		return fmt.Errorf("stack: script set %q is invalid", o.Scripted)
	}
	seen := map[string]bool{}
	for _, r := range o.Repos {
		if !ValidRepoName(r.Name) || seen[r.Name] {
			return fmt.Errorf("stack: repo name %q is invalid or repeated", r.Name)
		}
		if !path.IsAbs(r.Path) {
			return fmt.Errorf("stack: repo %s path %q is not absolute", r.Name, r.Path)
		}
		seen[r.Name] = true
	}
	return nil
}

// NeedsKey reports whether the proxy calls a real model, and so needs the
// API key.
func (o *Options) NeedsKey() bool { return o.Scripted == "" }

// Specs returns adimd and adim-proxy as they are to be created. It holds
// the stack's security settings in one place (see TestSpecs):
//   - invariant 1: only adimd mounts the Docker socket;
//   - invariant 3: only adim-proxy mounts the API key;
//   - adim-proxy is hardened and reaches neither the socket nor the state;
//   - the PO API is published on 127.0.0.1 only.
func Specs(o Options) ([]Container, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	v := VolumesFor(o.Mode)
	labels := func() map[string]string { return map[string]string{LabelMode: string(o.Mode)} }
	restart := container.RestartPolicy{Name: container.RestartPolicyUnlessStopped}

	cmd := []string{
		"-listen", "0.0.0.0:" + brokerPort,
		"-state", stateDir,
		"-state-volume", v.State,
		"-repos", reposDir,
		"-po-token-sha256", path.Join(brokerConfigDir, TokenHashFile),
		"-proxy-socket", path.Join(proxySockDir, "proxy.sock"),
		"-proxy-container", ProxyName,
		"-gitleaks-image", o.Images.Gitleaks,
		"-image", AgentImageName + "=" + o.Images.Agent,
	}
	var extraHosts []string
	if o.WitnessURL != "" {
		cmd = append(cmd,
			"-witness", o.WitnessURL,
			"-witness-key", path.Join(brokerConfigDir, WitnessKeyFile),
			"-anchor-key", path.Join(brokerConfigDir, AnchorKeyFile))
		// Lets a witness on this machine be reached on Linux too.
		extraHosts = []string{"host.docker.internal:host-gateway"}
	}
	mounts := []mount.Mount{
		{Type: mount.TypeBind, Source: o.DockerSocket, Target: "/var/run/docker.sock"},
		{Type: mount.TypeVolume, Source: v.State, Target: stateDir},
		{Type: mount.TypeVolume, Source: v.ProxySock, Target: proxySockDir},
		{Type: mount.TypeVolume, Source: v.BrokerConfig, Target: brokerConfigDir, ReadOnly: true},
	}
	// Read-write for promotion only (invariant 8): adimd adds one branch
	// per promoted engagement and never mounts these into a container.
	for _, r := range o.Repos {
		mounts = append(mounts, mount.Mount{Type: mount.TypeBind, Source: r.Path, Target: path.Join(reposDir, r.Name)})
	}
	port := network.MustParsePort(brokerPort + "/tcp")
	broker := Container{
		Name: BrokerName,
		Config: &container.Config{
			Image:        o.Images.Broker,
			Cmd:          cmd,
			ExposedPorts: network.PortSet{port: {}},
			Labels:       labels(),
		},
		Host: &container.HostConfig{
			Mounts:        mounts,
			NetworkMode:   NetworkName,
			PortBindings:  network.PortMap{port: {{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: brokerPort}}},
			RestartPolicy: restart,
			ExtraHosts:    extraHosts,
		},
	}

	proxyCmd := []string{"-broker-socket", path.Join(proxySockDir, "proxy.sock")}
	proxyMounts := []mount.Mount{{Type: mount.TypeVolume, Source: v.ProxySock, Target: proxySockDir}}
	if o.NeedsKey() {
		proxyCmd = append(proxyCmd, "-api-key-file", path.Join(proxyKeyDir, APIKeyFile))
		proxyMounts = append(proxyMounts, mount.Mount{Type: mount.TypeVolume, Source: v.ProxyKey, Target: proxyKeyDir, ReadOnly: true})
	} else {
		proxyCmd = append(proxyCmd, "-scripted", path.Join(scriptsDir, o.Scripted))
	}
	proxy := Container{
		Name: ProxyName,
		Config: &container.Config{
			Image:  o.Images.Proxy,
			Cmd:    proxyCmd,
			Labels: labels(),
		},
		Host: &container.HostConfig{
			Mounts:         proxyMounts,
			NetworkMode:    NetworkName,
			ReadonlyRootfs: true,
			CapDrop:        []string{"ALL"},
			SecurityOpt:    []string{"no-new-privileges:true"},
			RestartPolicy:  restart,
		},
	}
	return []Container{broker, proxy}, nil
}

// Hash identifies what c is created from, plus extra (e.g. a digest of
// the secrets it mounts), so `up` can tell when to recreate it.
// The LabelSpec label itself is left out.
func (c Container) Hash(extra string) (string, error) {
	cfg := *c.Config
	cfg.Labels = maps.Clone(cfg.Labels)
	delete(cfg.Labels, LabelSpec)
	b, err := json.Marshal(struct {
		Config *container.Config
		Host   *container.HostConfig
		Extra  string
	}{&cfg, c.Host, extra})
	if err != nil {
		return "", fmt.Errorf("hash %s: %w", c.Name, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
