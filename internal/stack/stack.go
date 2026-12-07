package stack

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

// Secrets are the files `up` puts in the stack's secret volumes.
type Secrets struct {
	TokenHash  []byte // the PO token's SHA-256, for adimd
	AnchorKey  []byte // adimd's anchor signing key; with a witness only
	WitnessKey []byte // the witness's public key; with a witness only
	APIKey     []byte // for adim-proxy; unless scripted
}

// Busy reports whether an engagement needs the broker running without a
// break (engagement.Engagement.Active). It is nil-safe to report false
// when adimd cannot be asked.
type Busy func(ctx context.Context) (bool, error)

// Stack manages adim's containers on one engine.
type Stack struct {
	C   *client.Client
	Log io.Writer // progress, one line per step
	// BrokerURL is where `up` waits for adimd to answer.
	BrokerURL string
}

func (s *Stack) say(format string, args ...any) {
	if s.Log != nil {
		_, _ = fmt.Fprintf(s.Log, format+"\n", args...)
	}
}

// file is one file in a secret volume.
type file struct {
	name string
	data []byte
	uid  int
	mode int64
}

func digest(files []file) string {
	h := sha256.New()
	for _, f := range files {
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00%o\x00%d\x00", f.name, f.uid, f.mode, len(f.data))
		_, _ = h.Write(f.data)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (sec Secrets) brokerFiles(o *Options) ([]file, error) {
	if len(sec.TokenHash) == 0 {
		return nil, errors.New("no PO token hash; run `adim init`")
	}
	files := []file{{TokenHashFile, sec.TokenHash, 0, 0o444}}
	if o.WitnessURL != "" {
		if len(sec.AnchorKey) == 0 || len(sec.WitnessKey) == 0 {
			return nil, errors.New("a witness needs adimd's anchor key (from `adim init`) and the witness's public key in $ADIM_HOME")
		}
		files = append(files, file{AnchorKeyFile, sec.AnchorKey, 0, 0o400}, file{WitnessKeyFile, sec.WitnessKey, 0, 0o444})
	}
	return files, nil
}

func (sec Secrets) proxyFiles(o *Options) ([]file, error) {
	if !o.NeedsKey() {
		return nil, nil
	}
	if len(bytes.TrimSpace(sec.APIKey)) == 0 {
		return nil, errors.New("no Anthropic API key; store one with `adim init -api-key-stdin`, or try `adim demo`, which needs none")
	}
	return []file{{APIKeyFile, sec.APIKey, ProxyUID, 0o400}}, nil
}

// Up starts the stack o describes, or brings a running one up to date. It
// recreates a container only when what it was created from changed, and
// refuses to while busy reports work in flight.
func (s *Stack) Up(ctx context.Context, o Options, sec Secrets, busy Busy) error {
	specs, err := Specs(o)
	if err != nil {
		return err
	}
	brokerFiles, err := sec.brokerFiles(&o)
	if err != nil {
		return err
	}
	proxyFiles, err := sec.proxyFiles(&o)
	if err != nil {
		return err
	}
	if err := s.checkOthers(ctx, o.Mode); err != nil {
		return err
	}
	ids, err := s.ensureImages(ctx, o.Images)
	if err != nil {
		return err
	}

	// The image IDs, so a rebuilt adim/broker:dev recreates adimd although
	// its ref is unchanged. Agent and check images are refs adimd uses
	// when it starts them, so it needs no restart for those.
	extra := map[string]string{
		BrokerName: digest(brokerFiles) + "\x00" + ids[o.Images.Broker],
		ProxyName:  digest(proxyFiles) + "\x00" + ids[o.Images.Proxy],
	}
	type plan struct {
		c        Container
		hash     string
		existing *container.InspectResponse
		create   bool
	}
	var plans []plan
	recreate := false
	for _, c := range specs {
		h, err := c.Hash(extra[c.Name])
		if err != nil {
			return err
		}
		c.Config.Labels[LabelSpec] = h
		p := plan{c: c, hash: h, create: true}
		res, err := s.C.ContainerInspect(ctx, c.Name, client.ContainerInspectOptions{})
		switch {
		case cerrdefs.IsNotFound(err):
		case err != nil:
			return fmt.Errorf("inspect %s: %w", c.Name, err)
		default:
			p.existing = &res.Container
			if res.Container.Config != nil && res.Container.Config.Labels[LabelSpec] == h {
				p.create = false
			} else if res.Container.State != nil && res.Container.State.Running {
				recreate = true
			}
		}
		plans = append(plans, p)
	}
	if recreate && busy != nil {
		b, err := busy(ctx)
		if err != nil {
			return fmt.Errorf("check for running engagements: %w", err)
		}
		if b {
			return errors.New("an engagement has workers, a PM or checks running; the stack can change once they finish (or suspend them)")
		}
	}

	if err := s.ensureNetwork(ctx, o.Mode); err != nil {
		return err
	}
	v := VolumesFor(o.Mode)
	for _, name := range []string{v.State, v.ProxySock, v.BrokerConfig, v.ProxyKey} {
		if name == "" {
			continue
		}
		if _, err := s.C.VolumeCreate(ctx, client.VolumeCreateOptions{Name: name, Labels: map[string]string{LabelMode: string(o.Mode)}}); err != nil {
			return fmt.Errorf("create volume %s: %w", name, err)
		}
	}
	if err := s.fillVolume(ctx, v.BrokerConfig, o.Images.Proxy, brokerFiles); err != nil {
		return err
	}
	if len(proxyFiles) > 0 {
		if err := s.fillVolume(ctx, v.ProxyKey, o.Images.Proxy, proxyFiles); err != nil {
			return err
		}
	}

	for _, p := range plans {
		if !p.create {
			if p.existing.State != nil && !p.existing.State.Running {
				s.say("starting %s", p.c.Name)
				if _, err := s.C.ContainerStart(ctx, p.existing.ID, client.ContainerStartOptions{}); err != nil {
					return fmt.Errorf("start %s: %w", p.c.Name, err)
				}
			} else {
				s.say("%s is up to date", p.c.Name)
			}
			continue
		}
		if p.existing != nil {
			s.say("replacing %s", p.c.Name)
			if err := s.remove(ctx, p.existing.ID); err != nil {
				return err
			}
		} else {
			s.say("creating %s", p.c.Name)
		}
		res, err := s.C.ContainerCreate(ctx, client.ContainerCreateOptions{Name: p.c.Name, Config: p.c.Config, HostConfig: p.c.Host})
		if err != nil {
			return fmt.Errorf("create %s: %w", p.c.Name, err)
		}
		if _, err := s.C.ContainerStart(ctx, res.ID, client.ContainerStartOptions{}); err != nil {
			return fmt.Errorf("start %s: %w", p.c.Name, err)
		}
	}
	return s.waitBroker(ctx)
}

// Down stops and removes the stack's containers. Volumes, and with them
// the audit log and state, are kept. Unless force, it refuses while busy
// reports work in flight: with adimd gone, nothing enforces time limits.
func (s *Stack) Down(ctx context.Context, busy Busy, force bool) error {
	items, err := s.list(ctx, "")
	if err != nil {
		return err
	}
	if len(items) == 0 {
		s.say("nothing is running")
		return nil
	}
	if !force && busy != nil {
		b, err := busy(ctx)
		if err != nil {
			return fmt.Errorf("check for running engagements: %w", err)
		}
		if b {
			return errors.New("an engagement has workers, a PM or checks running, and nothing would enforce their limits; suspend them first, or pass -force")
		}
	}
	// adimd last: it stops gracefully and the proxy reaches it until then.
	slices.SortFunc(items, func(a, b container.Summary) int {
		return strings.Compare(nameOf(b), nameOf(a))
	})
	for _, it := range items {
		s.say("stopping %s", nameOf(it))
		if err := s.remove(ctx, it.ID); err != nil {
			return err
		}
	}
	return nil
}

// ContainerStatus is one of the stack's containers.
type ContainerStatus struct {
	Name  string
	Mode  Mode
	State string
	Image string
}

// Status lists the stack's containers.
func (s *Stack) Status(ctx context.Context) ([]ContainerStatus, error) {
	items, err := s.list(ctx, "")
	if err != nil {
		return nil, err
	}
	out := make([]ContainerStatus, 0, len(items))
	for _, it := range items {
		out = append(out, ContainerStatus{Name: nameOf(it), Mode: Mode(it.Labels[LabelMode]), State: string(it.State), Image: it.Image})
	}
	slices.SortFunc(out, func(a, b ContainerStatus) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func nameOf(c container.Summary) string {
	if len(c.Names) == 0 {
		return c.ID
	}
	return strings.TrimPrefix(c.Names[0], "/")
}

// list returns the stack's containers, of mode m or of any mode.
func (s *Stack) list(ctx context.Context, m Mode) ([]container.Summary, error) {
	f := make(client.Filters)
	if m == "" {
		f.Add("label", LabelMode)
	} else {
		f.Add("label", LabelMode+"="+string(m))
	}
	res, err := s.C.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: f})
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	return res.Items, nil
}

// checkOthers refuses to start while the other mode's stack, or one from
// deploy/compose.yaml, holds the names and the port.
func (s *Stack) checkOthers(ctx context.Context, m Mode) error {
	items, err := s.list(ctx, "")
	if err != nil {
		return err
	}
	for _, it := range items {
		if other := Mode(it.Labels[LabelMode]); other != m {
			return fmt.Errorf("the %s stack is running (%s); run `adim down` first", other, nameOf(it))
		}
	}
	res, err := s.C.ContainerList(ctx, client.ContainerListOptions{All: true, Filters: make(client.Filters).Add("label", "com.docker.compose.project=adim")})
	if err != nil {
		return fmt.Errorf("list containers: %w", err)
	}
	if len(res.Items) > 0 {
		names := make([]string, len(res.Items))
		for i, it := range res.Items {
			names[i] = nameOf(it)
		}
		return fmt.Errorf("containers from deploy/compose.yaml exist (%s); remove them with `docker compose -p adim down` (volumes, and so your audit log, are kept)", strings.Join(names, ", "))
	}
	return nil
}

// isLocal reports whether ref is an image `make images` builds, which is
// never pulled.
func isLocal(ref string) bool {
	return strings.HasPrefix(ref, "adim/") && strings.HasSuffix(ref, ":dev")
}

// ensureImages pulls what is missing and returns each ref's image ID.
func (s *Stack) ensureImages(ctx context.Context, im Images) (map[string]string, error) {
	ids := map[string]string{}
	for _, ref := range []string{im.Broker, im.Proxy, im.Agent, im.Gitleaks} {
		res, err := s.C.ImageInspect(ctx, ref)
		if err == nil {
			ids[ref] = res.ID
			continue
		}
		if !cerrdefs.IsNotFound(err) {
			return nil, fmt.Errorf("inspect image %s: %w", ref, err)
		}
		if isLocal(ref) {
			return nil, fmt.Errorf("image %s is missing; build it with `make images`", ref)
		}
		s.say("pulling %s", ref)
		resp, err := s.C.ImagePull(ctx, ref, client.ImagePullOptions{})
		if err != nil {
			return nil, fmt.Errorf("pull %s: %w", ref, err)
		}
		err = resp.Wait(ctx)
		_ = resp.Close()
		if err != nil {
			return nil, fmt.Errorf("pull %s: %w", ref, err)
		}
		if res, err = s.C.ImageInspect(ctx, ref); err != nil {
			return nil, fmt.Errorf("inspect image %s after pulling: %w", ref, err)
		}
		ids[ref] = res.ID
	}
	return ids, nil
}

func (s *Stack) ensureNetwork(ctx context.Context, m Mode) error {
	_, err := s.C.NetworkInspect(ctx, NetworkName, client.NetworkInspectOptions{})
	if err == nil {
		return nil
	}
	if !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("inspect network %s: %w", NetworkName, err)
	}
	if _, err := s.C.NetworkCreate(ctx, NetworkName, client.NetworkCreateOptions{Driver: "bridge", Labels: map[string]string{LabelMode: string(m)}}); err != nil {
		return fmt.Errorf("create network %s: %w", NetworkName, err)
	}
	return nil
}

// fillVolume writes files into volume through a container that is
// created from image (which needs no shell) but never started.
func (s *Stack) fillVolume(ctx context.Context, volume, image string, files []file) error {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		hdr := &tar.Header{Name: f.name, Mode: f.mode, Size: int64(len(f.data)), Uid: f.uid, Gid: f.uid, ModTime: time.Unix(0, 0)}
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("fill %s: %w", volume, err)
		}
		if _, err := tw.Write(f.data); err != nil {
			return fmt.Errorf("fill %s: %w", volume, err)
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("fill %s: %w", volume, err)
	}
	res, err := s.C.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{Image: image, Labels: map[string]string{"adim.fill": volume}},
		HostConfig: &container.HostConfig{
			Mounts:      []mount.Mount{{Type: mount.TypeVolume, Source: volume, Target: "/v"}},
			NetworkMode: "none",
		},
	})
	if err != nil {
		return fmt.Errorf("fill %s: %w", volume, err)
	}
	defer func() {
		_, _ = s.C.ContainerRemove(context.WithoutCancel(ctx), res.ID, client.ContainerRemoveOptions{Force: true})
	}()
	if _, err := s.C.CopyToContainer(ctx, res.ID, client.CopyToContainerOptions{DestinationPath: "/v", Content: &buf}); err != nil {
		return fmt.Errorf("fill %s: %w", volume, err)
	}
	return nil
}

func (s *Stack) remove(ctx context.Context, id string) error {
	timeout := 40 // adimd's own shutdown allows 30s
	if _, err := s.C.ContainerStop(ctx, id, client.ContainerStopOptions{Timeout: &timeout}); err != nil && !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("stop %s: %w", id, err)
	}
	if _, err := s.C.ContainerRemove(ctx, id, client.ContainerRemoveOptions{}); err != nil && !cerrdefs.IsNotFound(err) {
		return fmt.Errorf("remove %s: %w", id, err)
	}
	return nil
}

// waitBroker waits until adimd answers HTTP; any answer, 401 included,
// means it is up.
func (s *Stack) waitBroker(ctx context.Context) error {
	if s.BrokerURL == "" {
		return nil
	}
	hc := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(60 * time.Second)
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.BrokerURL+"/v1/engagements", nil)
		if err != nil {
			return err
		}
		resp, err := hc.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			s.say("adimd is ready at %s", s.BrokerURL)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("adimd did not answer at %s within a minute; see `docker logs %s`", s.BrokerURL, BrokerName)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}
