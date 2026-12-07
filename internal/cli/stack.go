package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"text/tabwriter"

	"github.com/moby/moby/client"

	"github.com/lawi22/adim/internal/engine"
	"github.com/lawi22/adim/internal/stack"
)

func registry(rio IO) (stack.Registry, error) {
	home, err := adimHome(rio)
	if err != nil {
		return stack.Registry{}, err
	}
	return stack.Registry{File: filepath.Join(home, "repos.json")}, nil
}

func repoCmd(args []string, rio IO) error {
	if len(args) == 0 {
		return errUsage
	}
	reg, err := registry(rio)
	if err != nil {
		return err
	}
	switch args[0] {
	case "add":
		fs := newFlags("repo add", rio)
		name := fs.String("name", "", "the `name` engagements use (default: the folder's name)")
		pos, err := parseArgs(fs, args[1:])
		if err != nil || len(pos) != 1 {
			return errUsage
		}
		r, err := reg.Add(pos[0], *name)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(rio.Out, "connected %s as %q; run `adim up` to let adimd see it\n", r.Path, r.Name)
		return err
	case "list":
		if len(args) != 1 {
			return errUsage
		}
		repos, err := reg.List()
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(rio.Out, 0, 4, 2, ' ', 0)
		for _, r := range repos {
			_, _ = fmt.Fprintf(tw, "%s\t%s\n", r.Name, r.Path)
		}
		return tw.Flush()
	case "remove":
		if len(args) != 2 {
			return errUsage
		}
		if err := reg.Remove(args[1]); err != nil {
			return err
		}
		_, err := fmt.Fprintf(rio.Out, "disconnected %q; run `adim up` to apply\n", args[1])
		return err
	default:
		return errUsage
	}
}

// findEngine looks for a running Docker-compatible engine.
func findEngine(ctx context.Context, rio IO) (*engine.Engine, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("find home directory: %w", err)
	}
	return engine.Find(ctx, engine.Env{Getenv: rio.Getenv, Home: home})
}

func newStack(e *engine.Engine, rio IO) *stack.Stack {
	addr := rio.Getenv("ADIM_ADDR")
	if addr == "" {
		addr = defaultAddr
	}
	return &stack.Stack{C: e.Client, Log: rio.Out, BrokerURL: addr}
}

// busy asks adimd whether an engagement is active. A broker that does not
// answer has nothing in flight it could keep watching.
func busy(rio IO) stack.Busy {
	return func(ctx context.Context) (bool, error) {
		c, err := newClient(rio)
		if err != nil {
			return false, err
		}
		list, err := c.List(ctx)
		if err != nil {
			var op *net.OpError
			if errors.As(err, &op) {
				return false, nil
			}
			return false, err
		}
		for _, e := range list {
			if e.Active() {
				return true, nil
			}
		}
		return false, nil
	}
}

// readSecret reads a file under ADIM_HOME; absent is not an error when
// optional. Secret files must not be readable by others.
func readSecret(home, name string, optional, private bool) ([]byte, error) {
	path := filepath.Join(home, name)
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) && optional {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if private && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is mode %o; it must not be readable by others (chmod 600)", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the PO's own files in ADIM_HOME.
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return b, nil
}

func loadSecrets(rio IO, o *stack.Options) (stack.Secrets, error) {
	home, err := adimHome(rio)
	if err != nil {
		return stack.Secrets{}, err
	}
	var sec stack.Secrets
	if sec.TokenHash, err = readSecret(home, stack.TokenHashFile, false, false); err != nil {
		return sec, fmt.Errorf("%w (run `adim init`)", err)
	}
	if o.WitnessURL != "" {
		if sec.AnchorKey, err = readSecret(home, stack.AnchorKeyFile, false, true); err != nil {
			return sec, err
		}
		if sec.WitnessKey, err = readSecret(home, stack.WitnessKeyFile, false, false); err != nil {
			return sec, err
		}
	}
	if o.NeedsKey() {
		if sec.APIKey, err = readSecret(home, stack.APIKeyFile, true, true); err != nil {
			return sec, err
		}
	}
	return sec, nil
}

func defaultImages() string {
	if stack.HasRelease() {
		return "release"
	}
	return "local"
}

func upCmd(args []string, rio IO) error {
	fs := newFlags("up", rio)
	images := fs.String("images", defaultImages(), "`which` images: release (this binary's) or local (`make images`)")
	scripted := fs.String("scripted", "", "replay the script `set` under the proxy image's /scripts instead of calling a model (development)")
	witness := fs.String("witness", rio.Getenv("ADIM_WITNESS_URL"), "witness `URL` adimd anchors its audit log to (default $ADIM_WITNESS_URL)")
	force := fs.Bool("force", false, "change the stack even if adimd cannot confirm nothing is running")
	if pos, err := parseArgs(fs, args); err != nil || len(pos) != 0 {
		return errUsage
	}
	im, err := stack.Select(*images)
	if err != nil {
		return err
	}
	reg, err := registry(rio)
	if err != nil {
		return err
	}
	repos, err := reg.List()
	if err != nil {
		return err
	}
	if err := stack.Check(repos); err != nil {
		return err
	}
	ctx := context.Background()
	eng, err := findEngine(ctx, rio)
	if err != nil {
		return err
	}
	defer func() { _ = eng.Client.Close() }()
	info, err := eng.Client.Info(ctx, client.InfoOptions{})
	if err != nil {
		return fmt.Errorf("engine info: %w", err)
	}
	_, _ = fmt.Fprintf(rio.Out, "engine: %s (%s)\n", eng.Host, eng.Source)
	o := stack.Options{
		Mode:         stack.Real,
		Images:       im,
		Repos:        repos,
		DockerSocket: engine.BrokerSocket(eng.Host, info.Info.OperatingSystem, engine.GOOS),
		Scripted:     *scripted,
		WitnessURL:   *witness,
	}
	sec, err := loadSecrets(rio, &o)
	if err != nil {
		return err
	}
	var b stack.Busy
	if !*force {
		b = busy(rio)
	}
	if err := newStack(eng, rio).Up(ctx, o, sec, b); err != nil {
		return err
	}
	if len(repos) == 0 {
		_, _ = fmt.Fprintln(rio.Out, "no repos connected yet: `adim repo add <path>`, then `adim up`")
	}
	return nil
}

func downCmd(args []string, rio IO) error {
	fs := newFlags("down", rio)
	force := fs.Bool("force", false, "stop even while engagements run (their limits go unenforced until `adim up`)")
	if pos, err := parseArgs(fs, args); err != nil || len(pos) != 0 {
		return errUsage
	}
	ctx := context.Background()
	eng, err := findEngine(ctx, rio)
	if err != nil {
		return err
	}
	defer func() { _ = eng.Client.Close() }()
	return newStack(eng, rio).Down(ctx, busy(rio), *force)
}

func statusCmd(args []string, rio IO) error {
	if len(args) != 0 {
		return errUsage
	}
	ctx := context.Background()
	eng, err := findEngine(ctx, rio)
	if err != nil {
		return err
	}
	defer func() { _ = eng.Client.Close() }()
	cs, err := newStack(eng, rio).Status(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(rio.Out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "engine:\t%s (%s)\n", eng.Host, eng.Source)
	if len(cs) == 0 {
		_, _ = fmt.Fprintf(tw, "stack:\tnot running (`adim up`, or `adim demo`)\n")
	} else {
		_, _ = fmt.Fprintf(tw, "stack:\t%s\n", cs[0].Mode)
		for _, c := range cs {
			_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\n", c.Name, c.State, c.Image)
		}
	}
	reg, err := registry(rio)
	if err != nil {
		return err
	}
	repos, err := reg.List()
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(tw, "repos:\t%d connected\n", len(repos))
	for _, r := range repos {
		_, _ = fmt.Fprintf(tw, "  %s\t%s\n", r.Name, r.Path)
	}
	home, err := adimHome(rio)
	if err != nil {
		return err
	}
	key := "not stored (`adim init -api-key-stdin`)"
	if _, err := os.Stat(filepath.Join(home, stack.APIKeyFile)); err == nil {
		key = "stored"
	}
	_, _ = fmt.Fprintf(tw, "API key:\t%s\n", key)
	return tw.Flush()
}
