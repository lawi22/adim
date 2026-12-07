package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/moby/moby/client"

	"github.com/lawi22/adim/internal/engine"
	"github.com/lawi22/adim/internal/stack"
)

const demoGuide = `
The demo stack is up: a scripted PM and workers (no API key, no model
calls) and the toy repo, a Go module with an off-by-one, in %s.
Open the link below in your browser, then:
  1. New engagement on toy-repo; describe the bug, e.g.
     "Users lose the last page of results."
  2. Start the PM, then approve the workers it proposes.
  3. Read the review: the checks, the diff, the PM's cited report.
     Reject once with feedback, then promote iteration 2.
The demo has its own volumes; your real stack and audit log are untouched.
Stop it with ` + "`adim down`" + `.
`

func demoCmd(args []string, rio IO) error {
	flags := newFlags("demo", rio)
	images := flags.String("images", defaultImages(), "`which` images: release (this binary's) or local (`make images`)")
	noUI := flags.Bool("no-ui", false, "start the demo stack only")
	if pos, err := parseArgs(flags, args); err != nil || len(pos) != 0 {
		return errUsage
	}
	im, err := stack.Select(*images)
	if err != nil {
		return err
	}
	home, err := adimHome(rio)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(home, "token")); errors.Is(err, fs.ErrNotExist) {
		if err := initCmd(nil, rio); err != nil {
			return err
		}
	}
	// The demo's repo is ours to replace on every run.
	demoDir := filepath.Join(home, "demo")
	repoDir := filepath.Join(demoDir, stack.DemoRepoName)
	if err := os.RemoveAll(demoDir); err != nil {
		return fmt.Errorf("reset %s: %w", demoDir, err)
	}
	if err := os.MkdirAll(repoDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", repoDir, err)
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
		Mode:         stack.Demo,
		Images:       im,
		DockerSocket: engine.BrokerSocket(eng.Host, info.Info.OperatingSystem, engine.GOOS),
		Scripted:     "toy-fix",
	}
	sec, err := loadSecrets(rio, &o)
	if err != nil {
		return err
	}
	if err := newStack(eng, rio).Demo(ctx, o, sec, repoDir, os.Getuid(), os.Getgid()); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(rio.Out, demoGuide, repoDir)
	if *noUI {
		return nil
	}
	return serveUI(rio, "127.0.0.1:7301", "")
}
