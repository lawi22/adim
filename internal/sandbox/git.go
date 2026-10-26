package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	repoNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	revRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/~^-]{0,127}$`)
	commitRe   = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

// Repos locates PO-owned target repositories under a root directory.
// They are trusted: only promoted work ever reaches them.
type Repos struct {
	Root string
}

// Path returns the directory of the repo called name.
func (r Repos) Path(name string) (string, error) {
	if !repoNameRe.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("repo name %q is invalid: want letters, digits, '.', '_' and '-'", name)
	}
	p := filepath.Join(r.Root, name)
	if fi, err := os.Stat(p); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("repo %q not found under %s", name, r.Root)
	}
	return p, nil
}

// List returns the names of the git repos directly under the root, the
// ones Path accepts. A repo is a directory holding .git.
func (r Repos) List() ([]string, error) {
	entries, err := os.ReadDir(r.Root)
	if err != nil {
		return nil, fmt.Errorf("list repos under %s: %w", r.Root, err)
	}
	names := []string{}
	for _, e := range entries {
		if !e.IsDir() || !repoNameRe.MatchString(e.Name()) || strings.Contains(e.Name(), "..") {
			continue
		}
		if _, err := os.Stat(filepath.Join(r.Root, e.Name(), ".git")); err == nil {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// git runs git on a trusted repo with hooks, fsmonitor, and system and
// global config disabled.
func git(ctx context.Context, repo string, stdout io.Writer, args ...string) error {
	full := append([]string{
		"-C", repo,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "safe.directory=" + repo,
		"-c", "protocol.allow=never",
	}, args...)
	cmd := exec.CommandContext(ctx, "git", full...) //nolint:gosec // G204: fixed git subcommands; revisions are validated and follow --end-of-options.
	cmd.Env = []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME=/nonexistent", "PATH=" + os.Getenv("PATH")}
	var stderr bytes.Buffer
	cmd.Stdout = stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

// ResolveCommit returns the full commit ID that rev names in repo.
func ResolveCommit(ctx context.Context, repo, rev string) (string, error) {
	if !revRe.MatchString(rev) {
		return "", fmt.Errorf("revision %q is invalid", rev)
	}
	var out bytes.Buffer
	if err := git(ctx, repo, &out, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}"); err != nil {
		return "", fmt.Errorf("resolve %q: %w", rev, err)
	}
	commit := strings.TrimSpace(out.String())
	if !commitRe.MatchString(commit) {
		return "", fmt.Errorf("resolve %q: unexpected output %q", rev, commit)
	}
	return commit, nil
}

// ExportCommit writes the tree of commit in repo into dir, without .git.
func ExportCommit(ctx context.Context, repo, commit, dir string) error {
	if !commitRe.MatchString(commit) {
		return fmt.Errorf("commit %q is not a full commit ID", commit)
	}
	pr, pw := io.Pipe()
	errc := make(chan error, 1)
	go func() {
		err := git(ctx, repo, pw, "archive", "--format=tar", "--end-of-options", commit)
		_ = pw.CloseWithError(err)
		errc <- err
	}()
	extractErr := ExtractTar(pr, dir)
	if extractErr == nil {
		_, _ = io.Copy(io.Discard, pr) // let git finish writing the tar padding
	}
	_ = pr.CloseWithError(extractErr)
	if gitErr := <-errc; gitErr != nil {
		return fmt.Errorf("git archive %s: %w", commit, gitErr)
	}
	if extractErr != nil {
		return fmt.Errorf("export %s: %w", commit, extractErr)
	}
	return nil
}
