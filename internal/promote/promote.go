// Package promote writes promoted work into a target repo. It is the only
// code that writes to a target repo (invariant 8), and only the PO API
// reaches it.
//
// A promotion is a single new commit on a new branch, built with git
// plumbing from blobs: nothing is checked out, no hook or filter runs, and
// no existing branch is moved.
package promote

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
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/lawi22/adim/internal/sandbox"
)

// Identity is who a promotion commit is written as.
type Identity struct {
	Name, Email string
}

// DefaultIdentity is the author and committer of promotion commits. The
// PO's approval is in the trailers and the audit log.
var DefaultIdentity = Identity{Name: "Adim", Email: "adim@localhost"}

// Request is one promotion.
type Request struct {
	Repo    string // the trusted target repo
	Base    string // full commit ID the engagement started from
	Branch  string // new branch to create, e.g. adim/eng-0001
	Changes []sandbox.Sourced
	Message string
	Author  Identity
	Time    time.Time
}

var (
	branchRe = regexp.MustCompile(`^adim/eng-[0-9]{4,9}(-[0-9]{1,4})?$`)
	commitRe = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

// ErrBranchExists means the promotion branch is already there; it is
// never moved.
var ErrBranchExists = errors.New("branch already exists")

// Commit writes the change as one commit on top of Base and creates
// Branch pointing at it. It returns the commit ID.
func Commit(ctx context.Context, r Request) (string, error) {
	if !branchRe.MatchString(r.Branch) {
		return "", fmt.Errorf("promote: branch %q is not an adim branch", r.Branch)
	}
	if !commitRe.MatchString(r.Base) {
		return "", fmt.Errorf("promote: base %q is not a full commit ID", r.Base)
	}
	if r.Author == (Identity{}) {
		r.Author = DefaultIdentity
	}
	if r.Time.IsZero() {
		r.Time = time.Now()
	}
	ref := "refs/heads/" + r.Branch
	if _, err := run(ctx, r.Repo, nil, nil, "rev-parse", "--verify", "--quiet", "--end-of-options", ref); err == nil {
		return "", fmt.Errorf("promote: %s: %w", r.Branch, ErrBranchExists)
	}
	tmp, err := os.MkdirTemp("", "adim-promote-")
	if err != nil {
		return "", fmt.Errorf("promote: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	env := []string{"GIT_INDEX_FILE=" + filepath.Join(tmp, "index")}

	if _, err := run(ctx, r.Repo, env, nil, "read-tree", "--end-of-options", r.Base); err != nil {
		return "", fmt.Errorf("promote: read base tree: %w", err)
	}
	info, err := indexInfo(ctx, r.Repo, r.Changes)
	if err != nil {
		return "", err
	}
	if _, err := run(ctx, r.Repo, env, info, "update-index", "--replace", "-z", "--index-info"); err != nil {
		return "", fmt.Errorf("promote: update index: %w", err)
	}
	tree, err := run(ctx, r.Repo, env, nil, "write-tree")
	if err != nil {
		return "", fmt.Errorf("promote: write tree: %w", err)
	}
	date := fmt.Sprintf("%d +0000", r.Time.Unix())
	who := append(slices.Clone(env),
		"GIT_AUTHOR_NAME="+r.Author.Name, "GIT_AUTHOR_EMAIL="+r.Author.Email, "GIT_AUTHOR_DATE="+date,
		"GIT_COMMITTER_NAME="+r.Author.Name, "GIT_COMMITTER_EMAIL="+r.Author.Email, "GIT_COMMITTER_DATE="+date,
	)
	commit, err := run(ctx, r.Repo, who, strings.NewReader(r.Message), "commit-tree", tree, "-p", r.Base, "-F", "-")
	if err != nil {
		return "", fmt.Errorf("promote: commit: %w", err)
	}
	if !commitRe.MatchString(commit) {
		return "", fmt.Errorf("promote: unexpected commit ID %q", commit)
	}
	// An empty old value makes update-ref fail if the branch appeared in
	// the meantime, so an existing branch is never moved.
	if _, err := run(ctx, r.Repo, nil, nil, "update-ref", "-m", "adim promote", ref, commit, ""); err != nil {
		return "", fmt.Errorf("promote: create %s: %w", r.Branch, err)
	}
	return commit, nil
}

// indexInfo stores each new file as a blob and returns the update-index
// input: removals first, then additions.
func indexInfo(ctx context.Context, repo string, changes []sandbox.Sourced) (io.Reader, error) {
	var rm, add bytes.Buffer
	const zero = "0000000000000000000000000000000000000000"
	for _, c := range changes {
		if strings.ContainsRune(c.Path, 0) || strings.ContainsRune(c.Path, '\n') {
			return nil, fmt.Errorf("promote: invalid path %q", c.Path)
		}
		if c.Old != nil {
			fmt.Fprintf(&rm, "0 %s\t%s\x00", zero, c.Path)
		}
		if c.New == nil {
			continue
		}
		var content []byte
		mode := "100644"
		switch c.New.Kind {
		case sandbox.KindSymlink:
			content, mode = []byte(c.New.Target), "120000"
		case sandbox.KindFile:
			b, err := sandbox.ReadChanged(c)
			if err != nil {
				return nil, fmt.Errorf("promote: %w", err)
			}
			content = b
			if c.New.Exec {
				mode = "100755"
			}
		default:
			return nil, fmt.Errorf("promote: %s: unsupported kind %q", c.Path, c.New.Kind)
		}
		blob, err := run(ctx, repo, nil, bytes.NewReader(content), "hash-object", "-w", "--no-filters", "--stdin")
		if err != nil {
			return nil, fmt.Errorf("promote: store %s: %w", c.Path, err)
		}
		fmt.Fprintf(&add, "%s %s\t%s\x00", mode, blob, c.Path)
	}
	return io.MultiReader(&rm, &add), nil
}

// run runs git on the trusted target repo with hooks, fsmonitor, and
// system and global config disabled, and returns its trimmed output.
func run(ctx context.Context, repo string, env []string, stdin io.Reader, args ...string) (string, error) {
	full := append([]string{
		"-C", repo,
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "safe.directory=" + repo,
		"-c", "protocol.allow=never",
	}, args...)
	cmd := exec.CommandContext(ctx, "git", full...) //nolint:gosec // G204: fixed plumbing subcommands; refs and IDs are validated.
	cmd.Env = append([]string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME=/nonexistent", "PATH=" + os.Getenv("PATH")}, env...)
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", errors.New(msg)
	}
	return strings.TrimSpace(stdout.String()), nil
}

// Trailers are the provenance a promotion commit carries.
type Trailers struct {
	Engagement string
	Workers    []string
	ApprovedBy string
	AuditHead  string
}

// Message builds a promotion commit message: a subject taken from the
// PO's brief, and the provenance trailers.
func Message(brief string, t Trailers) string {
	subject := ""
	for line := range strings.SplitSeq(brief, "\n") {
		if line = strings.TrimSpace(plain(line)); line != "" {
			subject = line
			break
		}
	}
	if subject == "" {
		subject = "Adim engagement " + t.Engagement
	}
	if r := []rune(subject); len(r) > 72 {
		subject = strings.TrimSpace(string(r[:71])) + "…"
	}
	return fmt.Sprintf("%s\n\nPromoted by the PO from Adim engagement %s.\n\nAdim-Engagement: %s\nAdim-Workers: %s\nAdim-Approved-By: %s\nAdim-Audit-Head: %s\n",
		subject, t.Engagement, t.Engagement, strings.Join(t.Workers, ", "), t.ApprovedBy, t.AuditHead)
}

// plain drops control and format characters.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}
