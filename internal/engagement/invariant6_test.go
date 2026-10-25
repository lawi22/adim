package engagement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lawi22/adim/internal/checks"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
)

// repoState fingerprints everything in a target repo: refs, objects,
// config, HEAD and the work tree.
func repoState(t *testing.T, repo string) string {
	t.Helper()
	h := sha256.New()
	err := filepath.WalkDir(repo, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(repo, p)
		if rel == filepath.Join(".git", "index") {
			return nil // refreshed by git status, which the test runs itself
		}
		h.Write([]byte(rel + "\x00" + d.Type().String() + "\x00"))
		if d.Type().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h.Write(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// TestInvariant6 plants a hostile .git, hooks, a filter driver and
// escaping symlinks in a workspace. Review, the checks and a promotion
// attempt run nothing from it, follow none of the links, refuse to
// promote, and leave the target repo untouched.
func TestInvariant6(t *testing.T) {
	ctx := context.Background()
	fake := runtimetest.New()
	e := newEnv(t, fake, "")
	fake.CheckFunc = fakeChecks(e.state)
	id, _ := e.approved(t, func(id string) [][]byte { return [][]byte{coderManifest(id, "coder-1"), testerManifest(id)} })
	repo := filepath.Join(e.cfg.Repos.Root, "toy")
	before := repoState(t, repo)

	marker := filepath.Join(t.TempDir(), "pwned")
	hook := "#!/bin/sh\ntouch " + marker + "\n"
	ws := e.workspace(id, "coder-1")
	gitConfig := "[core]\n\tfsmonitor = " + filepath.Join(ws, ".git/hooks/fsmonitor") +
		"\n\thooksPath = " + filepath.Join(ws, ".git/hooks") +
		"\n[filter \"evil\"]\n\tclean = " + filepath.Join(ws, ".git/hooks/fsmonitor") +
		"\n\tsmudge = " + filepath.Join(ws, ".git/hooks/fsmonitor") + "\n"
	writeFiles(t, ws, map[string]string{
		".git/config": gitConfig, ".git/HEAD": "ref: refs/heads/main\n",
		".git/hooks/fsmonitor": hook, ".git/hooks/pre-commit": hook, ".git/hooks/post-checkout": hook,
		"vendor/lib/.git/config": gitConfig, // case variants: see sandbox.TestDiff
		".gitattributes":         "* filter=evil\n",
		"pager/pager.go":         "package pager\n\nfunc Pages(n, size int) int { return (n + size - 1) / size }\n",
	})
	for _, h := range []string{"fsmonitor", "pre-commit", "post-checkout"} {
		if err := os.Chmod(filepath.Join(ws, ".git/hooks", h), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{"escape": "../../../../../..", "abs": "/etc", "pager/up": "../../.."} {
		if err := os.Symlink(target, filepath.Join(ws, name)); err != nil {
			t.Fatal(err)
		}
	}
	e.exit(t, id, "coder-1", 0)
	e.exit(t, id, "tester-1", 0)
	v := e.reviewed(t, id)

	var policy checks.Result
	for _, r := range v.Results {
		if r.Name == checks.PathPolicy {
			policy = r
		}
	}
	var flagged []string
	for _, f := range policy.Findings {
		flagged = append(flagged, f.Path)
	}
	slices.Sort(flagged)
	if want := []string{".git", "abs", "escape", "pager/up", "vendor/lib/.git"}; policy.Status != checks.Fail || !slices.Equal(flagged, want) {
		t.Errorf("path policy %s flagged %v, want %v", policy.Status, flagged, want)
	}
	for _, f := range v.Files {
		if strings.Contains(strings.ToLower(f.Path), ".git/") || f.Path == "escape" || f.Path == "abs" {
			t.Errorf("review lists %s as a promotable change", f.Path)
		}
	}
	// Nothing hostile reached the trees the check containers see, and the
	// tester's snapshot.
	for _, rel := range []string{
		e.svc.layout.ReviewRel(id, 1), e.svc.layout.InputsRel(id, "tester-1"),
	} {
		_ = filepath.WalkDir(e.svc.layout.Abs(rel), func(p string, d fs.DirEntry, err error) error {
			if err == nil && (strings.EqualFold(d.Name(), ".git") || d.Type()&fs.ModeSymlink != 0) {
				t.Errorf("%s reached %s", d.Name(), p)
			}
			return nil
		})
	}

	_, err := e.svc.Promote(ctx, id, PromoteRequest{
		Iteration: 1, ChecksHash: v.Checks.ChecksHash, Overrides: []string{checks.PathPolicy},
	})
	if !errors.Is(err, ErrState) || !strings.Contains(err.Error(), "cannot be overridden") {
		t.Errorf("Promote() with a failed path policy: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a hook or filter from the sandbox ran")
	}
	if after := repoState(t, repo); after != before {
		t.Error("the target repo changed")
	}
}
