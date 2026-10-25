package promote

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lawi22/adim/internal/sandbox"
)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=po", "GIT_AUTHOR_EMAIL=po@example.com",
		"GIT_COMMITTER_NAME=po", "GIT_COMMITTER_EMAIL=po@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if target, ok := strings.CutPrefix(body, "->"); ok {
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			continue
		}
		perm := os.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") {
			perm = 0o755
		}
		if err := os.WriteFile(p, []byte(body), perm); err != nil {
			t.Fatal(err)
		}
	}
}

// fixture makes a target repo with one commit and a workspace that edits,
// adds, deletes, replaces a file by a directory and adds a symlink.
func fixture(t *testing.T) (repo, base string, changes []sandbox.Sourced) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo = t.TempDir()
	git(t, repo, "init", "-q", "-b", "main")
	write(t, repo, map[string]string{"a.go": "package a\n", "gone.txt": "bye\n", "dir": "was a file\n"})
	git(t, repo, "add", "-A")
	git(t, repo, "commit", "-q", "-m", "base")
	base = git(t, repo, "rev-parse", "HEAD")

	baseDir, ws := t.TempDir(), t.TempDir()
	write(t, baseDir, map[string]string{"a.go": "package a\n", "gone.txt": "bye\n", "dir": "was a file\n"})
	write(t, ws, map[string]string{"a.go": "package a // fixed\n", "dir/new.go": "package dir\n", "run.sh": "#!/bin/sh\n", "link": "->a.go"})
	bt, err := sandbox.Scan(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	wt, err := sandbox.Scan(ws)
	if err != nil {
		t.Fatal(err)
	}
	changes, conflicts := sandbox.Merge(map[string]*sandbox.TreeDiff{"coder-1": sandbox.Diff(bt, wt)}, map[string]string{"coder-1": ws})
	if len(conflicts) != 0 {
		t.Fatal(conflicts)
	}
	return repo, base, changes
}

func TestCommit(t *testing.T) {
	repo, base, changes := fixture(t)
	headBefore, statusBefore := git(t, repo, "rev-parse", "HEAD"), git(t, repo, "status", "--porcelain")
	msg := Message("Users lose the last page.\nMore detail.", Trailers{
		Engagement: "eng-0001", Workers: []string{"coder-1", "tester-1"}, ApprovedBy: "po", AuditHead: "41ab",
	})
	commit, err := Commit(context.Background(), Request{
		Repo: repo, Base: base, Branch: "adim/eng-0001", Changes: changes, Message: msg, Time: time.Unix(1_800_000_000, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := git(t, repo, "rev-parse", "adim/eng-0001"); got != commit {
		t.Errorf("branch at %s, want %s", got, commit)
	}
	if parent := git(t, repo, "rev-parse", commit+"^"); parent != base {
		t.Errorf("parent %s, want the base %s", parent, base)
	}
	files := git(t, repo, "ls-tree", "-r", "--format=%(objectmode) %(path)", commit)
	want := "100644 a.go\n100644 dir/new.go\n120000 link\n100755 run.sh"
	if files != want {
		t.Errorf("tree:\n%s\nwant\n%s", files, want)
	}
	if got := git(t, repo, "show", commit+":a.go"); got != "package a // fixed" {
		t.Errorf("a.go = %q", got)
	}
	trailers := git(t, repo, "log", "-1", "--format=%(trailers:only,unfold)", commit)
	for _, want := range []string{"Adim-Engagement: eng-0001", "Adim-Workers: coder-1, tester-1", "Adim-Approved-By: po", "Adim-Audit-Head: 41ab"} {
		if !strings.Contains(trailers, want) {
			t.Errorf("trailers %q lack %q", trailers, want)
		}
	}
	if subject := git(t, repo, "log", "-1", "--format=%s", commit); subject != "Users lose the last page." {
		t.Errorf("subject = %q", subject)
	}
	// Nothing else moved: HEAD, the checked-out branch and the work tree.
	if git(t, repo, "rev-parse", "HEAD") != headBefore || git(t, repo, "status", "--porcelain") != statusBefore {
		t.Error("promotion touched HEAD or the work tree")
	}

	// The branch is never moved.
	_, err = Commit(context.Background(), Request{Repo: repo, Base: base, Branch: "adim/eng-0001", Changes: changes, Message: msg})
	if !errors.Is(err, ErrBranchExists) {
		t.Errorf("second promotion: %v, want ErrBranchExists", err)
	}
	if git(t, repo, "rev-parse", "adim/eng-0001") != commit {
		t.Error("the branch moved")
	}
}

func TestCommitRejects(t *testing.T) {
	repo, base, changes := fixture(t)
	tests := []struct {
		name string
		req  Request
	}{
		{"not an adim branch", Request{Repo: repo, Base: base, Branch: "main"}},
		{"ref injection", Request{Repo: repo, Base: base, Branch: "adim/eng-0001/../../main"}},
		{"short base", Request{Repo: repo, Base: base[:12], Branch: "adim/eng-0002"}},
	}
	for _, tt := range tests {
		if _, err := Commit(context.Background(), tt.req); err == nil {
			t.Errorf("%s: accepted", tt.name)
		}
	}
	// Content that changed after the review is refused.
	if err := os.WriteFile(filepath.Join(changes[0].Dir, "a.go"), []byte("package a // swapped\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Commit(context.Background(), Request{Repo: repo, Base: base, Branch: "adim/eng-0003", Changes: changes, Message: "x\n"}); err == nil {
		t.Error("promoted content that changed after review")
	}
	if out := git(t, repo, "branch", "--list", "adim/*"); out != "" {
		t.Errorf("a refused promotion created %s", out)
	}
}

func TestMessage(t *testing.T) {
	long := strings.Repeat("x", 100)
	tests := []struct{ brief, subject string }{
		{"Fix it\nplease", "Fix it"},
		{"\n\n  Title  \n", "Title"},
		{"", "Adim engagement eng-0001"},
		{"bad\x1b[31m title", "bad[31m title"},
		{long, strings.Repeat("x", 71) + "…"},
	}
	for _, tt := range tests {
		m := Message(tt.brief, Trailers{Engagement: "eng-0001", Workers: []string{"coder-1"}, ApprovedBy: "po", AuditHead: "h"})
		if got := strings.SplitN(m, "\n", 2)[0]; got != tt.subject {
			t.Errorf("Message(%q) subject = %q, want %q", tt.brief, got, tt.subject)
		}
	}
}
