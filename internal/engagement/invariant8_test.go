package engagement

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
)

// TestInvariant8Lifecycle runs an engagement through everything but
// promotion and checks the target repo did not change at all; then a
// promotion adds exactly one branch and moves nothing else.
func TestInvariant8Lifecycle(t *testing.T) {
	ctx := context.Background()
	fake := runtimetest.New()
	e := newEnv(t, fake, "")
	fake.CheckFunc = fakeChecks(e.state)
	repo := filepath.Join(e.cfg.Repos.Root, "toy")
	before := repoState(t, repo)

	id, _ := e.approved(t, func(id string) [][]byte { return [][]byte{coderManifest(id, "coder-1"), testerManifest(id)} })
	writeFiles(t, e.workspace(id, "coder-1"), map[string]string{"pager/pager.go": "package pager // changed\n"})
	e.exit(t, id, "coder-1", 0)
	e.exit(t, id, "tester-1", 0)
	e.reviewed(t, id)
	if _, err := e.svc.Reject(ctx, id, "again"); err != nil {
		t.Fatal(err)
	}
	e.exit(t, id, "coder-1", 0)
	e.exit(t, id, "tester-1", 0)
	e.reviewed(t, id)
	if _, err := e.svc.Close(ctx, id); err != nil {
		t.Fatal(err)
	}
	if repoState(t, repo) != before {
		t.Fatal("an engagement that was never promoted changed the target repo")
	}

	refs := gitOut(t, repo, "for-each-ref", "--format=%(refname) %(objectname)")
	head := gitOut(t, repo, "rev-parse", "HEAD")
	id2, _ := e.approved(t, func(id string) [][]byte { return [][]byte{coderManifest(id, "coder-1")} })
	writeFiles(t, e.workspace(id2, "coder-1"), map[string]string{"pager/pager.go": "package pager // fixed\n"})
	e.exit(t, id2, "coder-1", 0)
	v := e.reviewed(t, id2)
	en, err := e.svc.Promote(ctx, id2, PromoteRequest{Iteration: 1, ChecksHash: v.Checks.ChecksHash})
	if err != nil {
		t.Fatal(err)
	}
	want := refs + "\nrefs/heads/adim/" + id2 + " " + en.Promotion.Commit
	if got := gitOut(t, repo, "for-each-ref", "--format=%(refname) %(objectname)"); got != sortedLines(want) {
		t.Errorf("refs after promotion:\n%s\nwant\n%s", got, sortedLines(want))
	}
	if gitOut(t, repo, "rev-parse", "HEAD") != head || gitOut(t, repo, "status", "--porcelain") != "" {
		t.Error("promotion moved HEAD or touched the work tree")
	}
	if _, err := e.svc.Close(ctx, id2); err == nil {
		t.Error("a promoted engagement was closed twice")
	}
	var promoted int
	for _, ev := range e.events(t, id2) {
		if ev == audit.ActorPO+" engagement.promoted" {
			promoted++
		}
	}
	if promoted != 1 {
		t.Errorf("%d engagement.promoted events, want 1", promoted)
	}
}

func sortedLines(s string) string {
	lines := strings.Split(s, "\n")
	for i := 1; i < len(lines); i++ {
		for j := i; j > 0 && lines[j] < lines[j-1]; j-- {
			lines[j], lines[j-1] = lines[j-1], lines[j]
		}
	}
	return strings.Join(lines, "\n")
}
