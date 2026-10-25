//go:build !integration

// The static half of invariant 8 reads the module's source, which only
// unit test runs have; the integration binary runs without it.

package engagement

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// gitWriteCommands are git subcommands that can change a repository.
var gitWriteCommands = map[string]bool{
	"hash-object": true, "update-index": true, "write-tree": true, "commit-tree": true, "update-ref": true,
	"commit": true, "push": true, "fetch": true, "checkout": true, "switch": true, "reset": true, "merge": true,
	"rebase": true, "cherry-pick": true, "am": true, "apply": true, "branch": true, "tag": true, "worktree": true,
	"symbolic-ref": true, "gc": true, "prune": true, "replace": true, "notes": true, "stash": true, "clone": true,
}

// TestInvariant8Static: only internal/promote runs git commands that can
// write to a repo, only Service.Promote calls it, and nothing else in the
// module can run programs at all except the read-only export and the
// agent inside its container.
func TestInvariant8Static(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	execAllowed := map[string]bool{
		"internal/sandbox/git.go":     true, // rev-parse and archive only
		"internal/promote/promote.go": true,
		"internal/agent/tools.go":     true, // runs inside the worker container
	}
	fset := token.NewFileSet()
	seen := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "examples" || d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".")) && p != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		seen++
		runsPrograms := false
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if path == "os/exec" {
				runsPrograms = true
				if !execAllowed[rel] {
					t.Errorf("%s imports os/exec", rel)
				}
			}
			if path == "github.com/lawi22/adim/internal/promote" && rel != "internal/engagement/review.go" {
				t.Errorf("%s imports internal/promote", rel)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				// Only a file that can run programs can run git.
				s, err := strconv.Unquote(n.Value)
				if err == nil && runsPrograms && gitWriteCommands[s] && rel != "internal/promote/promote.go" {
					t.Errorf("%s: git write command %q outside internal/promote", fset.Position(n.Pos()), s)
				}
			case *ast.FuncDecl:
				if rel == "internal/engagement/review.go" && n.Name.Name != "Promote" && callsPromoteCommit(n) {
					t.Errorf("%s calls promote.Commit; only Service.Promote may", n.Name.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 50 {
		t.Fatalf("only %d files scanned; the walk is broken", seen)
	}
}

func callsPromoteCommit(fn *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "promote" && sel.Sel.Name == "Commit" {
				found = true
			}
		}
		return true
	})
	return found
}
