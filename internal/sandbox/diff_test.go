package sandbox

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// tree writes files into a new directory. A value starting with "->" is a
// symlink target; a key ending in "*" is executable.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		perm := os.FileMode(0o644)
		if strings.HasSuffix(name, "*") {
			name, perm = strings.TrimSuffix(name, "*"), 0o755
		}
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
		if err := os.WriteFile(p, []byte(body), perm); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func scan(t *testing.T, dir string) *Tree {
	t.Helper()
	tr, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestDiff(t *testing.T) {
	base := map[string]string{
		"a.go": "package a\n", "keep.txt": "same\n", "gone.txt": "bye\n",
		"run.sh": "#!/bin/sh\n", "link": "->a.go",
	}
	tests := []struct {
		name    string
		ws      map[string]string
		changes []string // "status path", in path order
		issues  []string // path substrings
	}{
		{"unchanged", base, nil, nil},
		{"edit add delete", map[string]string{
			"a.go": "package a // fixed\n", "keep.txt": "same\n", "new/b.go": "package b\n",
			"run.sh": "#!/bin/sh\n", "link": "->a.go",
		}, []string{"modified a.go", "deleted gone.txt", "added new/b.go"}, nil},
		{"mode change", map[string]string{
			"a.go": "package a\n", "keep.txt": "same\n", "gone.txt": "bye\n", "run.sh*": "#!/bin/sh\n", "link": "->a.go",
		}, []string{"modified run.sh"}, nil},
		{"retargeted symlink", map[string]string{
			"a.go": "package a\n", "keep.txt": "same\n", "gone.txt": "bye\n", "run.sh": "#!/bin/sh\n", "link": "->keep.txt",
		}, []string{"modified link"}, nil},
		{"git dir and escaping links", map[string]string{
			"a.go": "package a\n", "keep.txt": "same\n", "gone.txt": "bye\n", "run.sh": "#!/bin/sh\n", "link": "->a.go",
			".git/config": "[core]\n\tfsmonitor = touch /tmp/pwned\n", "sub/.GIT/hooks/pre-commit": "x",
			"out": "->../../etc/passwd", "abs": "->/etc/passwd",
		}, nil, []string{".git", ".GIT", "out", "abs"}},
	}
	b := scan(t, tree(t, base))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := Diff(b, scan(t, tree(t, tt.ws)))
			var got []string
			for _, c := range d.Changes {
				got = append(got, string(c.Status)+" "+c.Path)
			}
			if strings.Join(got, ",") != strings.Join(tt.changes, ",") {
				t.Errorf("changes = %v, want %v", got, tt.changes)
			}
			if len(d.Issues) != len(tt.issues) {
				t.Fatalf("issues = %+v, want %v", d.Issues, tt.issues)
			}
			for _, want := range tt.issues {
				found := false
				for _, is := range d.Issues {
					found = found || strings.Contains(is.Path, want)
				}
				if !found {
					t.Errorf("no issue for %q in %+v", want, d.Issues)
				}
			}
		})
	}
}

func TestScanSpecialFile(t *testing.T) {
	dir := tree(t, map[string]string{"a": "x"})
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o644); err != nil {
		t.Skip("mkfifo:", err)
	}
	tr := scan(t, dir)
	if len(tr.Issues) != 1 || tr.Issues[0].Path != "fifo" || !strings.Contains(tr.Issues[0].Problem, "special") {
		t.Errorf("issues = %+v", tr.Issues)
	}
}

func TestTreeHash(t *testing.T) {
	a := scan(t, tree(t, map[string]string{"x": "1", "y/z": "2"}))
	b := scan(t, tree(t, map[string]string{"x": "1", "y/z": "2"}))
	c := scan(t, tree(t, map[string]string{"x": "1", "y/z": "3"}))
	if a.Hash() != b.Hash() || a.Hash() == c.Hash() {
		t.Error("tree hash does not track content")
	}
}

func TestMergeAndApply(t *testing.T) {
	baseDir := tree(t, map[string]string{"a": "1\n", "b": "2\n", "c": "3\n"})
	w1 := tree(t, map[string]string{"a": "one\n", "b": "2\n", "c": "3\n", "n": "new\n", "l": "->a"})
	w2 := tree(t, map[string]string{"a": "one\n", "b": "two\n", "c": "3\n"})
	w3 := tree(t, map[string]string{"a": "uno\n", "b": "2\n"})
	base := scan(t, baseDir)
	diffs := map[string]*TreeDiff{"w1": Diff(base, scan(t, w1)), "w2": Diff(base, scan(t, w2))}
	dirs := map[string]string{"w1": w1, "w2": w2, "w3": w3}
	merged, conflicts := Merge(diffs, dirs)
	if len(conflicts) != 0 || len(merged) != 4 {
		t.Fatalf("merged %d, conflicts %v", len(merged), conflicts)
	}
	dst := filepath.Join(t.TempDir(), "candidate")
	if err := CopyTree(baseDir, dst, -1, -1); err != nil {
		t.Fatal(err)
	}
	if err := Apply(dst, merged); err != nil {
		t.Fatal(err)
	}
	got := scan(t, dst)
	want := scan(t, tree(t, map[string]string{"a": "one\n", "b": "two\n", "c": "3\n", "n": "new\n", "l": "->a"}))
	if got.Hash() != want.Hash() {
		t.Errorf("applied tree differs: %v", got.Entries)
	}

	diffs["w3"] = Diff(base, scan(t, w3))
	if _, conflicts := Merge(diffs, dirs); len(conflicts) != 1 || conflicts[0].Path != "a" {
		t.Errorf("conflicts = %+v, want one on a", conflicts)
	}

	// Content that changed after the diff is refused.
	if err := os.WriteFile(filepath.Join(w1, "n"), []byte("swapped\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst2 := filepath.Join(t.TempDir(), "candidate")
	if err := CopyTree(baseDir, dst2, -1, -1); err != nil {
		t.Fatal(err)
	}
	if err := Apply(dst2, merged); err == nil || !strings.Contains(err.Error(), "changed since") {
		t.Errorf("Apply after a change: %v", err)
	}
}

func TestUnified(t *testing.T) {
	tests := []struct {
		name     string
		old, new string
		want     string
	}{
		{"one line", "a\nb\nc\n", "a\nB\nc\n", "--- a/f\n+++ b/f\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n"},
		{"added file", "", "x\n", "--- /dev/null\n+++ b/f\n@@ -0,0 +1 @@\n+x\n"},
		{"no newline", "a\n", "a", "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+a\n\\ No newline at end of file\n"},
		{"binary", "a\x00", "b\x00", "--- a/f\n+++ b/f\nbinary files differ\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var old []byte
			if tt.old != "" {
				old = []byte(tt.old)
			}
			if got := Unified("f", old, []byte(tt.new)); got != tt.want {
				t.Errorf("got\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// TestUnifiedRoundTrip applies generated diffs back to the old text.
func TestUnifiedRoundTrip(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 300 {
		a := randomLines(r, r.IntN(40))
		b := mutate(r, a)
		d := Unified("f", []byte(strings.Join(a, "")), []byte(strings.Join(b, "")))
		got, err := patch(a, d)
		if err != nil {
			t.Fatalf("case %d: %v\n%s", i, err, d)
		}
		if strings.Join(got, "") != strings.Join(b, "") {
			t.Fatalf("case %d: patch gives\n%q\nwant\n%q\ndiff:\n%s", i, got, b, d)
		}
	}
}

func randomLines(r *rand.Rand, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("line %d\n", r.IntN(8))
	}
	return out
}

func mutate(r *rand.Rand, a []string) []string {
	var b []string
	for _, l := range a {
		switch r.IntN(6) {
		case 0: // delete
		case 1:
			b = append(b, fmt.Sprintf("new %d\n", r.IntN(5)), l)
		case 2:
			b = append(b, fmt.Sprintf("changed %d\n", r.IntN(5)))
		default:
			b = append(b, l)
		}
	}
	if r.IntN(3) == 0 {
		b = append(b, "tail\n")
	}
	return b
}

// patch applies a unified diff with newline-terminated lines to a.
func patch(a []string, d string) ([]string, error) {
	lines := strings.Split(d, "\n")
	var out []string
	pos := 0
	for i := 2; i < len(lines); i++ {
		l := lines[i]
		if !strings.HasPrefix(l, "@@ ") {
			continue
		}
		rng := strings.Fields(l)[1][1:]
		start, _ := strconv.Atoi(strings.SplitN(rng, ",", 2)[0])
		if strings.HasSuffix(rng, ",0") {
			start++
		}
		for pos < start-1 {
			out = append(out, a[pos])
			pos++
		}
		for i+1 < len(lines) && lines[i+1] != "" && !strings.HasPrefix(lines[i+1], "@@") {
			i++
			body := lines[i][1:] + "\n"
			switch lines[i][0] {
			case ' ', '-':
				if pos >= len(a) || a[pos] != body {
					return nil, fmt.Errorf("context mismatch at line %d: %q", pos+1, body)
				}
				if lines[i][0] == ' ' {
					out = append(out, body)
				}
				pos++
			case '+':
				out = append(out, body)
			}
		}
	}
	return append(out, a[pos:]...), nil
}
