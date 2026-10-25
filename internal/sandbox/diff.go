package sandbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kind is what a tree entry is. Directories are implied by the paths
// below them, as in git.
type Kind string

// Entry kinds.
const (
	KindFile    Kind = "file"
	KindSymlink Kind = "symlink"
)

// Entry is one file or symlink in a tree.
type Entry struct {
	Kind   Kind   `json:"kind"`
	Exec   bool   `json:"exec,omitempty"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"` // files
	Target string `json:"target,omitempty"` // symlinks
}

// Status says how a path changed.
type Status string

// Change statuses.
const (
	Added    Status = "added"
	Modified Status = "modified"
	Deleted  Status = "deleted"
)

// Change is one path that differs between a baseline and a workspace.
type Change struct {
	Path   string `json:"path"`
	Status Status `json:"status"`
	Old    *Entry `json:"old,omitempty"`
	New    *Entry `json:"new,omitempty"`
}

// Issue is a path a tree may not contain. Such paths are left out of the
// entries and changes, so they can never be promoted.
type Issue struct {
	Path    string `json:"path"`
	Problem string `json:"problem"`
}

// Tree is a scanned file tree.
type Tree struct {
	Entries map[string]Entry
	Issues  []Issue
}

// TreeDiff is how a workspace differs from its baseline.
type TreeDiff struct {
	Changes []Change `json:"changes"`
	Issues  []Issue  `json:"issues,omitempty"`
}

// Scan reads the tree at dir through os.Root, never following symlinks
// and never interpreting what a file contains.
func Scan(dir string) (*Tree, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("scan %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }()
	t := &Tree{Entries: map[string]Entry{}}
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("scan %s: %w", name, err)
		}
		if name == "." {
			return nil
		}
		if problem := pathProblem(name); problem != "" {
			t.Issues = append(t.Issues, Issue{Path: printable(name), Problem: problem})
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		switch {
		case d.IsDir():
			return nil
		case d.Type()&fs.ModeSymlink != 0:
			target, err := root.Readlink(name)
			if err != nil {
				return fmt.Errorf("scan %s: %w", name, err)
			}
			if problem := linkProblem(name, target); problem != "" {
				t.Issues = append(t.Issues, Issue{Path: name, Problem: problem})
				return nil
			}
			t.Entries[name] = Entry{Kind: KindSymlink, Size: int64(len(target)), Target: target}
		case d.Type().IsRegular():
			e, problem, err := hashFile(root, name)
			if err != nil {
				return err
			}
			if problem != "" {
				t.Issues = append(t.Issues, Issue{Path: name, Problem: problem})
				return nil
			}
			t.Entries[name] = e
		default:
			t.Issues = append(t.Issues, Issue{Path: name, Problem: "special file (" + d.Type().String() + ")"})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return t, nil
}

// pathProblem says why a path may not be in a tree, or returns "".
func pathProblem(name string) string {
	if !utf8.ValidString(name) {
		return "path is not valid UTF-8"
	}
	for _, r := range name {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || r == '\\' {
			return fmt.Sprintf("path contains character %U", r)
		}
	}
	for seg := range strings.SplitSeq(name, "/") {
		if strings.EqualFold(strings.TrimRight(seg, ". "), ".git") {
			return "sandboxes never contain .git"
		}
	}
	return ""
}

// linkProblem says why a symlink may not be in a tree, or returns "".
func linkProblem(name, target string) string {
	if target == "" || strings.ContainsRune(target, 0) || pathProblem(target) != "" {
		return "symlink target is not a plain path"
	}
	if path.IsAbs(target) {
		return "symlink points outside the tree (absolute target)"
	}
	if t := path.Join(path.Dir(name), target); t == ".." || strings.HasPrefix(t, "../") {
		return "symlink points outside the tree"
	}
	return ""
}

func hashFile(root *os.Root, name string) (Entry, string, error) {
	f, err := root.Open(name)
	if err != nil {
		return Entry{}, "", fmt.Errorf("scan %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return Entry{}, "", fmt.Errorf("scan %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return Entry{}, "changed type while scanning", nil
	}
	if info.Size() > MaxFileSize {
		return Entry{}, fmt.Sprintf("file is %d bytes, limit is %d", info.Size(), MaxFileSize), nil
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return Entry{}, "", fmt.Errorf("scan %s: %w", name, err)
	}
	if n > MaxFileSize {
		return Entry{}, "file grew past the size limit while scanning", nil
	}
	return Entry{Kind: KindFile, Exec: info.Mode()&0o111 != 0, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, "", nil
}

// printable makes a path safe to show and log.
func printable(name string) string {
	if !utf8.ValidString(name) {
		name = strings.ToValidUTF8(name, "�")
	}
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return '�'
		}
		return r
	}, name)
}

// Hash is a digest of every entry and issue in the tree.
func (t *Tree) Hash() string {
	h := sha256.New()
	for _, p := range slices.Sorted(maps.Keys(t.Entries)) {
		e := t.Entries[p]
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00%t\x00%s\x00%s\n", p, e.Kind, e.Exec, e.SHA256, e.Target)
	}
	for _, is := range t.Issues {
		_, _ = fmt.Fprintf(h, "issue\x00%s\x00%s\n", is.Path, is.Problem)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Diff compares a workspace with its baseline. Issues are reported for
// the workspace only: the baseline came from a trusted commit.
func Diff(base, ws *Tree) *TreeDiff {
	d := &TreeDiff{Changes: []Change{}, Issues: ws.Issues}
	paths := map[string]bool{}
	for p := range base.Entries {
		paths[p] = true
	}
	for p := range ws.Entries {
		paths[p] = true
	}
	for _, p := range slices.Sorted(maps.Keys(paths)) {
		o, inBase := base.Entries[p]
		n, inWS := ws.Entries[p]
		switch {
		case inBase && !inWS:
			d.Changes = append(d.Changes, Change{Path: p, Status: Deleted, Old: &o})
		case !inBase && inWS:
			d.Changes = append(d.Changes, Change{Path: p, Status: Added, New: &n})
		case o != n:
			d.Changes = append(d.Changes, Change{Path: p, Status: Modified, Old: &o, New: &n})
		}
	}
	return d
}

// ChangedBytes is the size of everything added or modified.
func (d *TreeDiff) ChangedBytes() int64 {
	var n int64
	for _, c := range d.Changes {
		if c.New != nil {
			n += c.New.Size
		}
	}
	return n
}

// Sourced is a change and the workspace it came from.
type Sourced struct {
	Change
	Worker string `json:"worker"`
	Dir    string `json:"-"`
}

// Merge combines the diffs of several workers. A path two workers changed
// differently is a conflict and is left out.
func Merge(diffs map[string]*TreeDiff, dirs map[string]string) ([]Sourced, []Issue) {
	byPath := map[string][]Sourced{}
	for _, w := range slices.Sorted(maps.Keys(diffs)) {
		for _, c := range diffs[w].Changes {
			byPath[c.Path] = append(byPath[c.Path], Sourced{Change: c, Worker: w, Dir: dirs[w]})
		}
	}
	var out []Sourced
	var conflicts []Issue
	for _, p := range slices.Sorted(maps.Keys(byPath)) {
		cs := byPath[p]
		same := true
		for _, c := range cs[1:] {
			if c.Status != cs[0].Status || !sameEntry(c.New, cs[0].New) {
				same = false
			}
		}
		if !same {
			var ws []string
			for _, c := range cs {
				ws = append(ws, c.Worker)
			}
			conflicts = append(conflicts, Issue{Path: p, Problem: "changed differently by " + strings.Join(ws, ", ")})
			continue
		}
		out = append(out, cs[0])
	}
	return out, conflicts
}

func sameEntry(a, b *Entry) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// Apply writes changes into the tree at dst, reading new content from
// each change's workspace. Content must still hash to what the diff
// recorded, so a tree that changed since is refused.
func Apply(dst string, changes []Sourced) error {
	dr, err := os.OpenRoot(dst)
	if err != nil {
		return fmt.Errorf("apply: %w", err)
	}
	defer func() { _ = dr.Close() }()
	for _, c := range changes {
		if pathProblem(c.Path) != "" {
			return fmt.Errorf("apply %s: invalid path", c.Path)
		}
		if c.Old != nil {
			if err := dr.Remove(c.Path); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("apply %s: %w", c.Path, err)
			}
		}
		if c.New == nil {
			continue
		}
		if err := dr.MkdirAll(path.Dir(c.Path), 0o755); err != nil {
			return fmt.Errorf("apply %s: %w", c.Path, err)
		}
		if c.New.Kind == KindSymlink {
			if err := dr.Symlink(c.New.Target, c.Path); err != nil {
				return fmt.Errorf("apply %s: %w", c.Path, err)
			}
			continue
		}
		if err := copyChecked(c, dr); err != nil {
			return err
		}
	}
	return nil
}

func copyChecked(c Sourced, dr *os.Root) error {
	b, err := ReadChanged(c)
	if err != nil {
		return err
	}
	perm := fs.FileMode(0o644)
	if c.New.Exec {
		perm = 0o755
	}
	return writeFile(dr, c.Path, perm, bytes.NewReader(b))
}

// ReadChanged returns the new content of a file change, checked against
// the hash the diff recorded.
func ReadChanged(c Sourced) ([]byte, error) {
	if c.New == nil || c.New.Kind != KindFile {
		return nil, fmt.Errorf("read %s: not a file change", c.Path)
	}
	sr, err := os.OpenRoot(c.Dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", c.Path, err)
	}
	defer func() { _ = sr.Close() }()
	return readHashed(sr, c.Path, c.New.SHA256)
}

func readHashed(root *os.Root, name, want string) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("read %s: not a regular file", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("read %s: content changed since the diff was computed", name)
	}
	return b, nil
}

// ReadEntry returns the content of a file entry in the tree at dir,
// checked against its recorded hash.
func ReadEntry(dir, name string, e Entry) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	defer func() { _ = root.Close() }()
	return readHashed(root, name, e.SHA256)
}

// Snapshot replaces dst with a copy of the promotable content of the tree
// at src: its files and symlinks, without anything Scan reports as an
// issue. It returns the copy's tree and what was left out.
func Snapshot(src, dst string) (*Tree, []Issue, error) {
	t, err := Scan(src)
	if err != nil {
		return nil, nil, err
	}
	if err := os.RemoveAll(dst); err != nil {
		return nil, nil, fmt.Errorf("snapshot: %w", err)
	}
	if err := mkdir(dst, true); err != nil {
		return nil, nil, fmt.Errorf("snapshot: %w", err)
	}
	var all []Sourced
	for _, p := range slices.Sorted(maps.Keys(t.Entries)) {
		e := t.Entries[p]
		all = append(all, Sourced{Change: Change{Path: p, Status: Added, New: &e}, Dir: src})
	}
	if err := Apply(dst, all); err != nil {
		return nil, nil, fmt.Errorf("snapshot: %w", err)
	}
	copied, err := Scan(dst)
	if err != nil {
		return nil, nil, err
	}
	return copied, t.Issues, nil
}
