// Package sandbox builds and retires the file trees workers operate in.
//
// Every operation goes through os.Root, so nothing a tree contains, such
// as a symlink planted by an agent, can make the broker read or write
// outside that tree. Nothing in a sandbox is ever executed or interpreted.
package sandbox

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Layout maps engagements and workers to directories under the broker's
// state root. Rel paths are what workers mount, as volume subpaths.
type Layout struct {
	Root string
}

// BaselineRel is the engagement's read-only copy of the target repo.
func (l Layout) BaselineRel(eng string) string {
	return path.Join("sandboxes", eng, "baseline")
}

// WorkspaceRel is a worker's writable copy of the baseline.
func (l Layout) WorkspaceRel(eng, worker string) string {
	return path.Join("sandboxes", eng, "workers", worker, "workspace")
}

// InputsRel holds a worker's read-only copies of other workers'
// workspaces, one directory per source.
func (l Layout) InputsRel(eng, worker string) string {
	return path.Join("sandboxes", eng, "workers", worker, "inputs")
}

// ReviewRel holds what the broker builds to check an iteration.
func (l Layout) ReviewRel(eng string, iteration int) string {
	return path.Join("sandboxes", eng, "review", strconv.Itoa(iteration))
}

// SandboxRel is every sandbox of an engagement, which its PM reads.
func (l Layout) SandboxRel(eng string) string { return l.sandboxRel(eng) }

// PMSocketRel holds an engagement's PM socket. It is outside the
// sandboxes, which the PM can read and workers write.
func (l Layout) PMSocketRel(eng string) string { return path.Join("pm", eng) }

// EmptyRel is an empty tree, the snapshot of a worker that never ran.
func (l Layout) EmptyRel(eng string) string {
	return path.Join("sandboxes", eng, "empty")
}

// Abs returns the absolute path of a Rel path.
func (l Layout) Abs(rel string) string { return filepath.Join(l.Root, filepath.FromSlash(rel)) }

func (l Layout) sandboxRel(eng string) string { return path.Join("sandboxes", eng) }
func (l Layout) archiveRel(eng string) string { return path.Join("archive", eng) }

// ArchiveDir returns where a closed engagement's sandboxes are kept.
func (l Layout) ArchiveDir(eng string) string { return l.Abs(l.archiveRel(eng)) }

// mkdir creates a sandbox directory, with its parents if asked. Sandboxes
// are 0755 because workers run as other UIDs and must read them.
func mkdir(path string, parents bool) error {
	if parents {
		return os.MkdirAll(path, 0o755) //nolint:gosec // G301: see above.
	}
	return os.Mkdir(path, 0o755) //nolint:gosec // G301: see above.
}

// MaxFileSize bounds a single file extracted into a baseline.
const MaxFileSize = 256 << 20

// ExtractTar unpacks a tar stream (from git archive) into dir, which must
// not exist yet. Absolute paths, ".." and special files are rejected;
// files become 0644 or 0755 with setuid, setgid and sticky bits dropped.
func ExtractTar(r io.Reader, dir string) error {
	if err := mkdir(filepath.Dir(dir), true); err != nil {
		return fmt.Errorf("create sandbox parent: %w", err)
	}
	if err := mkdir(dir, false); err != nil {
		return fmt.Errorf("create sandbox: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open sandbox: %w", err)
	}
	defer func() { _ = root.Close() }()
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue // git archive's commit id comment
		}
		name, err := cleanName(hdr.Name)
		if err != nil {
			return err
		}
		if name == "." {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return fmt.Errorf("extract %s: %w", name, err)
			}
		case tar.TypeReg:
			if hdr.Size > MaxFileSize {
				return fmt.Errorf("extract %s: %d bytes exceeds %d", name, hdr.Size, MaxFileSize)
			}
			if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
				return fmt.Errorf("extract %s: %w", name, err)
			}
			if err := writeFile(root, name, filePerm(hdr.FileInfo().Mode()), io.LimitReader(tr, MaxFileSize)); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
				return fmt.Errorf("extract %s: %w", name, err)
			}
			if err := root.Symlink(hdr.Linkname, name); err != nil {
				return fmt.Errorf("extract %s: %w", name, err)
			}
		default:
			return fmt.Errorf("extract %s: unsupported entry type %q", name, hdr.Typeflag)
		}
	}
}

func cleanName(name string) (string, error) {
	if strings.ContainsRune(name, 0) || strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("archive entry %q is not a relative path", name)
	}
	clean := path.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("archive entry %q escapes the sandbox", name)
	}
	if clean == ".git" || strings.HasPrefix(clean, ".git/") {
		return "", fmt.Errorf("archive entry %q: sandboxes never contain .git", name)
	}
	return clean, nil
}

// filePerm keeps only the executable bit of mode.
func filePerm(mode fs.FileMode) fs.FileMode {
	if mode&0o111 != 0 {
		return 0o755
	}
	return 0o644
}

func writeFile(root *os.Root, name string, perm fs.FileMode, r io.Reader) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return fmt.Errorf("extract %s: %w", name, err)
	}
	if _, err := io.Copy(f, r); err != nil {
		_ = f.Close()
		return fmt.Errorf("extract %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("extract %s: %w", name, err)
	}
	return nil
}

// CopyTree copies src into dst, which must not exist yet, owned by
// uid:gid (-1 keeps the caller's). Symlinks are copied as links, never
// followed.
func CopyTree(src, dst string, uid, gid int) error {
	sr, err := os.OpenRoot(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer func() { _ = sr.Close() }()
	if err := mkdir(filepath.Dir(dst), true); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(dst), err)
	}
	if err := mkdir(dst, false); err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	dr, err := os.OpenRoot(dst)
	if err != nil {
		return fmt.Errorf("open %s: %w", dst, err)
	}
	defer func() { _ = dr.Close() }()

	return fs.WalkDir(sr.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("copy %s: %w", name, err)
		}
		switch {
		case name == ".":
		case d.IsDir():
			if err := dr.Mkdir(name, 0o755); err != nil {
				return fmt.Errorf("copy %s: %w", name, err)
			}
		case d.Type()&fs.ModeSymlink != 0:
			target, err := sr.Readlink(name)
			if err != nil {
				return fmt.Errorf("copy %s: %w", name, err)
			}
			if err := dr.Symlink(target, name); err != nil {
				return fmt.Errorf("copy %s: %w", name, err)
			}
		case d.Type().IsRegular():
			info, err := d.Info()
			if err != nil {
				return fmt.Errorf("copy %s: %w", name, err)
			}
			f, err := sr.Open(name)
			if err != nil {
				return fmt.Errorf("copy %s: %w", name, err)
			}
			err = writeFile(dr, name, filePerm(info.Mode()), f)
			_ = f.Close()
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("copy %s: unsupported file type %s", name, d.Type())
		}
		if uid < 0 && gid < 0 {
			return nil
		}
		if err := dr.Lchown(name, uid, gid); err != nil {
			return fmt.Errorf("chown %s: %w", name, err)
		}
		return nil
	})
}

// archiveMeta is written next to an archived engagement.
type archiveMeta struct {
	Engagement string    `json:"engagement"`
	ArchivedAt time.Time `json:"archived_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

const archiveMetaFile = "ARCHIVE.json"

// Archive moves an engagement's sandboxes into the archive and removes
// write permission from everything in them. All containers using them
// must already be removed. It returns when the archive expires.
func (l Layout) Archive(eng string, now time.Time, retention time.Duration) (time.Time, error) {
	src, dst := l.Abs(l.sandboxRel(eng)), l.ArchiveDir(eng)
	if err := mkdir(filepath.Dir(dst), true); err != nil {
		return time.Time{}, fmt.Errorf("archive %s: %w", eng, err)
	}
	if err := os.Rename(src, dst); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if err := mkdir(dst, false); err != nil {
				return time.Time{}, fmt.Errorf("archive %s: %w", eng, err)
			}
		} else {
			return time.Time{}, fmt.Errorf("archive %s: %w", eng, err)
		}
	}
	meta := archiveMeta{Engagement: eng, ArchivedAt: now.UTC(), ExpiresAt: now.Add(retention).UTC()}
	b, err := json.Marshal(meta)
	if err != nil {
		return time.Time{}, fmt.Errorf("archive %s: %w", eng, err)
	}
	if err := os.WriteFile(filepath.Join(dst, archiveMetaFile), b, 0o444); err != nil { //nolint:gosec // G306: read-only metadata, not secret.
		return time.Time{}, fmt.Errorf("archive %s: %w", eng, err)
	}
	if err := makeReadOnly(dst); err != nil {
		return time.Time{}, fmt.Errorf("archive %s: %w", eng, err)
	}
	return meta.ExpiresAt, nil
}

// makeReadOnly removes write bits below dir. Symlinks are skipped, since
// chmod would follow them.
func makeReadOnly(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return root.Chmod(name, info.Mode().Perm()&^0o222)
	})
}

// makeDirsWritable restores the owner's write bit on directories below
// name, so their contents can be removed without root.
func makeDirsWritable(root *os.Root, name string) error {
	return fs.WalkDir(root.FS(), name, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		return root.Chmod(p, 0o755)
	})
}

// Purge deletes archives that expired before now and returns their
// engagement IDs.
func (l Layout) Purge(now time.Time) ([]string, error) {
	dir := l.Abs("archive")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("purge archive: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("purge archive: %w", err)
	}
	defer func() { _ = root.Close() }()
	var purged []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		b, err := root.ReadFile(path.Join(e.Name(), archiveMetaFile))
		if err != nil {
			continue // not an archive the broker wrote; leave it alone
		}
		var meta archiveMeta
		if json.Unmarshal(b, &meta) != nil || meta.Engagement != e.Name() || now.Before(meta.ExpiresAt) {
			continue
		}
		if err := makeDirsWritable(root, e.Name()); err != nil {
			return purged, fmt.Errorf("purge %s: %w", e.Name(), err)
		}
		if err := root.RemoveAll(e.Name()); err != nil {
			return purged, fmt.Errorf("purge %s: %w", e.Name(), err)
		}
		purged = append(purged, e.Name())
	}
	return purged, nil
}
