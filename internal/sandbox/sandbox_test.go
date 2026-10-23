package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type tarEntry struct {
	name, body, link string
	typ              byte
	mode             int64
}

func makeTar(t *testing.T, entries ...tarEntry) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Linkname: e.link, Size: int64(len(e.body))}
		if hdr.Mode == 0 {
			hdr.Mode = 0o644
		}
		if e.typ != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func TestExtractTar(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "baseline")
	err := ExtractTar(makeTar(t,
		tarEntry{name: "pkg/", typ: tar.TypeDir, mode: 0o777},
		tarEntry{name: "pkg/a.go", body: "package pkg\n", typ: tar.TypeReg},
		tarEntry{name: "run.sh", body: "#!/bin/sh\n", typ: tar.TypeReg, mode: 0o4777},
		tarEntry{name: "link", link: "pkg/a.go", typ: tar.TypeSymlink},
		tarEntry{name: "deep/nested/file.txt", body: "x", typ: tar.TypeReg},
	), dir)
	if err != nil {
		t.Fatalf("ExtractTar() error = %v", err)
	}
	tests := []struct {
		name string
		mode os.FileMode
	}{
		{"pkg", os.ModeDir | 0o755},
		{"pkg/a.go", 0o644},
		{"run.sh", 0o755}, // setuid and world-write dropped
		{"deep/nested/file.txt", 0o644},
	}
	for _, tt := range tests {
		fi, err := os.Lstat(filepath.Join(dir, tt.name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode() != tt.mode {
			t.Errorf("%s mode = %v, want %v", tt.name, fi.Mode(), tt.mode)
		}
	}
	if target, err := os.Readlink(filepath.Join(dir, "link")); err != nil || target != "pkg/a.go" {
		t.Errorf("link = %q, %v", target, err)
	}
}

func TestExtractTarRejects(t *testing.T) {
	outside := t.TempDir()
	tests := []struct {
		name    string
		entries []tarEntry
		wantErr string
	}{
		{"absolute path", []tarEntry{{name: "/etc/passwd", body: "x", typ: tar.TypeReg}}, "not a relative path"},
		{"parent traversal", []tarEntry{{name: "../escape", body: "x", typ: tar.TypeReg}}, "escapes the sandbox"},
		{"nested traversal", []tarEntry{{name: "a/../../escape", body: "x", typ: tar.TypeReg}}, "escapes the sandbox"},
		{"git dir", []tarEntry{{name: ".git/hooks/post-checkout", body: "x", typ: tar.TypeReg}}, "never contain .git"},
		{"device", []tarEntry{{name: "dev", typ: tar.TypeChar}}, "unsupported entry type"},
		{"hard link", []tarEntry{{name: "h", link: "/etc/passwd", typ: tar.TypeLink}}, "unsupported entry type"},
		{"write through symlink", []tarEntry{
			{name: "out", link: outside, typ: tar.TypeSymlink},
			{name: "out/planted", body: "x", typ: tar.TypeReg},
		}, "extract out/planted"},
		{"duplicate file", []tarEntry{
			{name: "f", body: "x", typ: tar.TypeReg},
			{name: "f", body: "y", typ: tar.TypeReg},
		}, "file exists"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ExtractTar(makeTar(t, tt.entries...), filepath.Join(t.TempDir(), "b"))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want %q", err, tt.wantErr)
			}
		})
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("a file was written outside the sandbox: %v", entries)
	}
}

func TestCopyTree(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "src")
	if err := ExtractTar(makeTar(t,
		tarEntry{name: "a/b.txt", body: "hello", typ: tar.TypeReg},
		tarEntry{name: "x.sh", body: "#!/bin/sh", typ: tar.TypeReg, mode: 0o755},
		tarEntry{name: "l", link: "/etc/passwd", typ: tar.TypeSymlink},
	), src); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(base, "dst", "workspace")
	if err := CopyTree(src, dst, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("CopyTree() error = %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "a/b.txt")); err != nil || string(b) != "hello" {
		t.Errorf("a/b.txt = %q, %v", b, err)
	}
	if fi, err := os.Stat(filepath.Join(dst, "x.sh")); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("x.sh = %v, %v", fi, err)
	}
	if target, err := os.Readlink(filepath.Join(dst, "l")); err != nil || target != "/etc/passwd" {
		t.Errorf("symlink copied as %q, %v; want the link itself", target, err)
	}
	if err := CopyTree(src, dst, os.Getuid(), os.Getgid()); err == nil {
		t.Error("CopyTree() into an existing directory succeeded")
	}
}

func TestArchiveAndPurge(t *testing.T) {
	l := Layout{Root: t.TempDir()}
	if err := ExtractTar(makeTar(t, tarEntry{name: "f.txt", body: "x", typ: tar.TypeReg}), l.Abs(l.BaselineRel("eng-0001"))); err != nil {
		t.Fatal(err)
	}
	ws := l.Abs(l.WorkspaceRel("eng-0001", "coder-1"))
	if err := CopyTree(l.Abs(l.BaselineRel("eng-0001")), ws, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	// An agent plants a symlink to a broker file; archiving must not chmod it.
	victim := filepath.Join(l.Root, "audit.jsonl")
	if err := os.WriteFile(victim, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(ws, "evil")); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)
	expires, err := l.Archive("eng-0001", now, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("Archive() error = %v", err)
	}
	if !expires.Equal(now.Add(30 * 24 * time.Hour)) {
		t.Errorf("expires = %v", expires)
	}
	if _, err := os.Stat(l.Abs("sandboxes/eng-0001")); !os.IsNotExist(err) {
		t.Errorf("sandbox still present: %v", err)
	}
	archived := filepath.Join(l.ArchiveDir("eng-0001"), "workers/coder-1/workspace/f.txt")
	if fi, err := os.Stat(archived); err != nil || fi.Mode().Perm()&0o222 != 0 {
		t.Errorf("archived file = %v, %v; want read-only", fi, err)
	}
	if fi, err := os.Stat(victim); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("symlink target mode = %v, %v; archive followed a symlink", fi, err)
	}

	// A directory the broker did not archive is never purged.
	if err := os.MkdirAll(l.Abs("archive/eng-9999"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := l.Purge(now.Add(29 * 24 * time.Hour)); err != nil || len(got) != 0 {
		t.Errorf("Purge(day 29) = %v, %v; want nothing", got, err)
	}
	if got, err := l.Purge(now.Add(31 * 24 * time.Hour)); err != nil || len(got) != 1 || got[0] != "eng-0001" {
		t.Errorf("Purge(day 31) = %v, %v; want [eng-0001]", got, err)
	}
	if _, err := os.Stat(l.ArchiveDir("eng-0001")); !os.IsNotExist(err) {
		t.Errorf("archive still present after purge: %v", err)
	}
	if _, err := os.Stat(l.Abs("archive/eng-9999")); err != nil {
		t.Errorf("foreign directory was purged: %v", err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Errorf("purge removed a symlink target: %v", err)
	}
}

func TestGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	reposRoot := t.TempDir()
	repo := filepath.Join(reposRoot, "toy")
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	run("init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-q", "-m", "first")
	if err := os.WriteFile(filepath.Join(repo, "uncommitted.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	repos := Repos{Root: reposRoot}
	p, err := repos.Path("toy")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"..", "../toy", "a/b", "", "-rf"} {
		if _, err := repos.Path(bad); err == nil {
			t.Errorf("Repos.Path(%q) succeeded", bad)
		}
	}
	ctx := context.Background()
	commit, err := ResolveCommit(ctx, p, "HEAD")
	if err != nil {
		t.Fatalf("ResolveCommit() error = %v", err)
	}
	for _, bad := range []string{"--output=/tmp/x", "-h", "HEAD;id", "nope"} {
		if _, err := ResolveCommit(ctx, p, bad); err == nil {
			t.Errorf("ResolveCommit(%q) succeeded", bad)
		}
	}
	dir := filepath.Join(t.TempDir(), "baseline")
	if err := ExportCommit(ctx, p, commit, dir); err != nil {
		t.Fatalf("ExportCommit() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "main.go")); err != nil {
		t.Errorf("main.go missing: %v", err)
	}
	for _, absent := range []string{".git", "uncommitted.txt"} {
		if _, err := os.Lstat(filepath.Join(dir, absent)); !os.IsNotExist(err) {
			t.Errorf("%s present in baseline", absent)
		}
	}
	if err := ExportCommit(ctx, p, "HEAD", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Error("ExportCommit() accepted a symbolic revision")
	}
}
