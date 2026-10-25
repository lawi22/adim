package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
)

// Limits on what a tool reads, writes and returns.
const (
	MaxReadBytes   = 256 << 10
	MaxWriteBytes  = 1 << 20
	MaxOutputBytes = 32 << 10
	MaxDirEntries  = 1000
	DefaultTimeout = 2 * time.Minute
	MaxTimeout     = 10 * time.Minute
)

// Mount is a sandbox directory the tools may use.
type Mount struct {
	Path     string // the path the model sees, e.g. /workspace
	Dir      string // where it is; the same as Path in a worker container
	Writable bool
}

// DefaultMounts are the named mounts a worker container may have.
var DefaultMounts = []Mount{
	{Path: "/workspace", Dir: "/workspace", Writable: true},
	{Path: "/baseline", Dir: "/baseline"},
	{Path: "/inputs", Dir: "/inputs"},
}

// Tools runs the agent's tools inside the sandbox. Paths are resolved
// against the mounts with os.Root, so neither ".." nor a symlink leads
// out of them. Relative paths are relative to the first writable mount.
type Tools struct {
	Mounts []Mount
	// Env is the environment for run_command.
	Env []string
}

// Result is what a tool returns to the model.
type Result struct {
	Text    string
	IsError bool
	Denied  *Denial // set when the sandbox refused
	Summary string  // set by finish
	Done    bool
}

// Denial is a structured access_denied tool result. The proxy reads these
// from requests and has adimd log them as access.denied events.
type Denial struct {
	Error    string `json:"error"` // always "access_denied"
	Tool     string `json:"tool"`
	Resource string `json:"resource"`
	Reason   string `json:"reason"`
}

func denied(tool, resource, reason string) Result {
	d := &Denial{Error: "access_denied", Tool: tool, Resource: resource, Reason: reason}
	b, _ := json.Marshal(d)
	return Result{Text: string(b), IsError: true, Denied: d}
}

func failed(format string, args ...any) Result {
	return Result{Text: fmt.Sprintf(format, args...), IsError: true}
}

type schema map[string]any

func prop(typ, desc string) schema { return schema{"type": typ, "description": desc} }

// Definitions describes the tools to the model.
func (t *Tools) Definitions() []anthropic.ToolUnionParam {
	def := func(name, desc string, props schema, required ...string) anthropic.ToolUnionParam {
		return anthropic.ToolUnionParam{OfTool: &anthropic.ToolParam{
			Name:        name,
			Description: anthropic.String(desc),
			InputSchema: anthropic.ToolInputSchemaParam{Properties: props, Required: required},
		}}
	}
	pathProp := prop("string", "Absolute path under /workspace, /baseline or /inputs, or a path relative to /workspace.")
	return []anthropic.ToolUnionParam{
		def("list_dir", "List a directory: one entry per line, directories end with /.",
			schema{"path": pathProp}, "path"),
		def("read_file", fmt.Sprintf("Read a text file, up to %d KiB.", MaxReadBytes>>10),
			schema{"path": pathProp}, "path"),
		def("write_file", "Create or replace a file in /workspace with the given content. Parent directories are created.",
			schema{"path": pathProp, "content": prop("string", "The complete new file content.")}, "path", "content"),
		def("run_command", "Run a shell command in /workspace (or, without a workspace, in your first /inputs directory) and return its exit code and output. There is no network.",
			schema{
				"command":         prop("string", "The command, run with sh -c."),
				"timeout_seconds": prop("integer", fmt.Sprintf("Default %d, at most %d.", int(DefaultTimeout.Seconds()), int(MaxTimeout.Seconds()))),
			}, "command"),
		def("finish", "End the task. Call it once, when the work is done or cannot be done, with a summary for the reviewer.",
			schema{"summary": prop("string", "What you changed, how you checked it, and anything left open.")}, "summary"),
	}
}

// Run executes one tool call.
func (t *Tools) Run(ctx context.Context, name string, input json.RawMessage) Result {
	var in struct {
		Path           string `json:"path"`
		Content        string `json:"content"`
		Command        string `json:"command"`
		TimeoutSeconds int    `json:"timeout_seconds"`
		Summary        string `json:"summary"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return failed("invalid input for %s: %v", name, err)
	}
	switch name {
	case "list_dir":
		return t.listDir(in.Path)
	case "read_file":
		return t.readFile(in.Path)
	case "write_file":
		return t.writeFile(in.Path, in.Content)
	case "run_command":
		return t.runCommand(ctx, in.Command, time.Duration(in.TimeoutSeconds)*time.Second)
	case "finish":
		return Result{Text: "finished", Summary: in.Summary, Done: true}
	}
	return failed("unknown tool %q", name)
}

// resolve maps a tool path to a mount and a path relative to it.
func (t *Tools) resolve(tool, p string, write bool) (*Mount, string, string, *Result) {
	var m *Mount
	rel := p
	if p == "" || !path.IsAbs(p) {
		// Relative paths are relative to the workspace.
		if m = t.home(); m == nil {
			r := denied(tool, p, "no writable workspace is mounted; use an absolute path")
			return nil, "", "", &r
		}
	} else {
		clean := path.Clean(p)
		for i := range t.Mounts {
			if d := t.Mounts[i].Path; clean == d || strings.HasPrefix(clean, d+"/") {
				m, rel = &t.Mounts[i], strings.TrimPrefix(strings.TrimPrefix(clean, d), "/")
				break
			}
		}
		if m == nil {
			r := denied(tool, p, "outside the sandbox: only "+t.mountList()+" exist")
			return nil, "", "", &r
		}
	}
	if rel == "" {
		rel = "."
	}
	shown := path.Join(m.Path, rel)
	if !strings.HasPrefix(shown+"/", m.Path+"/") {
		r := denied(tool, p, "the path leaves "+m.Path)
		return nil, "", "", &r
	}
	if write && !m.Writable {
		r := denied(tool, shown, m.Path+" is read-only")
		return nil, "", "", &r
	}
	if _, err := os.Stat(m.Dir); err != nil {
		r := denied(tool, shown, m.Path+" is not mounted for this worker")
		return nil, "", "", &r
	}
	return m, rel, shown, nil
}

func (t *Tools) home() *Mount {
	for i := range t.Mounts {
		if t.Mounts[i].Writable {
			return &t.Mounts[i]
		}
	}
	return nil
}

// workDir is where run_command runs: the workspace, or, for a worker
// without one, its first inputs snapshot. Both are inside the sandbox.
func (t *Tools) workDir() string {
	if h := t.home(); h != nil {
		if fi, err := os.Stat(h.Dir); err == nil && fi.IsDir() {
			return h.Dir
		}
	}
	for _, m := range t.Mounts {
		if m.Path != "/inputs" {
			continue
		}
		entries, err := os.ReadDir(m.Dir)
		if err != nil {
			return ""
		}
		for _, e := range entries {
			if e.IsDir() {
				return filepath.Join(m.Dir, e.Name())
			}
		}
	}
	return ""
}

func (t *Tools) mountList() string {
	var ds []string
	for _, m := range t.Mounts {
		ds = append(ds, m.Path)
	}
	return strings.Join(ds, ", ")
}

// fsError turns a file system error into a denial when the sandbox, not
// the request, is the cause.
func fsError(tool, shown string, err error) Result {
	var pe *fs.PathError
	switch {
	case errors.Is(err, fs.ErrPermission), errors.Is(err, syscall.EROFS):
		return denied(tool, shown, "permission denied by the sandbox")
	case errors.As(err, &pe) && strings.Contains(pe.Err.Error(), "escapes"):
		return denied(tool, shown, "the path leaves the sandbox through a symlink or ..")
	case errors.Is(err, fs.ErrNotExist):
		return failed("%s: no such file or directory", shown)
	}
	return failed("%s: %v", shown, err)
}

func (t *Tools) listDir(p string) Result {
	m, rel, shown, deny := t.resolve("list_dir", p, false)
	if deny != nil {
		return *deny
	}
	root, err := os.OpenRoot(m.Dir)
	if err != nil {
		return fsError("list_dir", shown, err)
	}
	defer func() { _ = root.Close() }()
	entries, err := fs.ReadDir(root.FS(), rel)
	if err != nil {
		return fsError("list_dir", shown, err)
	}
	var b strings.Builder
	for i, e := range entries {
		if i == MaxDirEntries {
			fmt.Fprintf(&b, "... %d more entries\n", len(entries)-i)
			break
		}
		switch {
		case e.IsDir():
			fmt.Fprintf(&b, "%s/\n", e.Name())
		case e.Type()&fs.ModeSymlink != 0:
			fmt.Fprintf(&b, "%s@\n", e.Name())
		default:
			size := int64(-1)
			if fi, err := e.Info(); err == nil {
				size = fi.Size()
			}
			fmt.Fprintf(&b, "%s\t%d bytes\n", e.Name(), size)
		}
	}
	if b.Len() == 0 {
		return Result{Text: shown + " is empty"}
	}
	return Result{Text: b.String()}
}

func (t *Tools) readFile(p string) Result {
	m, rel, shown, deny := t.resolve("read_file", p, false)
	if deny != nil {
		return *deny
	}
	root, err := os.OpenRoot(m.Dir)
	if err != nil {
		return fsError("read_file", shown, err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(rel)
	if err != nil {
		return fsError("read_file", shown, err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err == nil && fi.IsDir() {
		return failed("%s is a directory; use list_dir", shown)
	}
	buf := make([]byte, MaxReadBytes+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fsError("read_file", shown, err)
	}
	data := buf[:n]
	truncated := n > MaxReadBytes
	if truncated {
		data = data[:MaxReadBytes]
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return failed("%s is a binary file", shown)
	}
	text := string(data)
	if truncated {
		text += fmt.Sprintf("\n[truncated at %d KiB]", MaxReadBytes>>10)
	}
	return Result{Text: text}
}

func (t *Tools) writeFile(p, content string) Result {
	m, rel, shown, deny := t.resolve("write_file", p, true)
	if deny != nil {
		return *deny
	}
	if len(content) > MaxWriteBytes {
		return failed("content is %d bytes, limit is %d", len(content), MaxWriteBytes)
	}
	if rel == "." {
		return failed("%s is a directory", shown)
	}
	root, err := os.OpenRoot(m.Dir)
	if err != nil {
		return fsError("write_file", shown, err)
	}
	defer func() { _ = root.Close() }()
	if dir := path.Dir(rel); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return fsError("write_file", shown, err)
		}
	}
	if err := root.WriteFile(rel, []byte(content), 0o644); err != nil {
		return fsError("write_file", shown, err)
	}
	return Result{Text: fmt.Sprintf("wrote %d bytes to %s", len(content), shown)}
}

func (t *Tools) runCommand(ctx context.Context, command string, timeout time.Duration) Result {
	dir := t.workDir()
	if dir == "" {
		return denied("run_command", command, "no workspace or inputs are mounted")
	}
	if strings.TrimSpace(command) == "" {
		return failed("empty command")
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	timeout = min(timeout, MaxTimeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", command) //nolint:gosec // G204: running the model's commands in the sandbox is this tool's job.
	cmd.Dir = dir
	cmd.Env = t.Env
	// Its own process group, so a timeout kills everything it started.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	out := &capped{limit: MaxOutputBytes}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return Result{Text: fmt.Sprintf("timed out after %s; output:\n%s", timeout, out), IsError: true}
	case errors.As(err, &exit):
		return Result{Text: fmt.Sprintf("exit code %d\n%s", exit.ExitCode(), out)}
	case err != nil:
		return failed("run %q: %v", command, err)
	}
	return Result{Text: fmt.Sprintf("exit code 0\n%s", out)}
}

// capped keeps the head and tail of a stream, up to limit bytes in all.
type capped struct {
	limit   int
	head    []byte
	tail    []byte
	dropped int
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.limit/2 - len(c.head); room > 0 {
		k := min(room, len(p))
		c.head = append(c.head, p[:k]...)
		p = p[k:]
	}
	c.tail = append(c.tail, p...)
	if over := len(c.tail) - c.limit/2; over > 0 {
		c.dropped += over
		c.tail = slices.Clone(c.tail[over:])
	}
	return n, nil
}

func (c *capped) String() string {
	if c.dropped == 0 {
		return string(c.head) + string(c.tail)
	}
	return fmt.Sprintf("%s\n[... %d bytes omitted ...]\n%s", c.head, c.dropped, c.tail)
}
