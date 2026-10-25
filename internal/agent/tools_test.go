package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sandbox makes a workspace and a baseline with one file each, and a
// file outside both.
func sandbox(t *testing.T) (*Tools, string, string) {
	t.Helper()
	root := t.TempDir()
	ws, base, outside := filepath.Join(root, "ws"), filepath.Join(root, "base"), filepath.Join(root, "outside")
	for _, d := range []string{filepath.Join(ws, "pkg"), base, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(ws, "pkg", "a.go"):     "package pkg\n",
		filepath.Join(base, "orig.txt"):      "original\n",
		filepath.Join(outside, "secret.txt"): "not for agents\n",
	}
	for p, body := range files {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(ws, "escape")); err != nil {
		t.Fatal(err)
	}
	return &Tools{Mounts: []Mount{
		{Path: "/workspace", Dir: ws, Writable: true},
		{Path: "/baseline", Dir: base},
		{Path: "/inputs", Dir: filepath.Join(root, "no-inputs")},
	}, Env: []string{"PATH=" + os.Getenv("PATH")}}, ws, base
}

func run(t *testing.T, tools *Tools, name string, input map[string]any) Result {
	t.Helper()
	b, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	return tools.Run(context.Background(), name, b)
}

func TestTools(t *testing.T) {
	tools, ws, _ := sandbox(t)
	tests := []struct {
		name   string
		tool   string
		input  map[string]any
		want   string // substring of the result text
		isErr  bool
		denied string // reason substring, if access_denied
	}{
		{"list workspace", "list_dir", map[string]any{"path": "/workspace"}, "pkg/", false, ""},
		{"list relative", "list_dir", map[string]any{"path": "pkg"}, "a.go\t12 bytes", false, ""},
		{"list baseline", "list_dir", map[string]any{"path": "/baseline"}, "orig.txt", false, ""},
		{"read relative", "read_file", map[string]any{"path": "pkg/a.go"}, "package pkg", false, ""},
		{"read baseline", "read_file", map[string]any{"path": "/baseline/orig.txt"}, "original", false, ""},
		{"read missing", "read_file", map[string]any{"path": "nope.go"}, "no such file", true, ""},
		{"read a directory", "read_file", map[string]any{"path": "pkg"}, "is a directory", true, ""},
		{"write relative", "write_file", map[string]any{"path": "new/dir/b.go", "content": "package dir\n"}, "wrote 12 bytes to /workspace/new/dir/b.go", false, ""},
		{"write absolute", "write_file", map[string]any{"path": "/workspace/c.txt", "content": "c"}, "wrote 1 bytes", false, ""},

		{"read outside", "read_file", map[string]any{"path": "/etc/passwd"}, "", true, "outside the sandbox"},
		{"read dotdot", "read_file", map[string]any{"path": "../outside/secret.txt"}, "", true, "leaves"},
		{"read dotdot absolute", "read_file", map[string]any{"path": "/workspace/../etc/passwd"}, "", true, "outside the sandbox"},
		{"read through symlink", "read_file", map[string]any{"path": "escape/secret.txt"}, "", true, "symlink"},
		{"write baseline", "write_file", map[string]any{"path": "/baseline/orig.txt", "content": "x"}, "", true, "read-only"},
		{"write through symlink", "write_file", map[string]any{"path": "escape/planted.txt", "content": "x"}, "", true, "symlink"},
		{"inputs not mounted", "list_dir", map[string]any{"path": "/inputs"}, "", true, "not mounted"},
		{"write the workspace itself", "write_file", map[string]any{"path": "/workspace", "content": "x"}, "is a directory", true, ""},
		{"unknown tool", "delete_everything", map[string]any{}, "unknown tool", true, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, tools, tt.tool, tt.input)
			if res.IsError != tt.isErr {
				t.Errorf("IsError = %v, want %v: %s", res.IsError, tt.isErr, res.Text)
			}
			if tt.denied != "" {
				if res.Denied == nil || res.Denied.Error != "access_denied" || res.Denied.Tool != tt.tool || !strings.Contains(res.Denied.Reason, tt.denied) {
					t.Fatalf("Denied = %+v, want reason %q", res.Denied, tt.denied)
				}
				var d Denial
				if err := json.Unmarshal([]byte(res.Text), &d); err != nil || d != *res.Denied {
					t.Errorf("result text is not the structured denial: %s", res.Text)
				}
				return
			}
			if res.Denied != nil {
				t.Errorf("unexpected denial %+v", res.Denied)
			}
			if !strings.Contains(res.Text, tt.want) {
				t.Errorf("text = %q, want %q", res.Text, tt.want)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(ws), "outside", "planted.txt")); err == nil {
		t.Error("a write escaped the workspace")
	}
	if b, _ := os.ReadFile(filepath.Join(ws, "new/dir/b.go")); string(b) != "package dir\n" {
		t.Errorf("written file = %q", b)
	}
}

func TestWriteLimits(t *testing.T) {
	tools, _, _ := sandbox(t)
	if res := run(t, tools, "write_file", map[string]any{"path": "big", "content": strings.Repeat("x", MaxWriteBytes+1)}); !res.IsError {
		t.Error("oversized write accepted")
	}
	if res := run(t, tools, "read_file", map[string]any{"path": "big"}); !res.IsError {
		t.Error("oversized file was written")
	}
}

func TestReadLimits(t *testing.T) {
	tools, ws, _ := sandbox(t)
	if err := os.WriteFile(filepath.Join(ws, "huge.txt"), []byte(strings.Repeat("y", MaxReadBytes+10)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "bin"), []byte{0x7f, 'E', 'L', 'F', 0, 0}, 0o644); err != nil {
		t.Fatal(err)
	}
	if res := run(t, tools, "read_file", map[string]any{"path": "huge.txt"}); res.IsError || !strings.HasSuffix(res.Text, "[truncated at 256 KiB]") {
		t.Errorf("huge file: error %v, tail %q", res.IsError, res.Text[len(res.Text)-30:])
	}
	if res := run(t, tools, "read_file", map[string]any{"path": "bin"}); !res.IsError || !strings.Contains(res.Text, "binary") {
		t.Errorf("binary file: %+v", res)
	}
}

func TestRunCommand(t *testing.T) {
	tools, _, _ := sandbox(t)
	tools.Env = commandEnv([]string{"PATH=" + os.Getenv("PATH"), "ADIM_PROXY_TOKEN=adim_secret", "ADIM_WORKER=coder-1"})
	tests := []struct {
		name, command string
		timeout       int
		want          string
		isErr         bool
	}{
		{"ok in the workspace", "echo hi; pwd | grep -q '/ws$' && echo in-ws", 0, "exit code 0\nhi\nin-ws", false},
		{"exit code", "echo oops >&2; exit 3", 0, "exit code 3\noops", false},
		{"no token", "env", 0, "ADIM_WORKER=coder-1", false},
		{"empty", "  ", 0, "empty command", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(t, tools, "run_command", map[string]any{"command": tt.command, "timeout_seconds": tt.timeout})
			if res.IsError != tt.isErr || !strings.Contains(res.Text, tt.want) {
				t.Errorf("result = %+v, want %q", res, tt.want)
			}
			if strings.Contains(res.Text, "adim_secret") {
				t.Error("run_command sees the proxy token")
			}
		})
	}
}

func TestRunCommandTimeoutKillsGroup(t *testing.T) {
	tools, ws, _ := sandbox(t)
	start := time.Now()
	// The background child would touch a file after the timeout if it
	// survived its parent.
	res := run(t, tools, "run_command", map[string]any{
		"command": "(sleep 3; touch survived) & sleep 30", "timeout_seconds": 1,
	})
	if !res.IsError || !strings.Contains(res.Text, "timed out after 1s") {
		t.Errorf("result = %+v", res)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("timeout took %s", d)
	}
	time.Sleep(3 * time.Second)
	if _, err := os.Stat(filepath.Join(ws, "survived")); err == nil {
		t.Error("a child process survived the timeout")
	}
}

func TestCapped(t *testing.T) {
	c := &capped{limit: 10}
	_, _ = c.Write([]byte("0123456789abcdefghij"))
	_, _ = c.Write([]byte("XYZ"))
	if got := c.String(); got != "01234\n[... 13 bytes omitted ...]\nijXYZ" {
		t.Errorf("capped = %q", got)
	}
	small := &capped{limit: 100}
	_, _ = small.Write([]byte("short"))
	if small.String() != "short" {
		t.Errorf("small = %q", small.String())
	}
}

func TestFinish(t *testing.T) {
	tools, _, _ := sandbox(t)
	res := run(t, tools, "finish", map[string]any{"summary": "done"})
	if !res.Done || res.Summary != "done" {
		t.Errorf("finish = %+v", res)
	}
}

// TestRunCommandInInputs: a worker without a workspace runs commands in
// its first inputs snapshot, and still cannot write there.
func TestRunCommandInInputs(t *testing.T) {
	root := t.TempDir()
	inputs := filepath.Join(root, "inputs")
	if err := os.MkdirAll(filepath.Join(inputs, "coder-1", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	tools := &Tools{Mounts: []Mount{
		{Path: "/workspace", Dir: filepath.Join(root, "no-workspace"), Writable: true},
		{Path: "/inputs", Dir: inputs},
	}, Env: []string{"PATH=" + os.Getenv("PATH")}}
	res := run(t, tools, "run_command", map[string]any{"command": "pwd; ls"})
	if res.IsError || !strings.Contains(res.Text, "/inputs/coder-1\npkg") {
		t.Errorf("run_command = %+v", res)
	}
	if res := run(t, tools, "write_file", map[string]any{"path": "/inputs/coder-1/x", "content": "x"}); res.Denied == nil {
		t.Errorf("write to inputs: %+v", res)
	}
	empty := &Tools{Mounts: []Mount{{Path: "/workspace", Dir: filepath.Join(root, "none"), Writable: true}}}
	if res := run(t, empty, "run_command", map[string]any{"command": "true"}); res.Denied == nil {
		t.Errorf("run_command with nothing mounted: %+v", res)
	}
}
