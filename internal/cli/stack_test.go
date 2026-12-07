package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitAPIKey(t *testing.T) {
	env := emptyEnv(t)
	run := func(stdin string, args ...string) (int, string) {
		var out strings.Builder
		code := RunIO(args, IO{In: strings.NewReader(stdin), Out: &out, Err: &out, Getenv: env})
		return code, out.String()
	}
	const key = "sk-ant-test-not-a-real-key"
	if code, out := run(key+"\n", "init", "-api-key-stdin"); code != 0 {
		t.Fatalf("init -api-key-stdin: %s", out)
	} else if strings.Contains(out, key) {
		t.Error("init echoed the key")
	}
	path := filepath.Join(env("ADIM_HOME"), "anthropic_api_key")
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file = %v, %v", fi, err)
	}
	tok, err := os.ReadFile(filepath.Join(env("ADIM_HOME"), "token"))
	if err != nil {
		t.Fatal(err)
	}
	// Again, with a token in place: the key is replaced, the token kept.
	if code, out := run("sk-ant-second\n", "init", "-api-key-stdin"); code != 0 {
		t.Fatalf("second init -api-key-stdin: %s", out)
	}
	if b, _ := os.ReadFile(path); strings.TrimSpace(string(b)) != "sk-ant-second" {
		t.Errorf("key = %q", b)
	}
	if tok2, _ := os.ReadFile(filepath.Join(env("ADIM_HOME"), "token")); string(tok2) != string(tok) {
		t.Error("storing a key replaced the PO token")
	}
	for _, bad := range []string{"", "  \n", "two keys\n"} {
		if code, _ := run(bad, "init", "-api-key-stdin"); code == 0 {
			t.Errorf("key %q accepted", bad)
		}
	}
}

func TestRepoCommands(t *testing.T) {
	env := emptyEnv(t)
	if err := os.MkdirAll(env("ADIM_HOME"), 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string) {
		var out strings.Builder
		code := RunIO(args, IO{In: strings.NewReader(""), Out: &out, Err: &out, Getenv: env})
		return code, out.String()
	}
	repo := filepath.Join(t.TempDir(), "toy-repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, out := run("repo", "add", repo, "-name", "toy"); code != 0 || !strings.Contains(out, `"toy"`) {
		t.Fatalf("repo add: %d %s", code, out)
	}
	if code, out := run("repo", "list"); code != 0 || !strings.Contains(out, "toy") || !strings.Contains(out, "toy-repo") {
		t.Errorf("repo list: %d %s", code, out)
	}
	if code, _ := run("repo", "add", t.TempDir()); code != 1 {
		t.Error("a folder without .git was connected")
	}
	if code, out := run("repo", "remove", "toy"); code != 0 {
		t.Errorf("repo remove: %s", out)
	}
	if code, _ := run("repo"); code != 2 {
		t.Error("bare `repo` is not a usage error")
	}
}
