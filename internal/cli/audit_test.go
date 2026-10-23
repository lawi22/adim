package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lawi22/adim/internal/audit"
)

const demoLog = "../../examples/audit/demo.jsonl"

func TestAuditCommands(t *testing.T) {
	dir := t.TempDir()
	demo := mustRead(t, demoLog)
	tampered := filepath.Join(dir, "tampered.jsonl")
	if err := os.WriteFile(tampered, []byte(strings.Replace(demo, `"uid":100001`, `"uid":0`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	hostile := filepath.Join(dir, "hostile.jsonl")
	l, err := audit.Open(hostile, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(context.Background(), audit.Record{
		Engagement: "eng-0001", Actor: audit.WorkerActor("eng-0001", "coder-1"), Event: "access.denied",
		Data: map[string]any{"path": "/etc/\u202epasswd\u009b31m"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name        string
		args        []string
		wantCode    int
		wantStdout  []string
		avoidStdout []string
		wantStderr  string
	}{
		{"verify ok", []string{"audit", "verify", "-log", demoLog}, 0,
			[]string{"audit log OK: 10 entries", "head: seq 10, hash "}, nil, ""},
		{"verify tampered", []string{"audit", "verify", "-log", tampered}, 1, nil, nil,
			"audit chain broken at seq 5 (line 5): hash does not match"},
		{"verify missing file", []string{"audit", "verify", "-log", filepath.Join(dir, "nope")}, 1, nil, nil, "open audit log"},
		{"verify without -log needs a token", []string{"audit", "verify"}, 1, nil, nil, "run `adim init`"},
		{"show all", []string{"audit", "show", "-log", demoLog}, 0,
			[]string{"SEQ  TIME", "engagement.created", "engagement.closed"}, nil, ""},
		{"show worker", []string{"audit", "show", "-log", demoLog, "--worker", "tester-1"}, 0,
			[]string{"proposal.submitted", "manifest.approved", `"worker":"tester-1"`},
			[]string{"model.call", "engagement.created", `"worker":"coder-1"`}, ""},
		{"show engagement", []string{"audit", "show", "-log", demoLog, "--engagement", "eng-0002"}, 0,
			[]string{"SEQ"}, []string{"eng-0001"}, ""},
		{"show stops at break", []string{"audit", "show", "-log", tampered}, 1,
			[]string{"manifest.approved"}, []string{"worker.provisioned", "engagement.closed"},
			"entries after seq 4 are not shown"},
		{"show escapes agent text", []string{"audit", "show", "-log", hostile}, 0,
			[]string{`/etc/\u202epasswd\u009b31m`}, []string{"\u202e", "\u009b"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			code := RunIO(tt.args, IO{In: strings.NewReader(""), Out: &stdout, Err: &stderr, Getenv: emptyEnv(t)})
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			for _, s := range tt.wantStdout {
				if !strings.Contains(stdout.String(), s) {
					t.Errorf("stdout missing %q:\n%s", s, stdout.String())
				}
			}
			for _, s := range tt.avoidStdout {
				if strings.Contains(stdout.String(), s) {
					t.Errorf("stdout contains %q:\n%s", s, stdout.String())
				}
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}
