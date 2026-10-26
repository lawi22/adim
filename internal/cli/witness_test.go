package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lawi22/adim/internal/anchor"
	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/canonjson"
	"github.com/lawi22/adim/internal/witness"
)

// TestAuditVerifyWitness runs M8's done-when through the CLI: after
// `adim init`, adimd's anchors reach a witness; a log rewritten with
// every hash recomputed passes `adim audit verify` but fails with
// -witness.
func TestAuditVerifyWitness(t *testing.T) {
	home, dir := t.TempDir(), t.TempDir()
	env := map[string]string{"ADIM_HOME": home}
	run := func(args ...string) (int, string, string) {
		var out, errOut strings.Builder
		code := RunIO(args, IO{In: strings.NewReader(""), Out: &out, Err: &errOut, Getenv: func(k string) string { return env[k] }})
		return code, out.String(), errOut.String()
	}
	if code, out, _ := run("init"); code != 0 || !strings.Contains(out, "anchor key written") {
		t.Fatalf("init: %d %s", code, out)
	}
	bpub, err := anchor.LoadPublic(filepath.Join(home, "anchor_ed25519.pub"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := anchor.LoadPrivate(filepath.Join(home, "anchor_ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	w, err := witness.Open(filepath.Join(dir, "witness"), bpub, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	srv := httptest.NewServer(w.Handler())
	defer srv.Close()
	// The PO copies the witness's public key to their machine.
	pubFile, _ := os.ReadFile(filepath.Join(dir, "witness", witness.KeyFile+".pub"))
	if err := os.WriteFile(filepath.Join(home, "witness_ed25519.pub"), pubFile, 0o644); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(dir, "audit.jsonl")
	l, err := audit.Open(logPath, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	a := &anchor.Anchorer{Log: l, Witness: anchor.NewClient(srv.URL, w.PublicKey()), Key: key, URL: srv.URL}
	for i := range 20 {
		if _, err := l.Append(context.Background(), audit.Record{Engagement: "eng-0001", Actor: audit.ActorPO, Event: "brief.set",
			Data: map[string]any{"brief": strings.Repeat("x", i+1)}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Anchor(context.Background(), "engagement eng-0001 closed"); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	code, out, errOut := run("audit", "verify", "-log", logPath, "-witness", srv.URL)
	if code != 0 || !strings.Contains(out, "witness: consistent with 1 anchor(s); the last covers seq 20 (engagement eng-0001 closed") ||
		!strings.Contains(out, "entries 21 to 21 are not anchored yet") {
		t.Fatalf("verify the genuine log: %d\n%s%s", code, out, errOut)
	}

	orig, _ := os.ReadFile(logPath)
	rewritten := filepath.Join(dir, "rewritten.jsonl")
	if err := os.WriteFile(rewritten, rechainLog(t, orig, 3), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := run("audit", "verify", "-log", rewritten); code != 0 {
		t.Fatalf("the rewritten log is not a valid chain: %d %s%s", code, out, errOut)
	}
	code, _, errOut = run("audit", "verify", "-log", rewritten, "-witness", srv.URL)
	if code != 1 || !strings.Contains(errOut, "disagrees with the witness") || !strings.Contains(errOut, "rewritten") {
		t.Errorf("verify the rewritten log against the witness: %d %s", code, errOut)
	}

	// A wrong witness key refuses every answer.
	if code, _, errOut := run("audit", "verify", "-log", logPath, "-witness", srv.URL, "-witness-key", filepath.Join(home, "anchor_ed25519.pub")); code != 1 ||
		!strings.Contains(errOut, "not signed by the witness") {
		t.Errorf("verify with the wrong witness key: %d %s", code, errOut)
	}
}

// rechainLog edits entry seq's data and recomputes every hash, as an
// attacker who can write the log would.
func rechainLog(t *testing.T, log []byte, seq uint64) []byte {
	t.Helper()
	var out bytes.Buffer
	prev := audit.Genesis
	for _, line := range bytes.Split(bytes.TrimSpace(log), []byte("\n")) {
		var e audit.Entry
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		if e.Seq == seq {
			e.Data = json.RawMessage(`{"brief":"forged"}`)
		}
		e.Prev, e.Hash = prev, ""
		c, err := canonjson.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(append([]byte(e.Prev), c...))
		e.Hash = hex.EncodeToString(h[:])
		b, err := canonjson.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(append(b, '\n'))
		prev = e.Hash
	}
	return out.Bytes()
}
