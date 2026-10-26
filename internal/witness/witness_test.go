package witness

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lawi22/adim/internal/anchor"
	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/canonjson"
)

type setup struct {
	logPath   string
	log       *audit.Log
	brokerKey ed25519.PrivateKey
	brokerPub ed25519.PublicKey
	w         *Witness
	srv       *httptest.Server
	anchorer  *anchor.Anchorer
	client    *anchor.Client
	current   swappable
	store     string
}

func newSetup(t *testing.T) *setup {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "home", "anchor_ed25519")
	pub, err := anchor.GenerateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	key, err := anchor.LoadPrivate(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	s := &setup{logPath: filepath.Join(dir, "audit.jsonl"), brokerKey: key, brokerPub: pub, store: filepath.Join(dir, "witness")}
	s.log, err = audit.Open(s.logPath, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.log.Close() })
	s.start(t)
	return s
}

// start opens the witness store and serves it.
func (s *setup) start(t *testing.T) {
	t.Helper()
	w, err := Open(s.store, s.brokerPub, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.w = w
	s.srv = httptest.NewServer(w.Handler())
	t.Cleanup(func() { s.srv.Close(); _ = w.Close() })
	s.client = anchor.NewClient(s.srv.URL, w.PublicKey())
	if s.anchorer == nil {
		s.anchorer = &anchor.Anchorer{Log: s.log, Witness: &s.current, Key: s.brokerKey, URL: s.srv.URL}
	}
	s.current.p.Store(s.client)
}

// swappable lets a running Anchorer reach a restarted witness.
type swappable struct{ p atomic.Pointer[anchor.Client] }

func (s *swappable) Append(ctx context.Context, a anchor.Signed) (*anchor.Receipt, error) {
	return s.p.Load().Append(ctx, a)
}

func (s *setup) append(t *testing.T, n int) {
	t.Helper()
	for i := range n {
		if _, err := s.log.Append(context.Background(), audit.Record{
			Engagement: "eng-0001", Actor: audit.ActorBroker, Event: "model.call", Data: map[string]any{"worker": "coder-1", "tokens": i},
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func (s *setup) check(t *testing.T, logBytes []byte) (*anchor.Report, error) {
	t.Helper()
	rs, err := s.client.Receipts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return anchor.Check(bytes.NewReader(logBytes), rs, s.w.PublicKey(), s.brokerPub)
}

// rechain rewrites history as an attacker with write access to the log
// would: it edits one entry and recomputes every hash after it, so the
// result is a valid hash chain.
func rechain(t *testing.T, log []byte, edit func(*audit.Entry)) []byte {
	t.Helper()
	var out bytes.Buffer
	prev := audit.Genesis
	sc := bufio.NewScanner(bytes.NewReader(log))
	sc.Buffer(make([]byte, 1<<20), audit.MaxEntrySize)
	for sc.Scan() {
		var e audit.Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		edit(&e)
		e.Prev, e.Hash = prev, ""
		c, err := canonjson.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		h.Write([]byte(e.Prev))
		h.Write(c)
		e.Hash = hex.EncodeToString(h.Sum(nil))
		line, err := canonjson.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(append(line, '\n'))
		prev = e.Hash
	}
	return out.Bytes()
}

// TestRewriteDetected is M8's done-when: history rewritten locally, with
// every hash recomputed, verifies as a chain on its own but not against
// the witness.
func TestRewriteDetected(t *testing.T) {
	ctx := context.Background()
	s := newSetup(t)
	s.append(t, 150)
	if err := s.anchorer.Anchor(ctx, "every 100 entries"); err != nil {
		t.Fatal(err)
	}
	s.append(t, 10)
	if err := s.anchorer.Anchor(ctx, "engagement eng-0001 closed"); err != nil {
		t.Fatal(err)
	}
	s.append(t, 3)
	orig, err := os.ReadFile(s.logPath)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := s.check(t, orig)
	if err != nil {
		t.Fatalf("the untouched log fails against the witness: %v", err)
	}
	if rep.Anchors != 2 || rep.Last.Seq != 161 || rep.Head.Seq != 165 {
		t.Errorf("report = %+v, last %+v", rep, rep.Last)
	}

	tests := []struct {
		name string
		log  []byte
		want string
	}{
		{"an early entry edited", rechain(t, orig, func(e *audit.Entry) {
			if e.Seq == 50 {
				e.Data = json.RawMessage(`{"tokens":0,"worker":"coder-1"}`)
			}
		}), "history up to seq 150 was rewritten"},
		{"an entry after the first anchor edited", rechain(t, orig, func(e *audit.Entry) {
			if e.Seq == 155 {
				e.Event = "access.denied"
			}
		}), "history up to seq 161 was rewritten"},
		{"the tail cut off", rechain(t, firstLines(orig, 160), func(*audit.Entry) {}), "entries were removed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := audit.Verify(bytes.NewReader(tt.log), nil); err != nil {
				t.Fatalf("the rewritten log is not even a valid chain: %v", err)
			}
			_, err := s.check(t, tt.log)
			if !errors.Is(err, anchor.ErrMismatch) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Check() = %v, want ErrMismatch with %q", err, tt.want)
			}
		})
	}

	// Entries after the last anchor are not protected yet: changing them
	// goes unnoticed until the next anchor.
	tail := rechain(t, orig, func(e *audit.Entry) {
		if e.Seq == 164 {
			e.Event = "access.denied"
		}
	})
	if _, err := s.check(t, tail); err != nil {
		t.Errorf("an unanchored tail edit was flagged: %v", err)
	}
}

func firstLines(b []byte, n int) []byte {
	lines := bytes.SplitAfter(b, []byte("\n"))
	return bytes.Join(lines[:n], nil)
}

func TestAppendOnly(t *testing.T) {
	ctx := context.Background()
	s := newSetup(t)
	s.append(t, 5)
	if err := s.anchorer.Anchor(ctx, "first"); err != nil {
		t.Fatal(err)
	}
	head := s.log.Head()
	post := func(a anchor.Anchor, key ed25519.PrivateKey) int {
		t.Helper()
		signed, err := anchor.Sign(a, key)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(signed)
		resp, err := http.Post(s.srv.URL+"/v1/anchors", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	_, otherKey, _ := ed25519.GenerateKey(nil)
	rs := s.w.Receipts()
	first := rs[0].Signed.Anchor
	tests := []struct {
		name string
		a    anchor.Anchor
		key  ed25519.PrivateKey
		want int
	}{
		{"the same anchor again", first, s.brokerKey, http.StatusOK},
		{"the same seq, another hash", anchor.Anchor{Seq: first.Seq, Hash: strings.Repeat("0", 64), TS: first.TS}, s.brokerKey, http.StatusConflict},
		{"an earlier seq", anchor.Anchor{Seq: first.Seq - 1, Hash: "abc", TS: first.TS}, s.brokerKey, http.StatusConflict},
		{"signed by another key", anchor.Anchor{Seq: head.Seq + 10, Hash: "abc", TS: first.TS}, otherKey, http.StatusForbidden},
	}
	for _, tt := range tests {
		if got := post(tt.a, tt.key); got != tt.want {
			t.Errorf("%s: status %d, want %d", tt.name, got, tt.want)
		}
	}
	if n := len(s.w.Receipts()); n != 1 {
		t.Errorf("%d receipts after refused appends, want 1", n)
	}

	// The store survives a restart and is checked when it opens.
	s.srv.Close()
	_ = s.w.Close()
	s.start(t)
	if n := len(s.w.Receipts()); n != 1 {
		t.Fatalf("%d receipts after a restart", n)
	}
	s.srv.Close()
	_ = s.w.Close()
	p := filepath.Join(s.store, anchorFile)
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, bytes.Replace(b, []byte(first.Hash), []byte(strings.Repeat("f", len(first.Hash))), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(s.store, s.brokerPub, nil); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("a hand-edited store opened: %v", err)
	}
}

// TestForgedReceipts: what the verifier reads is checked against the
// witness's key, so a forged answer fails even without TLS.
func TestForgedReceipts(t *testing.T) {
	ctx := context.Background()
	s := newSetup(t)
	s.append(t, 5)
	if err := s.anchorer.Anchor(ctx, "first"); err != nil {
		t.Fatal(err)
	}
	s.append(t, 5)
	if err := s.anchorer.Anchor(ctx, "second"); err != nil {
		t.Fatal(err)
	}
	rs, _ := s.client.Receipts(ctx)
	_, impostor, _ := ed25519.GenerateKey(nil)
	tests := []struct {
		name string
		edit func([]anchor.Receipt) []anchor.Receipt
	}{
		{"hash changed", func(rs []anchor.Receipt) []anchor.Receipt { rs[0].Signed.Hash = strings.Repeat("0", 64); return rs }},
		{"signed by an impostor", func(rs []anchor.Receipt) []anchor.Receipt {
			r, _ := anchor.Countersign(rs[0], impostor)
			rs[0] = r
			return rs
		}},
		{"a receipt dropped", func(rs []anchor.Receipt) []anchor.Receipt { return rs[1:] }},
		{"reordered", func(rs []anchor.Receipt) []anchor.Receipt { rs[0], rs[1] = rs[1], rs[0]; return rs }},
	}
	for _, tt := range tests {
		forged := tt.edit(append([]anchor.Receipt{}, rs...))
		if err := anchor.CheckReceipts(forged, s.w.PublicKey(), s.brokerPub); err == nil {
			t.Errorf("%s: accepted", tt.name)
		}
	}
	if err := anchor.CheckReceipts(rs, s.w.PublicKey(), s.brokerPub); err != nil {
		t.Errorf("genuine receipts: %v", err)
	}
}

// TestAnchorerRun anchors every Every entries and retries a witness that
// was down.
func TestAnchorerRun(t *testing.T) {
	s := newSetup(t)
	s.anchorer.Every = 10
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.anchorer.Run(ctx, 5*time.Millisecond)
	// Two batches, each past Every: one anchor each, however fast the
	// entries arrive.
	s.append(t, 12)
	waitFor(t, func() bool { return len(s.w.Receipts()) == 1 })
	s.append(t, 12)
	waitFor(t, func() bool { return len(s.w.Receipts()) == 2 })

	// The witness goes down; a close is anchored once it is back.
	s.srv.Close()
	_ = s.w.Close()
	if err := s.anchorer.Anchor(ctx, "engagement eng-0001 closed"); err == nil {
		t.Fatal("anchored to a witness that is down")
	}
	s.start(t)
	waitFor(t, func() bool {
		rs := s.w.Receipts()
		return len(rs) > 0 && rs[len(rs)-1].Signed.Reason == "engagement eng-0001 closed"
	})
	var published int
	if _, err := audit.ReadFile(s.logPath, func(e audit.Entry) error {
		if e.Event == "anchor.published" {
			published++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if published != len(s.w.Receipts()) {
		t.Errorf("%d anchor.published entries for %d receipts", published, len(s.w.Receipts()))
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
