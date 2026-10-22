package audit

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite examples/audit/demo.jsonl")

// fixedClock returns a clock that starts at a fixed time and advances one
// second per call.
func fixedClock() func() time.Time {
	var mu sync.Mutex
	t := time.Date(2026, 10, 22, 13, 0, 0, 0, time.UTC)
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		t = t.Add(time.Second)
		return t
	}
}

func openTemp(t *testing.T) (*Log, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path, Options{Now: fixedClock()})
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, path
}

func mustAppend(t *testing.T, l *Log, r Record) Entry {
	t.Helper()
	e, err := l.Append(context.Background(), r)
	if err != nil {
		t.Fatalf("Append(%s) error = %v", r.Event, err)
	}
	return e
}

// demoRecords is a hand-played engagement, as in M3 with the PO as PM.
func demoRecords() []Record {
	const eng = "eng-0001"
	return []Record{
		{eng, ActorPO, "engagement.created", map[string]any{"target_repo": "examples/toy-repo"}},
		{eng, ActorPO, "brief.set", map[string]any{"brief": "Fix the off-by-one in pagination"}},
		{eng, PMActor(eng), "proposal.submitted", map[string]any{"workers": []any{"coder-1", "tester-1"}}},
		{eng, ActorPO, "manifest.approved", map[string]any{
			"manifests_sha256": "c6114dc26f4e50c6d8d9a18743101e0304f8672315e85f576af696ded9f61686",
			"workers":          []any{"coder-1", "tester-1"},
		}},
		{eng, ActorBroker, "worker.provisioned", map[string]any{"worker": "coder-1", "uid": 100001}},
		{eng, ActorProxy, "model.call", map[string]any{"worker": "coder-1", "input_tokens": 5120, "output_tokens": 830}},
		{eng, WorkerActor(eng, "coder-1"), "access.denied", map[string]any{"path": "/etc/passwd", "op": "read"}},
		{eng, ActorBroker, "worker.provisioned", map[string]any{"worker": "tester-1", "uid": 100002}},
		{eng, ActorBroker, "worker.terminated", map[string]any{"worker": "coder-1", "reason": "finished"}},
		{eng, ActorPO, "engagement.closed", nil},
	}
}

func writeDemo(t *testing.T) (string, []byte) {
	t.Helper()
	l, path := openTemp(t)
	for _, r := range demoRecords() {
		mustAppend(t, l, r)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: test temp file.
	if err != nil {
		t.Fatal(err)
	}
	return path, b
}

func TestAppendAndVerify(t *testing.T) {
	_, b := writeDemo(t)
	var seen []uint64
	head, err := Verify(bytes.NewReader(b), func(e Entry) error {
		seen = append(seen, e.Seq)
		return nil
	})
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if head.Seq != 10 || len(seen) != 10 || seen[0] != 1 || seen[9] != 10 {
		t.Errorf("head = %+v, seen = %v", head, seen)
	}
	first := strings.SplitN(string(b), "\n", 2)[0]
	if !strings.Contains(first, `"prev":"`+Genesis+`"`) || !strings.HasPrefix(first, `{"actor":"po","data":{"target_repo"`) {
		t.Errorf("first line = %s", first)
	}
}

// TestDemoLog keeps examples/audit/demo.jsonl in step with the writer.
func TestDemoLog(t *testing.T) {
	_, b := writeDemo(t)
	const golden = "../../examples/audit/demo.jsonl"
	if *update {
		if err := os.WriteFile(golden, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/audit -update)", err)
	}
	if !bytes.Equal(b, want) {
		t.Errorf("%s is stale; run go test ./internal/audit -update", golden)
	}
}

// TestTamperDetection is the M2 done-when: any change, deletion or
// reordering fails verification at the exact sequence number.
func TestTamperDetection(t *testing.T) {
	_, b := writeDemo(t)
	orig := strings.SplitAfter(string(b), "\n")
	orig = orig[:len(orig)-1] // drop the empty string after the final newline
	if len(orig) != 10 {
		t.Fatalf("got %d lines", len(orig))
	}

	// lines returns a fresh copy of the demo log as lines, index 0 = seq 1.
	lines := func() []string { return append([]string(nil), orig...) }
	replace := func(t *testing.T, line, old, repl string) string {
		t.Helper()
		if !strings.Contains(line, old) {
			t.Fatalf("%q not in line", old)
		}
		return strings.Replace(line, old, repl, 1)
	}
	// rehash rewrites a line with a correct hash for its new contents, as
	// someone who knows the scheme would.
	rehash := func(t *testing.T, line string) string {
		t.Helper()
		e, err := decodeLoose(strings.TrimSuffix(line, "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if e.Hash, err = computeHash(e); err != nil {
			t.Fatal(err)
		}
		return mustCanon(t, e) + "\n"
	}

	tests := []struct {
		name    string
		tamper  func(t *testing.T) []string
		wantSeq uint64
		reason  string
	}{
		{"change data", func(t *testing.T) []string {
			l := lines()
			l[4] = replace(t, l[4], `"uid":100001`, `"uid":0`)
			return l
		}, 5, "hash does not match"},
		{"change actor", func(t *testing.T) []string {
			l := lines()
			l[6] = replace(t, l[6], `"actor":"worker:eng-0001/coder-1"`, `"actor":"broker"`)
			return l
		}, 7, "hash does not match"},
		{"change event", func(t *testing.T) []string {
			l := lines()
			l[3] = replace(t, l[3], `manifest.approved`, `manifest.denied`)
			return l
		}, 4, "hash does not match"},
		{"change timestamp", func(t *testing.T) []string {
			l := lines()
			l[2] = replace(t, l[2], `13:00:03Z`, `13:00:04Z`)
			return l
		}, 3, "hash does not match"},
		{"change hash", func(t *testing.T) []string {
			l := lines()
			l[8] = replace(t, l[8], `"hash":"`, `"hash":"0`)
			return l
		}, 9, "hash does not match"},
		{"change seq", func(t *testing.T) []string {
			l := lines()
			l[5] = replace(t, l[5], `"seq":6`, `"seq":60`)
			return l
		}, 6, "expected seq 6, found seq 60"},
		{"rewrite with recomputed hash", func(t *testing.T) []string {
			l := lines()
			l[4] = rehash(t, replace(t, l[4], `"uid":100001`, `"uid":0`))
			return l
		}, 6, "prev does not match the hash of seq 5"},
		{"reformat whitespace", func(t *testing.T) []string {
			l := lines()
			l[1] = replace(t, l[1], `{"actor"`, `{ "actor"`)
			return l
		}, 2, "not the canonical form"},
		{"add field", func(t *testing.T) []string {
			l := lines()
			l[1] = replace(t, l[1], `{"actor"`, `{"approved":true,"actor"`)
			return l
		}, 2, `unknown field "approved"`},
		{"delete first", func(*testing.T) []string { return lines()[1:] }, 1, "expected seq 1, found seq 2"},
		{"delete middle", func(*testing.T) []string {
			l := lines()
			return append(l[:4:4], l[5:]...)
		}, 5, "expected seq 5, found seq 6"},
		{"delete second to last", func(*testing.T) []string {
			l := lines()
			return append(l[:8:8], l[9])
		}, 9, "expected seq 9, found seq 10"},
		{"swap adjacent", func(*testing.T) []string {
			l := lines()
			l[3], l[4] = l[4], l[3]
			return l
		}, 4, "expected seq 4, found seq 5"},
		{"move last to first", func(*testing.T) []string {
			l := lines()
			return append([]string{l[9]}, l[:9]...)
		}, 1, "expected seq 1, found seq 10"},
		{"duplicate line", func(*testing.T) []string {
			l := lines()
			return append(l[:6:6], append([]string{l[5]}, l[6:]...)...)
		}, 7, "expected seq 7, found seq 6"},
		{"insert blank line", func(*testing.T) []string {
			l := lines()
			return append(l[:2:2], append([]string{"\n"}, l[2:]...)...)
		}, 3, "empty line"},
		{"insert garbage", func(*testing.T) []string {
			l := lines()
			return append(l[:2:2], append([]string{"not json\n"}, l[2:]...)...)
		}, 3, "invalid entry"},
		{"torn last line", func(*testing.T) []string {
			l := lines()
			l[9] = l[9][:len(l[9])/2]
			return l
		}, 10, "not newline-terminated"},
		{"missing final newline", func(*testing.T) []string {
			l := lines()
			l[9] = strings.TrimSuffix(l[9], "\n")
			return l
		}, 10, "not newline-terminated"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Verify(strings.NewReader(strings.Join(tt.tamper(t), "")), nil)
			var ce *ChainError
			if !errors.As(err, &ce) {
				t.Fatalf("Verify() error = %v, want *ChainError", err)
			}
			t.Logf("%v", err)
			if ce.Seq != tt.wantSeq || !strings.Contains(ce.Reason, tt.reason) {
				t.Errorf("got seq %d %q, want seq %d with %q", ce.Seq, ce.Reason, tt.wantSeq, tt.reason)
			}
		})
	}
}

// TestTruncationNeedsAnchor documents the limit of a local chain: removing
// entries from the end leaves a valid, shorter chain. Only comparing the
// head with an anchor (M8) catches it.
func TestTruncationNeedsAnchor(t *testing.T) {
	_, b := writeDemo(t)
	full, err := Verify(bytes.NewReader(b), nil)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(b), "\n")
	cut, err := Verify(strings.NewReader(strings.Join(lines[:9], "")), nil)
	if err != nil {
		t.Fatalf("Verify(truncated) error = %v", err)
	}
	if cut.Seq != 9 || cut.Hash == full.Hash {
		t.Errorf("truncated head = %+v, full head = %+v; heads must differ", cut, full)
	}
}

func TestConcurrentWriters(t *testing.T) {
	l, path := openTemp(t)
	const writers, each = 32, 25
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for w := range writers {
		wg.Go(func() {
			worker := fmt.Sprintf("coder-%d", w)
			for i := range each {
				_, err := l.Append(context.Background(), Record{
					Engagement: "eng-0001", Actor: ActorProxy, Event: "model.call",
					Data: map[string]any{"worker": worker, "call": i},
				})
				if err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("Append() error = %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) //nolint:gosec // G304: test temp file.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	perWorker := map[string]int{}
	head, err := Verify(f, func(e Entry) error {
		perWorker[e.Workers()[0]]++
		return nil
	})
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if head.Seq != writers*each {
		t.Errorf("head seq = %d, want %d", head.Seq, writers*each)
	}
	for w, n := range perWorker {
		if n != each {
			t.Errorf("%s has %d entries, want %d", w, n, each)
		}
	}
}

func TestReopenContinuesChain(t *testing.T) {
	path, _ := writeDemo(t)
	l, err := Open(path, Options{Now: fixedClock()})
	if err != nil {
		t.Fatal(err)
	}
	if h := l.Head(); h.Seq != 10 {
		t.Fatalf("Head() after reopen = %+v, want seq 10", h)
	}
	e := mustAppend(t, l, Record{Actor: ActorBroker, Event: "anchor.published", Data: map[string]any{"head_seq": 10}})
	if e.Seq != 11 {
		t.Errorf("seq = %d, want 11", e.Seq)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: test temp file.
	if err != nil {
		t.Fatal(err)
	}
	if head, err := Verify(bytes.NewReader(b), nil); err != nil || head.Seq != 11 {
		t.Errorf("Verify() = %+v, %v", head, err)
	}
}

func TestOpenRefusesBrokenChain(t *testing.T) {
	path, b := writeDemo(t)
	tampered := bytes.Replace(b, []byte(`"uid":100001`), []byte(`"uid":0`), 1)
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(path, Options{})
	var ce *ChainError
	if !errors.As(err, &ce) || ce.Seq != 5 {
		t.Errorf("Open() error = %v, want chain broken at seq 5", err)
	}
}

func TestOpenIsExclusive(t *testing.T) {
	_, path := openTemp(t)
	if _, err := Open(path, Options{}); err == nil || !strings.Contains(err.Error(), "another adimd") {
		t.Errorf("second Open() error = %v, want lock failure", err)
	}
}

func TestOpenCreatesPrivateFile(t *testing.T) {
	_, path := openTemp(t)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %o, want 600", perm)
	}
}

func TestAppendRejectsInvalidRecords(t *testing.T) {
	l, _ := openTemp(t)
	tests := []struct {
		name    string
		rec     Record
		wantErr string
	}{
		{"unknown event", Record{Actor: ActorPO, Event: "access.granted"}, `unknown event "access.granted"`},
		{"unknown actor", Record{Actor: "root", Event: "brief.set"}, `unknown actor "root"`},
		{"worker of another engagement", Record{Engagement: "eng-0001", Actor: WorkerActor("eng-0002", "coder-1"), Event: "access.denied"}, "does not belong to engagement"},
		{"pm without engagement", Record{Actor: PMActor("eng-0001"), Event: "report.submitted"}, "does not belong to engagement"},
		{"bad worker in actor", Record{Engagement: "eng-0001", Actor: "worker:eng-0001/../x", Event: "access.denied"}, "does not belong"},
		{"bad engagement", Record{Engagement: "eng-1", Actor: ActorPO, Event: "brief.set"}, `engagement "eng-1" is invalid`},
		{"float data", Record{Actor: ActorProxy, Event: "model.call", Data: map[string]any{"cost": 0.5}}, "unsupported number"},
		{"oversized data", Record{Actor: ActorProxy, Event: "model.call", Data: map[string]any{"x": strings.Repeat("a", MaxEntrySize)}}, "limit is"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := l.Append(context.Background(), tt.rec)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Append() error = %v, want %q", err, tt.wantErr)
			}
		})
	}
	// Rejected records consume no sequence numbers.
	if e := mustAppend(t, l, Record{Actor: ActorPO, Event: "brief.set"}); e.Seq != 1 {
		t.Errorf("seq after rejections = %d, want 1", e.Seq)
	}
}

func TestAppendAfterClose(t *testing.T) {
	l, _ := openTemp(t)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(context.Background(), Record{Actor: ActorPO, Event: "brief.set"}); !errors.Is(err, ErrClosed) {
		t.Errorf("Append() after Close error = %v, want ErrClosed", err)
	}
}

func TestWorkers(t *testing.T) {
	tests := []struct {
		name string
		e    Entry
		want string
	}{
		{"worker actor", Entry{Actor: "worker:eng-0001/coder-1", Data: []byte(`{}`)}, "coder-1"},
		{"data worker", Entry{Actor: "broker", Data: []byte(`{"worker":"tester-1"}`)}, "tester-1"},
		{"data workers", Entry{Actor: "po", Data: []byte(`{"workers":["coder-1","tester-1"]}`)}, "coder-1,tester-1"},
		{"none", Entry{Actor: "po", Data: []byte(`{"worker":7}`)}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := strings.Join(tt.e.Workers(), ","); got != tt.want {
				t.Errorf("Workers() = %q, want %q", got, tt.want)
			}
		})
	}
}
