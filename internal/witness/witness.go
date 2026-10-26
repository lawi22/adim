// Package witness is adim-witness: an append-only record of the audit
// heads adimd publishes, kept on another machine. adimd can append, with
// its own key, but never rewrite: the witness accepts only anchors past
// the last one it holds, and countersigns each so readers can trust what
// it serves.
package witness

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/lawi22/adim/internal/anchor"
)

// File names in the store directory.
const (
	KeyFile    = "witness_ed25519"
	anchorFile = "anchors.jsonl"
)

// Witness holds the store.
type Witness struct {
	mu       sync.Mutex
	f        *os.File
	receipts []anchor.Receipt
	key      ed25519.PrivateKey
	broker   ed25519.PublicKey
	now      func() time.Time
	log      *slog.Logger
}

// Open opens the store in dir, creating it and the witness's key on first
// use. Every stored receipt is checked again: a store edited by hand
// refuses to open.
func Open(dir string, broker ed25519.PublicKey, logger *slog.Logger) (*Witness, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if len(broker) != ed25519.PublicKeySize {
		return nil, errors.New("witness: no broker public key")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("witness store: %w", err)
	}
	keyPath := filepath.Join(dir, KeyFile)
	if _, err := os.Stat(keyPath); errors.Is(err, fs.ErrNotExist) {
		if _, err := anchor.GenerateKey(keyPath); err != nil {
			return nil, err
		}
		logger.Info("generated the witness key", "public", keyPath+".pub")
	}
	key, err := anchor.LoadPrivate(keyPath)
	if err != nil {
		return nil, err
	}
	w := &Witness{key: key, broker: broker, now: time.Now, log: logger}
	path := filepath.Join(dir, anchorFile)
	if err := w.load(path); err != nil {
		return nil, err
	}
	w.f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) //nolint:gosec // G304: the witness's own store.
	if err != nil {
		return nil, fmt.Errorf("witness store: %w", err)
	}
	return w, nil
}

func (w *Witness) load(path string) error {
	f, err := os.Open(path) //nolint:gosec // G304: the witness's own store.
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("witness store: %w", err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), anchor.MaxBody)
	for sc.Scan() {
		var r anchor.Receipt
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return fmt.Errorf("witness store line %d: %w", len(w.receipts)+1, err)
		}
		w.receipts = append(w.receipts, r)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("witness store: %w", err)
	}
	if err := anchor.CheckReceipts(w.receipts, w.key.Public().(ed25519.PublicKey), w.broker); err != nil {
		return fmt.Errorf("witness store is damaged: %w", err)
	}
	return nil
}

// Close closes the store.
func (w *Witness) Close() error { return w.f.Close() }

// PublicKey is the witness's public key.
func (w *Witness) PublicKey() ed25519.PublicKey { return w.key.Public().(ed25519.PublicKey) }

// Errors Append returns.
var (
	ErrSignature = errors.New("not signed by adimd's key")
	ErrRewrite   = errors.New("refused: the witness only appends")
)

// Append stores a signed anchor past the last one and returns its
// receipt. Re-sending the latest anchor returns its receipt again.
func (w *Witness) Append(s anchor.Signed) (*anchor.Receipt, error) {
	if err := anchor.VerifyAnchor(s, w.broker); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	if s.Hash == "" || len(s.Hash) > 128 || len(s.Reason) > 200 || len(s.TS) > 64 {
		return nil, fmt.Errorf("%w: malformed anchor", ErrSignature)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if n := len(w.receipts); n > 0 {
		last := w.receipts[n-1]
		switch {
		case s.Seq == last.Signed.Seq && s.Hash == last.Signed.Hash:
			r := last
			return &r, nil
		case s.Seq <= last.Signed.Seq:
			w.log.Warn("refused an anchor at or before the last one", "seq", s.Seq, "last", last.Signed.Seq)
			return nil, fmt.Errorf("%w: seq %d is at or before the last anchored seq %d", ErrRewrite, s.Seq, last.Signed.Seq)
		}
	}
	r, err := anchor.Countersign(anchor.Receipt{
		Index: uint64(len(w.receipts)), Signed: s, WitnessTS: w.now().UTC().Format(time.RFC3339),
	}, w.key)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if _, err := w.f.Write(append(b, '\n')); err != nil {
		return nil, fmt.Errorf("witness store: %w", err)
	}
	if err := w.f.Sync(); err != nil {
		return nil, fmt.Errorf("witness store: %w", err)
	}
	w.receipts = append(w.receipts, r)
	return &r, nil
}

// Receipts returns every stored receipt.
func (w *Witness) Receipts() []anchor.Receipt {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]anchor.Receipt{}, w.receipts...)
}

// Handler serves the witness API. Reads need no credential: anchors are
// hashes, and every receipt is signed.
func (w *Witness) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/anchors", func(rw http.ResponseWriter, r *http.Request) {
		var s anchor.Signed
		dec := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&s); err != nil {
			writeJSON(rw, http.StatusBadRequest, anchor.ErrorResponse{Error: "invalid anchor: " + err.Error()})
			return
		}
		rc, err := w.Append(s)
		switch {
		case errors.Is(err, ErrSignature):
			writeJSON(rw, http.StatusForbidden, anchor.ErrorResponse{Error: err.Error()})
		case errors.Is(err, ErrRewrite):
			writeJSON(rw, http.StatusConflict, anchor.ErrorResponse{Error: err.Error()})
		case err != nil:
			w.log.Error("append anchor", "err", err)
			writeJSON(rw, http.StatusInternalServerError, anchor.ErrorResponse{Error: "could not store the anchor"})
		default:
			writeJSON(rw, http.StatusOK, rc)
		}
	})
	mux.HandleFunc("GET /v1/anchors", func(rw http.ResponseWriter, _ *http.Request) {
		writeJSON(rw, http.StatusOK, w.Receipts())
	})
	mux.HandleFunc("GET /v1/key", func(rw http.ResponseWriter, _ *http.Request) {
		writeJSON(rw, http.StatusOK, anchor.KeyResponse{Key: anchor.PublicString(w.PublicKey())})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Serve runs the witness at addr until ctx is cancelled.
func (w *Witness) Serve(ctx context.Context, addr string) error {
	srv := &http.Server{Addr: addr, Handler: w.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}
