package anchor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lawi22/adim/internal/audit"
)

// MaxBody bounds a witness request or response.
const MaxBody = 16 << 20

// ErrorResponse is the body of every witness error.
type ErrorResponse struct {
	Error string `json:"error"`
}

// KeyResponse is the witness's public key.
type KeyResponse struct {
	Key string `json:"key"`
}

// APIError is a non-2xx answer from the witness.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("witness: %d %s", e.Status, e.Message) }

// Client talks to a witness. Everything it reads is checked against the
// witness's public key, so it needs no TLS to trust the answers.
type Client struct {
	base    string
	witness ed25519.PublicKey
	hc      *http.Client
}

// NewClient returns a client for the witness at base, whose public key is
// witness.
func NewClient(base string, witness ed25519.PublicKey) *Client {
	return &Client{base: strings.TrimSuffix(base, "/"), witness: witness, hc: &http.Client{Timeout: 30 * time.Second}}
}

// Append publishes a signed anchor and returns the witness's receipt,
// checked against the witness's key.
func (c *Client) Append(ctx context.Context, s Signed) (*Receipt, error) {
	var r Receipt
	if err := c.do(ctx, http.MethodPost, "/v1/anchors", s, &r); err != nil {
		return nil, err
	}
	if err := VerifyReceipt(r, c.witness, nil); err != nil {
		return nil, err
	}
	if r.Signed.Seq != s.Seq || r.Signed.Hash != s.Hash || r.Signed.BrokerSig != s.BrokerSig {
		return nil, fmt.Errorf("witness receipt %d is for another anchor", r.Index)
	}
	return &r, nil
}

// Receipts returns every receipt the witness holds, unchecked; see
// CheckReceipts.
func (c *Client) Receipts(ctx context.Context) ([]Receipt, error) {
	var rs []Receipt
	return rs, c.do(ctx, http.MethodGet, "/v1/anchors", nil, &rs)
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("witness at %s: %w", c.base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	rb := io.LimitReader(resp.Body, MaxBody)
	if resp.StatusCode != http.StatusOK {
		var e ErrorResponse
		if json.NewDecoder(rb).Decode(&e) != nil || e.Error == "" {
			e.Error = resp.Status
		}
		return &APIError{Status: resp.StatusCode, Message: e.Error}
	}
	if err := json.NewDecoder(rb).Decode(out); err != nil {
		return fmt.Errorf("decode witness response: %w", err)
	}
	return nil
}

// Witness is where an Anchorer publishes; *Client is one.
type Witness interface {
	Append(ctx context.Context, s Signed) (*Receipt, error)
}

// DefaultEvery is how many audit entries may pass between anchors.
const DefaultEvery = 100

// Anchorer publishes the audit head: on request, such as when an
// engagement closes, and whenever Every entries have been written since
// the last anchor. A witness that is down never blocks the broker; the
// anchor is retried.
type Anchorer struct {
	Log     *audit.Log
	Witness Witness
	Key     ed25519.PrivateKey
	URL     string // for the audit entry
	Every   uint64
	Now     func() time.Time
	Logger  *slog.Logger

	mu      sync.Mutex
	last    uint64 // the last seq anchored
	pending string // why an anchor is still owed, after a failure
}

// Anchor publishes the current head now, unless it is anchored already,
// and records anchor.published in the audit log.
func (a *Anchorer) Anchor(ctx context.Context, reason string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	head := a.Log.Head()
	if head.Seq == 0 || head.Seq <= a.last {
		return nil
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	s, err := Sign(Anchor{Seq: head.Seq, Hash: head.Hash, TS: now().UTC().Format(time.RFC3339), Reason: reason}, a.Key)
	if err != nil {
		return err
	}
	r, err := a.Witness.Append(ctx, s)
	if err != nil {
		a.pending = reason
		return fmt.Errorf("anchor seq %d: %w", head.Seq, err)
	}
	a.last, a.pending = head.Seq, ""
	if _, err := a.Log.Append(ctx, audit.Record{Actor: audit.ActorBroker, Event: "anchor.published", Data: map[string]any{
		"seq": head.Seq, "hash": head.Hash, "reason": reason, "witness": a.URL, "witness_index": r.Index,
	}}); err != nil {
		return fmt.Errorf("record anchor: %w", err)
	}
	return nil
}

// Run anchors every Every entries, and retries failed anchors, until ctx
// is cancelled.
func (a *Anchorer) Run(ctx context.Context, interval time.Duration) {
	every := a.Every
	if every == 0 {
		every = DefaultEvery
	}
	log := a.Logger
	if log == nil {
		log = slog.Default()
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.mu.Lock()
		reason := a.pending
		due := a.Log.Head().Seq >= a.last+every
		a.mu.Unlock()
		if reason == "" && !due {
			continue
		}
		if reason == "" {
			reason = fmt.Sprintf("every %d entries", every)
		}
		if err := a.Anchor(ctx, reason); err != nil && ctx.Err() == nil {
			log.Warn("anchor not published; will retry", "err", err)
		}
	}
}
