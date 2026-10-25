package proxyapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeLedger struct{ err error }

func (f fakeLedger) Authorize(_ context.Context, req AuthorizeRequest) (*Grant, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &Grant{Engagement: "eng-0001", Worker: "coder-1", Model: req.Model, Remaining: 42}, nil
}

func (f fakeLedger) Record(_ context.Context, req RecordRequest) (*RecordResult, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &RecordResult{Used: req.InputTokens, Budget: 100, Remaining: 100 - req.InputTokens}, nil
}

// serve runs the handler on a real unix socket and returns a client.
func serve(t *testing.T, l Ledger) *Client {
	t.Helper()
	// Unix socket paths are short on macOS; t.TempDir can be too long.
	dir, err := os.MkdirTemp("", "pa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "run", "proxy.sock")
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o666 {
		t.Errorf("socket mode %v, %v", fi.Mode(), err)
	}
	srv := &http.Server{Handler: Handler(l, nil)} //nolint:gosec // G112: test server.
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return NewClient(path)
}

func TestRoundTrip(t *testing.T) {
	c := serve(t, fakeLedger{})
	ctx := context.Background()
	g, err := c.Authorize(ctx, AuthorizeRequest{TokenHash: "h", Model: "m"})
	if err != nil || g.Worker != "coder-1" || g.Remaining != 42 || g.Model != "m" {
		t.Errorf("Authorize() = %+v, %v", g, err)
	}
	r, err := c.Record(ctx, RecordRequest{TokenHash: "h", InputTokens: 30, ToolCalls: []string{"a"}})
	if err != nil || r.Used != 30 || r.Remaining != 70 {
		t.Errorf("Record() = %+v, %v", r, err)
	}
}

func TestErrorStatus(t *testing.T) {
	tests := []struct {
		err  error
		want int
	}{
		{fmt.Errorf("%w: x", ErrUnknownToken), http.StatusUnauthorized},
		{fmt.Errorf("%w: budget", ErrDenied), http.StatusForbidden},
		{fmt.Errorf("%w: bad", ErrInvalid), http.StatusBadRequest},
		{errors.New("disk full"), http.StatusInternalServerError},
	}
	for _, tt := range tests {
		c := serve(t, fakeLedger{err: tt.err})
		_, err := c.Authorize(context.Background(), AuthorizeRequest{TokenHash: "h"})
		var ae *APIError
		if !errors.As(err, &ae) || ae.Status != tt.want {
			t.Errorf("error %v: got %v, want status %d", tt.err, err, tt.want)
		}
	}
}

func TestRejectsUnknownFields(t *testing.T) {
	c := serve(t, fakeLedger{})
	err := c.do(context.Background(), "/v1/authorize", map[string]any{"token_sha256": "h", "admin": true}, &Grant{})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusBadRequest {
		t.Errorf("unknown field: %v", err)
	}
	err = c.do(context.Background(), "/v1/engagements", map[string]any{}, &Grant{})
	if !errors.As(err, &ae) || ae.Status != http.StatusNotFound {
		t.Errorf("other path: %v", err)
	}
}

func TestListenReplacesStaleSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "pa")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "proxy.sock")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
}

// TestNoPORoutes: invariant 8. The proxy socket serves the ledger and
// nothing else; promotion and every other PO action exist only on the PO
// API.
func TestNoPORoutes(t *testing.T) {
	h := Handler(fakeLedger{}, nil)
	for _, rt := range []struct{ method, path string }{
		{"POST", "/v1/engagements/eng-0001/promote"},
		{"POST", "/v1/engagements/eng-0001/reject"},
		{"POST", "/v1/engagements/eng-0001/approve"},
		{"POST", "/v1/engagements/eng-0001/amendment/approve"},
		{"GET", "/v1/engagements/eng-0001/review"},
		{"GET", "/v1/audit"},
	} {
		req := httptest.NewRequest(rt.method, rt.path, strings.NewReader("{}"))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s on the proxy socket: status %d, want 404", rt.method, rt.path, rec.Code)
		}
	}
}
