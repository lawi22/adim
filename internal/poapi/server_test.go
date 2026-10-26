package poapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuthentication(t *testing.T) {
	const token = "s3cret"
	srv, err := NewServer(nil, HashToken(token), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	routes := []struct{ method, path string }{
		{"POST", "/v1/engagements"},
		{"GET", "/v1/engagements"},
		{"GET", "/v1/engagements/eng-0001"},
		{"PUT", "/v1/engagements/eng-0001/brief"},
		{"POST", "/v1/engagements/eng-0001/proposal"},
		{"GET", "/v1/engagements/eng-0001/proposal"},
		{"POST", "/v1/engagements/eng-0001/approve"},
		{"POST", "/v1/engagements/eng-0001/deny"},
		{"POST", "/v1/engagements/eng-0001/workers/coder-1/suspend"},
		{"POST", "/v1/engagements/eng-0001/workers/coder-1/terminate"},
		{"POST", "/v1/engagements/eng-0001/close"},
		{"POST", "/v1/engagements/eng-0001/amendment"},
		{"GET", "/v1/engagements/eng-0001/amendment"},
		{"POST", "/v1/engagements/eng-0001/amendment/approve"},
		{"POST", "/v1/engagements/eng-0001/amendment/deny"},
		{"GET", "/v1/engagements/eng-0001/review"},
		{"POST", "/v1/engagements/eng-0001/review/recheck"},
		{"POST", "/v1/engagements/eng-0001/promote"},
		{"POST", "/v1/engagements/eng-0001/reject"},
		{"GET", "/v1/engagements/eng-0001/pm"},
		{"POST", "/v1/engagements/eng-0001/pm/approve"},
		{"GET", "/v1/audit"},
		{"GET", "/v1/repos"},
		{"GET", "/v1/events?engagement=eng-0001"},
		{"GET", "/nonexistent"},
	}
	for _, auth := range []string{"", "Bearer", "Bearer wrong", "Basic czNjcmV0", "bearer " + token, token} {
		for _, rt := range routes {
			req := httptest.NewRequest(rt.method, rt.path, strings.NewReader("{}"))
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s with %q: status %d, want 401", rt.method, rt.path, auth, rec.Code)
			}
		}
	}
}

func TestNewServerRejectsBadHash(t *testing.T) {
	for _, h := range []string{"", "abc", strings.Repeat("z", 64), HashToken("x")[:62]} {
		if _, err := NewServer(nil, h, "", nil); err == nil {
			t.Errorf("NewServer(%q) succeeded", h)
		}
	}
	if _, err := NewServer(nil, HashToken("x")+"\n", "", nil); err != nil {
		t.Errorf("hash with trailing newline rejected: %v", err)
	}
}
