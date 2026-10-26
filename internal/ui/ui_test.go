package ui

import (
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
)

const (
	token  = "po-token-for-tests"
	secret = "0123456789abcdef0123456789abcdef0123456789abcdef"
	port   = "7301"
)

// hostile is agent text: a terminal escape, a bidi override and markup.
const hostile = `{"reason":"\u001b[2J\u202egnp.exe<script>alert(1)</script><img src=x onerror=alert(2)>"}`

type upstream struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func newServer(t *testing.T) (*Server, *upstream) {
	t.Helper()
	up := &upstream{}
	adimd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.mu.Lock()
		up.reqs = append(up.reqs, r.Clone(r.Context()))
		up.mu.Unlock()
		w.Header().Set("Set-Cookie", "evil=1")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, hostile)
	}))
	t.Cleanup(adimd.Close)
	s, err := New(adimd.URL, token, secret, port, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return s, up
}

func do(t *testing.T, h http.Handler, method, path string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = "127.0.0.1:" + port
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

var session = map[string]string{"Cookie": cookieName + "=" + secret}

func with(m map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

// TestInvariant11Access: only a request with the session cookie, to the
// loopback host and from the app's own origin, reaches adimd.
func TestInvariant11Access(t *testing.T) {
	s, up := newServer(t)
	h := s.Handler()
	tests := []struct {
		name   string
		method string
		path   string
		hdr    map[string]string
		body   string
		want   int
	}{
		{"no session", "GET", "/api/v1/engagements", nil, "", http.StatusUnauthorized},
		{"wrong session", "GET", "/api/v1/engagements", map[string]string{"Cookie": cookieName + "=nope"}, "", http.StatusUnauthorized},
		{"foreign host (DNS rebinding)", "GET", "/api/v1/engagements", with(session, "Host", "evil.example:"+port), "", http.StatusForbidden},
		{"other port", "GET", "/api/v1/engagements", with(session, "Host", "127.0.0.1:9999"), "", http.StatusForbidden},
		{"cross-origin", "POST", "/api/v1/engagements", with(session, "Origin", "https://evil.example", "Content-Type", "application/json"), "{}", http.StatusForbidden},
		{"form post", "POST", "/api/v1/engagements", with(session, "Content-Type", "application/x-www-form-urlencoded"), "repo=x", http.StatusUnsupportedMediaType},
		{"delete", "DELETE", "/api/v1/engagements/eng-0001", session, "", http.StatusMethodNotAllowed},
		{"page from a foreign host", "GET", "/", map[string]string{"Host": "evil.example"}, "", http.StatusForbidden},
		{"allowed get", "GET", "/api/v1/engagements", session, "", http.StatusOK},
		{"allowed post, localhost", "POST", "/api/v1/engagements", with(session, "Host", "localhost:"+port, "Origin", "http://localhost:"+port, "Content-Type", "application/json"), "{}", http.StatusOK},
		{"app page", "GET", "/", nil, "", http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(t, h, tt.method, tt.path, tt.hdr, tt.body)
			if rec.Code != tt.want {
				t.Errorf("status %d, want %d: %s", rec.Code, tt.want, rec.Body)
			}
			if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") ||
				rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Errorf("security headers missing: %v", rec.Header())
			}
		})
	}
	if len(up.reqs) != 2 {
		t.Errorf("%d requests reached adimd, want only the 2 allowed", len(up.reqs))
	}
}

func TestSession(t *testing.T) {
	s, _ := newServer(t)
	h := s.Handler()
	json := map[string]string{"Content-Type": "application/json"}
	if rec := do(t, h, "POST", "/session", json, `{"secret":"guess"}`); rec.Code != http.StatusUnauthorized || len(rec.Result().Cookies()) != 0 {
		t.Errorf("wrong secret: %d %v", rec.Code, rec.Result().Cookies())
	}
	if rec := do(t, h, "GET", "/session?secret="+secret, nil, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("secret in a GET: %d", rec.Code)
	}
	rec := do(t, h, "POST", "/session", json, `{"secret":"`+secret+`"}`)
	cs := rec.Result().Cookies()
	if rec.Code != http.StatusOK || len(cs) != 1 || cs[0].Name != cookieName || !cs[0].HttpOnly || cs[0].SameSite != http.SameSiteStrictMode {
		t.Errorf("session: %d %+v", rec.Code, cs)
	}
}

// TestProxy: adimd gets the PO token and nothing the browser sent about
// credentials; the browser gets adimd's answer byte for byte, and never
// the token.
func TestProxy(t *testing.T) {
	s, up := newServer(t)
	rec := do(t, s.Handler(), "GET", "/api/v1/audit?engagement=eng-0001",
		with(session, "Authorization", "Bearer forged", "Referer", "http://127.0.0.1:"+port+"/"), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if got := rec.Body.String(); got != hostile {
		t.Errorf("body changed on the way:\n got %q\nwant %q", got, hostile)
	}
	if strings.Contains(rec.Body.String()+strings.Join(rec.Header().Values("Set-Cookie"), ""), token) || rec.Header().Get("Set-Cookie") != "" {
		t.Errorf("the response leaks a token or a cookie: %v", rec.Header())
	}
	r := up.reqs[0]
	if r.URL.Path != "/v1/audit" || r.URL.Query().Get("engagement") != "eng-0001" {
		t.Errorf("forwarded to %s", r.URL)
	}
	if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" {
		t.Errorf("forwarded headers: %v", r.Header)
	}
}

// TestInvariant11Static: the app never turns a string into markup, runs
// none inline, and loads nothing from elsewhere.
func TestInvariant11Static(t *testing.T) {
	// Every DOM API that parses a string as markup, or runs one as code.
	forbidden := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser|parseFromString|setHTML|srcdoc|\beval\s*\(|new\s+Function|setAttribute\(\s*["']on|\.src\s*=|https?://`)
	inlineHandler := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	inlineScript := regexp.MustCompile(`(?i)<script(?:\s[^>]*)?>[^<]+</script>|<script(?:\s(?:[^s>]|s[^r>])*)?>`)
	n := 0
	err := fs.WalkDir(webFS, "web", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		b, err := webFS.ReadFile(p)
		if err != nil {
			return err
		}
		src := string(b)
		if m := forbidden.FindString(src); m != "" {
			t.Errorf("%s uses %q", p, m)
		}
		if strings.HasSuffix(p, ".html") {
			if m := inlineHandler.FindString(src); m != "" {
				t.Errorf("%s has an inline event handler %q", p, m)
			}
			if m := inlineScript.FindString(src); m != "" {
				t.Errorf("%s has an inline script %q", p, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 4 {
		t.Fatalf("only %d files checked", n)
	}
}

func TestListenLoopbackOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "192.168.1.5:0"} {
		if ln, _, err := Listen(addr); err == nil {
			_ = ln.Close()
			t.Errorf("Listen(%q) accepted", addr)
		}
	}
	ln, port, err := Listen("127.0.0.1:0")
	if err != nil || port == "" || port == "0" {
		t.Fatalf("Listen loopback: %v %q", err, port)
	}
	_ = ln.Close()
}
