// Package ui is `adim ui`: a local web server for the PO's GUI. It serves
// the embedded app and forwards the app's API calls to adimd, adding the
// PO token, so the browser never holds the token (invariant 11).
//
// The browser reaches the server only with a per-session secret, which it
// trades for an HttpOnly cookie. Requests naming another Host, or coming
// from another origin, are refused, so neither other web pages nor DNS
// rebinding can drive adimd through it.
package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

//go:embed web
var webFS embed.FS

// cookieName holds the session secret.
const cookieName = "adim_session"

// csp allows nothing but the app's own files and its own API.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Server is the local UI server.
type Server struct {
	adimd  *url.URL
	token  string
	secret string
	port   string // the port the browser addresses, for Host and Origin checks
	log    *slog.Logger
	proxy  *httputil.ReverseProxy
	static http.Handler
}

// NewSecret returns a fresh session secret.
func NewSecret() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("session secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// New returns a server forwarding to adimd at adimdURL with token. port is
// the port it listens on.
func New(adimdURL, token, secret, port string, logger *slog.Logger) (*Server, error) {
	u, err := url.Parse(adimdURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("adimd address %q is not an http(s) URL", adimdURL)
	}
	if token == "" || len(secret) < 32 || port == "" {
		return nil, errors.New("ui: missing token, secret or port")
	}
	if logger == nil {
		logger = slog.Default()
	}
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}
	s := &Server{adimd: u, token: token, secret: secret, port: port, log: logger, static: http.FileServerFS(sub)}
	s.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(s.adimd)
			r.Out.URL.Path = strings.TrimPrefix(r.In.URL.Path, "/api")
			r.Out.URL.RawPath = ""
			r.Out.Host = s.adimd.Host
			// Nothing the browser sent about credentials or origin goes on.
			for _, h := range []string{"Authorization", "Cookie", "Origin", "Referer"} {
				r.Out.Header.Del(h)
			}
			r.Out.Header.Set("Authorization", "Bearer "+s.token)
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			resp.Header.Set("Cache-Control", "no-store")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			s.log.Warn("adimd unreachable", "err", err)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "adimd is not reachable"})
		},
		FlushInterval: -1,
	}
	return s, nil
}

// Handler serves the app, the session exchange and the API.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		if !s.localHost(r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "unknown host"})
			return
		}
		if o := r.Header.Get("Origin"); o != "" && !s.localOrigin(o) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request"})
			return
		}
		switch {
		case r.URL.Path == "/session":
			s.session(w, r)
		case strings.HasPrefix(r.URL.Path, "/api/"):
			if !s.authed(r) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no session; open the link adim ui printed"})
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
				return
			}
			if r.Method != http.MethodGet && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				// A form or a simple cross-site request cannot set this type.
				writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "send JSON"})
				return
			}
			s.proxy.ServeHTTP(w, r)
		case r.Method == http.MethodGet:
			s.static.ServeHTTP(w, r)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	})
}

func (s *Server) localHost(host string) bool {
	return host == "127.0.0.1:"+s.port || host == "localhost:"+s.port
}

func (s *Server) localOrigin(o string) bool {
	return o == "http://127.0.0.1:"+s.port || o == "http://localhost:"+s.port
}

func (s *Server) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.secret)) == 1
}

// session trades the secret from the printed link for the cookie.
func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST JSON"})
		return
	}
	var req struct {
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil ||
		subtle.ConstantTimeCompare([]byte(req.Secret), []byte(s.secret)) != 1 {
		time.Sleep(200 * time.Millisecond) // no fast guessing
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "wrong session secret"})
		return
	}
	// No Secure flag: the UI is plain HTTP on loopback, where some browsers
	// drop Secure cookies. HttpOnly and SameSite=Strict still hold.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: see above.
		Name: cookieName, Value: s.secret, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Listen opens the UI's listener; it only ever binds loopback.
func Listen(addr string) (net.Listener, string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", fmt.Errorf("listen address %q: %w", addr, err)
	}
	if host != "127.0.0.1" && host != "localhost" {
		return nil, "", fmt.Errorf("adim ui listens on 127.0.0.1 only, not %q", host)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return nil, "", err
	}
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return ln, port, nil
}
