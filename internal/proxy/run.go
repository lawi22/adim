package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/lawi22/adim/internal/proxyapi"
)

// Config is adim-proxy's configuration.
type Config struct {
	Listen       string // worker-facing address, e.g. 0.0.0.0:8080
	BrokerSocket string // adimd's proxy socket
	UpstreamURL  string // the Anthropic API
	APIKeyFile   string // the real key, as a Docker secret
	ScriptedDir  string // non-empty: replay scripts instead of calling a model
	Logger       *slog.Logger
}

// Run serves the proxy until ctx is cancelled.
func Run(ctx context.Context, cfg Config) error {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	key, err := loadKey(cfg.APIKeyFile)
	if err != nil {
		return err
	}
	var up Upstream
	if cfg.ScriptedDir != "" {
		if up, err = NewScripted(cfg.ScriptedDir); err != nil {
			return err
		}
		log.Info("scripted mode: no model is called", "scripts", cfg.ScriptedDir)
	} else {
		if key == "" {
			return fmt.Errorf("no API key in %s or ANTHROPIC_API_KEY; set one, or run with -scripted", cfg.APIKeyFile)
		}
		up = &Anthropic{BaseURL: cfg.UpstreamURL, Key: key}
	}
	srv := &http.Server{
		Handler:           NewServer(proxyapi.NewClient(cfg.BrokerSocket), up, log).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      15 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	log.Info("adim-proxy ready", "listen", ln.Addr().String(), "broker", cfg.BrokerSocket)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
	case err := <-errc:
		return fmt.Errorf("serve: %w", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

// loadKey reads the API key from file, falling back to ANTHROPIC_API_KEY.
// A missing file is not an error; an empty result is up to the caller.
func loadKey(file string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file) //nolint:gosec // G304: the operator configures the key file.
		switch {
		case err == nil:
			return strings.TrimSpace(string(b)), nil
		case !errors.Is(err, fs.ErrNotExist):
			return "", fmt.Errorf("read API key: %w", err)
		}
	}
	return strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
