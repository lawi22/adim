// Package broker assembles adimd from its parts and runs it.
package broker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/lawi22/adim/catalog"
	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/checks"
	"github.com/lawi22/adim/internal/engagement"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/poapi"
	"github.com/lawi22/adim/internal/proxyapi"
	"github.com/lawi22/adim/internal/runtime"
	"github.com/lawi22/adim/internal/sandbox"
)

// Config is adimd's configuration.
type Config struct {
	Listen         string // PO API address
	StateDir       string // e.g. /var/lib/adim, the state volume's mount point
	StateVolume    string // name of the state volume, for worker mounts
	ReposDir       string // PO-owned target repos
	CatalogFile    string // empty: the built-in catalog
	TokenHashFile  string // SHA-256 of the PO token
	UIDMin, UIDMax int
	ProxySocket    string // unix socket the proxy reaches adimd on
	ProxyContainer string // the proxy's container, attached to worker networks
	ProxyURL       string // where workers reach the proxy
	GitleaksImage  string // pinned secret scanner image
	MaxDiffFiles   int    // most files a promotion may change
	MaxDiffBytes   int64  // most bytes a promotion may add or modify
	Logger         *slog.Logger
}

// Run starts adimd and blocks until ctx is cancelled.
func Run(ctx context.Context, cfg Config) error {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	tokenHash, err := os.ReadFile(cfg.TokenHashFile)
	if err != nil {
		return fmt.Errorf("read PO token hash: %w (run `adim init` and mount its hash file)", err)
	}
	cat, err := loadCatalog(cfg.CatalogFile)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("state dir: %w", err)
	}
	auditPath := filepath.Join(cfg.StateDir, "audit.jsonl")
	alog, err := audit.Open(auditPath, audit.Options{})
	if err != nil {
		return err
	}
	defer func() { _ = alog.Close() }()

	rt, err := runtime.NewDocker(runtime.DockerConfig{StateVolume: cfg.StateVolume, ProxyContainer: cfg.ProxyContainer})
	if err != nil {
		return err
	}
	defer func() { _ = rt.Close() }()
	if err := rt.Ping(ctx); err != nil {
		return err
	}

	svc, err := engagement.New(engagement.Config{
		StateDir: cfg.StateDir, Repos: sandbox.Repos{Root: cfg.ReposDir}, Catalog: cat,
		Runtime: rt, Audit: alog, AuditPath: auditPath,
		UIDMin: cfg.UIDMin, UIDMax: cfg.UIDMax, Logger: log, ProxyURL: cfg.ProxyURL,
		GitleaksImage: cfg.GitleaksImage,
		SizeLimits:    checks.SizeLimits{Files: cfg.MaxDiffFiles, Bytes: cfg.MaxDiffBytes},
	})
	if err != nil {
		return err
	}
	defer svc.Shutdown()

	api, err := poapi.NewServer(svc, string(tokenHash), auditPath, log)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      15 * time.Minute,
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	proxyLn, err := proxyapi.Listen(cfg.ProxySocket)
	if err != nil {
		_ = ln.Close()
		return err
	}
	proxySrv := &http.Server{
		Handler:           proxyapi.Handler(svc.ProxyLedger(), log),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Info("adimd ready", "listen", ln.Addr().String(), "proxy_socket", cfg.ProxySocket,
		"state", cfg.StateDir, "audit_head", alog.Head().Seq)

	go purgeLoop(ctx, svc, log)
	errc := make(chan error, 2)
	go func() { errc <- srv.Serve(ln) }()
	go func() { errc <- proxySrv.Serve(proxyLn) }()
	select {
	case <-ctx.Done():
	case err := <-errc:
		return fmt.Errorf("serve: %w", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	err = errors.Join(srv.Shutdown(shutdownCtx), proxySrv.Shutdown(shutdownCtx))
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

func loadCatalog(path string) (*manifest.Catalog, error) {
	if path == "" {
		return manifest.LoadCatalog(catalog.DefaultName, catalog.Default)
	}
	src, err := os.ReadFile(path) //nolint:gosec // G304: the PO configures the catalog path.
	if err != nil {
		return nil, fmt.Errorf("read catalog: %w", err)
	}
	return manifest.LoadCatalog(path, src)
}

// purgeLoop deletes expired archives at start and then hourly.
func purgeLoop(ctx context.Context, svc *engagement.Service, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		purged, err := svc.PurgeArchives()
		if err != nil {
			log.Error("purge archives", "err", err)
		}
		for _, id := range purged {
			log.Info("archive purged", "engagement", id)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
