// Command adimd is the broker daemon.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/lawi22/adim/internal/broker"
	"github.com/lawi22/adim/internal/checks"
	"github.com/lawi22/adim/internal/version"
)

func main() { os.Exit(run()) }

func run() int {
	var cfg broker.Config
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.StringVar(&cfg.Listen, "listen", "127.0.0.1:7300", "PO API listen `address`")
	flag.StringVar(&cfg.StateDir, "state", "/var/lib/adim", "state `dir`")
	flag.StringVar(&cfg.StateVolume, "state-volume", "adim-state", "Docker `volume` mounted at -state")
	flag.StringVar(&cfg.ReposDir, "repos", "/repos", "target repos `dir`")
	flag.StringVar(&cfg.CatalogFile, "catalog", "", "profile catalog `file` (default: built in)")
	flag.StringVar(&cfg.TokenHashFile, "po-token-sha256", "/run/secrets/po_token_sha256", "`file` holding the PO token's SHA-256")
	flag.IntVar(&cfg.UIDMin, "uid-min", 70000, "lowest worker `uid`")
	flag.IntVar(&cfg.UIDMax, "uid-max", 79999, "highest worker `uid`")
	flag.StringVar(&cfg.ProxySocket, "proxy-socket", "/run/adim-proxy/proxy.sock", "unix `socket` the proxy calls adimd on")
	flag.StringVar(&cfg.ProxyContainer, "proxy-container", "adim-proxy", "the proxy's container `name`")
	flag.StringVar(&cfg.ProxyURL, "proxy-url", "http://adim-proxy:8080", "`URL` workers reach the proxy at")
	flag.Func("image", "catalog image `name=reference` to run, e.g. adim/agent-go=ghcr.io/...@sha256:... (repeatable)", func(v string) error {
		name, ref, ok := strings.Cut(v, "=")
		if !ok || name == "" || ref == "" {
			return fmt.Errorf("want name=reference, got %q", v)
		}
		if cfg.Images == nil {
			cfg.Images = map[string]string{}
		}
		cfg.Images[name] = ref
		return nil
	})
	flag.StringVar(&cfg.GitleaksImage, "gitleaks-image", checks.DefaultGitleaksImage, "pinned secret scanner `image`")
	flag.IntVar(&cfg.MaxDiffFiles, "max-diff-files", checks.DefaultSizeLimits.Files, "most `files` a promotion may change")
	flag.Int64Var(&cfg.MaxDiffBytes, "max-diff-bytes", checks.DefaultSizeLimits.Bytes, "most `bytes` a promotion may add or modify")
	flag.StringVar(&cfg.WitnessURL, "witness", "", "witness `URL` to anchor the audit log to (default: none)")
	flag.StringVar(&cfg.WitnessKeyFile, "witness-key", "/run/secrets/witness_ed25519_pub", "the witness's public key `file`")
	flag.StringVar(&cfg.AnchorKeyFile, "anchor-key", "/run/secrets/anchor_ed25519", "adimd's anchor signing key `file`")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("adimd"))
		return 0
	}
	cfg.Logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg.Logger.Info("starting", "version", version.String("adimd"))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := broker.Run(ctx, cfg); err != nil {
		cfg.Logger.Error("adimd stopped", "err", err)
		return 1
	}
	return 0
}
