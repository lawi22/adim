// Command adimd is the broker daemon.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/lawi22/adim/internal/broker"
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
