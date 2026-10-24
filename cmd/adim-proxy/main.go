// Command adim-proxy is the model API proxy.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/lawi22/adim/internal/proxy"
	"github.com/lawi22/adim/internal/version"
)

func main() { os.Exit(run()) }

func run() int {
	var cfg proxy.Config
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.StringVar(&cfg.Listen, "listen", "0.0.0.0:8080", "worker-facing listen `address`")
	flag.StringVar(&cfg.BrokerSocket, "broker-socket", "/run/adim-proxy/proxy.sock", "adimd's proxy `socket`")
	flag.StringVar(&cfg.UpstreamURL, "upstream", "https://api.anthropic.com", "model API base `URL`")
	flag.StringVar(&cfg.APIKeyFile, "api-key-file", "/run/secrets/anthropic_api_key", "`file` holding the API key (else $ANTHROPIC_API_KEY)")
	flag.StringVar(&cfg.ScriptedDir, "scripted", "", "replay scripted responses from `dir` instead of calling a model")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("adim-proxy"))
		return 0
	}
	cfg.Logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg.Logger.Info("starting", "version", version.String("adim-proxy"))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := proxy.Run(ctx, cfg); err != nil {
		cfg.Logger.Error("adim-proxy stopped", "err", err)
		return 1
	}
	return 0
}
