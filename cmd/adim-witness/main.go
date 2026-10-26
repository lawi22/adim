// Command adim-witness is the audit anchor service. It runs on a second
// machine and keeps an append-only record of the audit heads adimd
// publishes.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/lawi22/adim/internal/anchor"
	"github.com/lawi22/adim/internal/version"
	"github.com/lawi22/adim/internal/witness"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	listen := flag.String("listen", "0.0.0.0:7400", "listen `address`")
	store := flag.String("store", "witness-store", "store `dir`; the witness's key is generated there on first start")
	brokerKey := flag.String("broker-key", "", "adimd's public anchor key `file` (anchor_ed25519.pub from `adim init`)")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.String("adim-witness"))
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *brokerKey == "" {
		log.Error("pass -broker-key")
		os.Exit(2)
	}
	if err := run(*listen, *store, *brokerKey, log); err != nil {
		log.Error("adim-witness", "err", err)
		os.Exit(1)
	}
}

func run(listen, store, brokerKey string, log *slog.Logger) error {
	pub, err := anchor.LoadPublic(brokerKey)
	if err != nil {
		return err
	}
	w, err := witness.Open(store, pub, log)
	if err != nil {
		return err
	}
	defer func() { _ = w.Close() }()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("adim-witness listening", "addr", listen, "anchors", len(w.Receipts()),
		"public_key", filepath.Join(store, witness.KeyFile+".pub"))
	return w.Serve(ctx, listen)
}
