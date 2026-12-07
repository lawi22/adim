package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/lawi22/adim/internal/ui"
)

// uiCmd serves the GUI on loopback until interrupted.
func uiCmd(args []string, rio IO) error {
	fs := newFlags("ui", rio)
	listen := fs.String("listen", "127.0.0.1:7301", "listen `address` (loopback only)")
	witness := fs.String("witness", rio.Getenv("ADIM_WITNESS_URL"), "witness `URL` for \"Verify log\" (default $ADIM_WITNESS_URL)")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 0 {
		return errUsage
	}
	return serveUI(rio, *listen, *witness)
}

// serveUI serves the GUI until interrupted.
func serveUI(rio IO, listen, witness string) error {
	token, err := readToken(rio)
	if err != nil {
		return err
	}
	addr := rio.Getenv("ADIM_ADDR")
	if addr == "" {
		addr = defaultAddr
	}
	ln, port, err := ui.Listen(listen)
	if err != nil {
		return err
	}
	secret, err := ui.NewSecret()
	if err != nil {
		_ = ln.Close()
		return err
	}
	home, err := adimHome(rio)
	if err != nil {
		_ = ln.Close()
		return err
	}
	srv, err := ui.New(addr, token, secret, port, slog.New(slog.NewTextHandler(rio.Err, nil)), ui.Options{
		WitnessURL: witness,
		WitnessKey: filepath.Join(home, "witness_ed25519.pub"),
		BrokerKey:  filepath.Join(home, "anchor_ed25519.pub"),
	})
	if err != nil {
		_ = ln.Close()
		return err
	}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	link := fmt.Sprintf("http://127.0.0.1:%s/#s=%s", port, secret)
	_, _ = fmt.Fprintf(rio.Out, "adim ui: open %s\n(the link is the session; keep it to yourself. Ctrl-C stops the UI.)\n", link)
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
