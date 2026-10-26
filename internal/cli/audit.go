package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/lawi22/adim/internal/anchor"
	"github.com/lawi22/adim/internal/audit"
)

func auditCmd(args []string, rio IO) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "verify":
		return auditVerify(args[1:], rio)
	case "show":
		return auditShow(args[1:], rio)
	default:
		return errUsage
	}
}

// openAudit returns the log at path, or, with no path, the log fetched
// from adimd. Either way the caller verifies it.
func openAudit(path string, rio IO) (io.ReadCloser, string, error) {
	if path != "" {
		f, err := openLog(path)
		return f, path, err
	}
	c, err := newClient(rio)
	if err != nil {
		return nil, "", err
	}
	var buf bytes.Buffer
	if err := c.AuditLog(context.Background(), &buf); err != nil {
		return nil, "", err
	}
	return io.NopCloser(&buf), "adimd audit log", nil
}

func auditVerify(args []string, rio IO) error {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(rio.Err)
	logPath := fs.String("log", "", "audit log `file` (default: fetch from adimd)")
	witnessURL := fs.String("witness", "", "also check the log against the witness at `URL`")
	witnessKey := fs.String("witness-key", "", "the witness's public key `file` (default $ADIM_HOME/witness_ed25519.pub)")
	brokerKey := fs.String("broker-key", "", "adimd's public anchor key `file` (default $ADIM_HOME/anchor_ed25519.pub)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	f, name, err := openAudit(*logPath, rio)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if *witnessURL != "" {
		return verifyWitness(f, name, *witnessURL, *witnessKey, *brokerKey, rio)
	}
	head, err := audit.Verify(f, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	_, err = fmt.Fprintf(rio.Out, "audit log OK: %d entries\nhead: seq %d, hash %s\n", head.Seq, head.Seq, head.Hash)
	return err
}

// verifyWitness checks the log against every head the witness recorded,
// trusting the witness's answers only as far as its signatures go.
func verifyWitness(f io.Reader, name, url, witnessKey, brokerKey string, rio IO) error {
	home, err := adimHome(rio)
	if err != nil {
		return err
	}
	if witnessKey == "" {
		witnessKey = filepath.Join(home, "witness_ed25519.pub")
	}
	if brokerKey == "" {
		brokerKey = filepath.Join(home, "anchor_ed25519.pub")
	}
	wpub, err := anchor.LoadPublic(witnessKey)
	if err != nil {
		return fmt.Errorf("witness key: %w (copy witness_ed25519.pub from the witness's store)", err)
	}
	bpub, err := anchor.LoadPublic(brokerKey)
	if err != nil {
		return fmt.Errorf("broker key: %w", err)
	}
	rs, err := anchor.NewClient(url, wpub).Receipts(context.Background())
	if err != nil {
		return err
	}
	rep, err := anchor.Check(f, rs, wpub, bpub)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	_, _ = fmt.Fprintf(rio.Out, "audit log OK: %d entries\nhead: seq %d, hash %s\n", rep.Head.Seq, rep.Head.Seq, rep.Head.Hash)
	if rep.Last == nil {
		_, err = fmt.Fprintln(rio.Out, "witness: no anchors yet; nothing is protected against a rewrite")
		return err
	}
	_, err = fmt.Fprintf(rio.Out, "witness: consistent with %d anchor(s); the last covers seq %d (%s, %s)\n",
		rep.Anchors, rep.Last.Seq, safe(rep.Last.Reason), rep.Last.TS)
	if err == nil && rep.Head.Seq > rep.Last.Seq {
		_, err = fmt.Fprintf(rio.Out, "witness: entries %d to %d are not anchored yet\n", rep.Last.Seq+1, rep.Head.Seq)
	}
	return err
}

func auditShow(args []string, rio IO) error {
	fs := flag.NewFlagSet("audit show", flag.ContinueOnError)
	fs.SetOutput(rio.Err)
	logPath := fs.String("log", "", "audit log `file` (default: fetch from adimd)")
	engagement := fs.String("engagement", "", "only entries of this `engagement`")
	worker := fs.String("worker", "", "only entries about this `worker`")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	f, name, err := openAudit(*logPath, rio)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	tw := tabwriter.NewWriter(rio.Out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SEQ\tTIME\tENGAGEMENT\tACTOR\tEVENT\tDATA")
	// Verify calls back only with entries it has already verified, so
	// nothing after a break in the chain is ever shown.
	_, verr := audit.Verify(f, func(e audit.Entry) error {
		if *engagement != "" && e.Engagement != *engagement {
			return nil
		}
		if *worker != "" && !slices.Contains(e.Workers(), *worker) {
			return nil
		}
		_, err := fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n",
			e.Seq, e.TS, orDash(e.Engagement), safe(e.Actor), e.Event, safe(string(e.Data)))
		return err
	})
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write audit view: %w", err)
	}
	var ce *audit.ChainError
	if errors.As(verr, &ce) {
		return fmt.Errorf("%s: %w; entries after seq %d are not shown", name, verr, ce.Seq-1)
	}
	return verr
}

func openLog(path string) (*os.File, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the PO names the log file.
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return f, nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// safe escapes control and format characters, so text that came from an
// agent cannot move the cursor, recolor or reorder what the PO sees.
func safe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			fmt.Fprintf(&b, `\u%04x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
