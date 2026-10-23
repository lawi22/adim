package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"unicode"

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
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	f, name, err := openAudit(*logPath, rio)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	head, err := audit.Verify(f, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	_, err = fmt.Fprintf(rio.Out, "audit log OK: %d entries\nhead: seq %d, hash %s\n", head.Seq, head.Seq, head.Hash)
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
