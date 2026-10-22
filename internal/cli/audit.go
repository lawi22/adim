package cli

import (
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

func auditCmd(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "verify":
		return auditVerify(args[1:], stdout, stderr)
	case "show":
		return auditShow(args[1:], stdout, stderr)
	default:
		return errUsage
	}
}

func auditVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logPath := fs.String("log", "", "audit log `file`")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *logPath == "" {
		return errUsage
	}
	f, err := openLog(*logPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	head, err := audit.Verify(f, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", *logPath, err)
	}
	_, err = fmt.Fprintf(stdout, "audit log OK: %d entries\nhead: seq %d, hash %s\n", head.Seq, head.Seq, head.Hash)
	return err
}

func auditShow(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("audit show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logPath := fs.String("log", "", "audit log `file`")
	engagement := fs.String("engagement", "", "only entries of this `engagement`")
	worker := fs.String("worker", "", "only entries about this `worker`")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *logPath == "" {
		return errUsage
	}
	f, err := openLog(*logPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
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
		return fmt.Errorf("%s: %w; entries after seq %d are not shown", *logPath, verr, ce.Seq-1)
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
