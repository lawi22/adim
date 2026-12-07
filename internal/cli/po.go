package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/lawi22/adim/internal/anchor"
	"github.com/lawi22/adim/internal/engagement"
	"github.com/lawi22/adim/internal/poapi"
)

const defaultAddr = "http://127.0.0.1:7300"

func adimHome(rio IO) (string, error) {
	if h := rio.Getenv("ADIM_HOME"); h != "" {
		return h, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	return filepath.Join(home, ".adim"), nil
}

// readToken reads the PO token, refusing a file others can read.
func readToken(rio IO) (string, error) {
	home, err := adimHome(rio)
	if err != nil {
		return "", err
	}
	path := filepath.Join(home, "token")
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read PO token: %w (run `adim init`)", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("PO token %s is mode %o; it must not be readable by others (chmod 600)", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the PO's own token file.
	if err != nil {
		return "", fmt.Errorf("read PO token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", fmt.Errorf("PO token %s is empty", path)
	}
	return token, nil
}

func newClient(rio IO) (*poapi.Client, error) {
	token, err := readToken(rio)
	if err != nil {
		return nil, err
	}
	addr := rio.Getenv("ADIM_ADDR")
	if addr == "" {
		addr = defaultAddr
	}
	return poapi.NewClient(addr, token), nil
}

// parseArgs parses flags that may appear before, between or after the
// positional arguments, and returns the positionals.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, errUsage
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func newFlags(name string, rio IO) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(rio.Err)
	return fs
}

func initCmd(args []string, rio IO) error {
	flags := newFlags("init", rio)
	force := flags.Bool("force", false, "replace an existing token")
	keyStdin := flags.Bool("api-key-stdin", false, "also store the Anthropic API key read from standard input")
	if pos, err := parseArgs(flags, args); err != nil || len(pos) != 0 {
		return errUsage
	}
	home, err := adimHome(rio)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", home, err)
	}
	if *keyStdin {
		if err := storeAPIKey(home, rio); err != nil {
			return err
		}
	}
	// The anchor key signs what adimd publishes to the witness. It is
	// made once and never replaced: the witness trusts only this key.
	anchorKey := filepath.Join(home, "anchor_ed25519")
	if _, err := os.Stat(anchorKey); errors.Is(err, fs.ErrNotExist) {
		if _, err := anchor.GenerateKey(anchorKey); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(rio.Out, "anchor key written to %s; give %s.pub to adim-witness -broker-key\n", anchorKey, anchorKey)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Errorf("generate token: %w", err)
	}
	token := hex.EncodeToString(raw)
	tokenPath := filepath.Join(home, "token")
	mode := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if *force {
		mode = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(tokenPath, mode, 0o600) //nolint:gosec // G304: the PO's own token file.
	if errors.Is(err, fs.ErrExist) {
		if *keyStdin {
			return nil // the key was all that was asked for; keep the token
		}
		return fmt.Errorf("%s already exists; pass -force to replace it", tokenPath)
	}
	if err != nil {
		return fmt.Errorf("write token: %w", err)
	}
	if _, err := fmt.Fprintln(f, token); err != nil {
		_ = f.Close()
		return fmt.Errorf("write token: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write token: %w", err)
	}
	if err := os.Chmod(tokenPath, 0o600); err != nil {
		return fmt.Errorf("write token: %w", err)
	}
	hashPath := filepath.Join(home, "po_token.sha256")
	if err := os.WriteFile(hashPath, []byte(poapi.HashToken(token)+"\n"), 0o644); err != nil { //nolint:gosec // G306: the hash is not secret.
		return fmt.Errorf("write token hash: %w", err)
	}
	_, err = fmt.Fprintf(rio.Out, "PO token written to %s (mode 600)\nIts SHA-256 is in %s; `adim up` gives it to adimd.\n", tokenPath, hashPath)
	return err
}

// storeAPIKey writes the API key from stdin to ADIM_HOME, mode 0600. It
// never echoes the key; `adim up` hands it to adim-proxy alone.
func storeAPIKey(home string, rio IO) error {
	b, err := io.ReadAll(io.LimitReader(rio.In, 4096))
	if err != nil {
		return fmt.Errorf("read API key: %w", err)
	}
	key := strings.TrimSpace(string(b))
	if key == "" || strings.ContainsFunc(key, unicode.IsSpace) {
		return errors.New("read API key: want one key on standard input, e.g. `pbpaste | adim init -api-key-stdin`")
	}
	path := filepath.Join(home, "anthropic_api_key")
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		return fmt.Errorf("write API key: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("write API key: %w", err)
	}
	_, err = fmt.Fprintf(rio.Out, "API key stored in %s (mode 600); `adim up` gives it to adim-proxy only\n", path)
	return err
}

func engagementCmd(args []string, rio IO) error {
	if len(args) == 0 {
		return errUsage
	}
	ctx := context.Background()
	switch args[0] {
	case "new":
		fs := newFlags("engagement new", rio)
		repo := fs.String("repo", "", "target repo `name` under adimd's repos dir")
		commit := fs.String("commit", "HEAD", "`revision` to start from")
		if pos, err := parseArgs(fs, args[1:]); err != nil || len(pos) != 0 || *repo == "" {
			return errUsage
		}
		c, err := newClient(rio)
		if err != nil {
			return err
		}
		e, err := c.Create(ctx, *repo, *commit)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(rio.Out, "%s created on %s at %s\n", e.ID, e.Repo, e.Commit)
		return err
	case "list":
		if len(args) != 1 {
			return errUsage
		}
		c, err := newClient(rio)
		if err != nil {
			return err
		}
		es, err := c.List(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(rio.Out, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "ENGAGEMENT\tSTATE\tREPO\tCOMMIT\tWORKERS")
		for _, e := range es {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%.12s\t%d\n", e.ID, e.State, e.Repo, e.Commit, len(e.Workers))
		}
		return tw.Flush()
	case "show":
		if len(args) != 2 {
			return errUsage
		}
		c, err := newClient(rio)
		if err != nil {
			return err
		}
		e, err := c.Get(ctx, args[1])
		if err != nil {
			return err
		}
		return printEngagement(rio.Out, e)
	default:
		return errUsage
	}
}

func printEngagement(w io.Writer, e *engagement.Engagement) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "Engagement:\t%s\n", e.ID)
	_, _ = fmt.Fprintf(tw, "State:\t%s\n", e.State)
	_, _ = fmt.Fprintf(tw, "Repo:\t%s at %s\n", e.Repo, e.Commit)
	if e.Proposal != nil {
		_, _ = fmt.Fprintf(tw, "Proposal:\t#%d, %s (sha256 %s)\n", e.Proposal.Number, strings.Join(e.Proposal.Workers, ", "), e.Proposal.Hash)
	}
	if e.PM != nil {
		_, _ = fmt.Fprintf(tw, "PM:\t%s, uid %d, %s, %d/%d tokens, %d calls\n", e.PM.State, e.PM.UID, e.PM.Model,
			e.PM.TokensUsed, e.PM.TokenBudget, e.PM.Calls)
	}
	if e.ArchiveExpires != nil {
		_, _ = fmt.Fprintf(tw, "Archive expires:\t%s\n", e.ArchiveExpires.Format("2006-01-02 15:04 MST"))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if e.Brief != "" {
		_, _ = fmt.Fprintf(w, "\nBrief:\n%s\n", indent(safeText(e.Brief)))
	}
	if len(e.Workers) > 0 {
		_, _ = fmt.Fprintln(w)
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "WORKER\tROLE\tUID\tSTATE\tEXIT\tMODEL\tTOKENS\tCALLS\tDEADLINE")
		for _, name := range slices.Sorted(maps.Keys(e.Workers)) {
			wk := e.Workers[name]
			exit := "-"
			if wk.ExitCode != nil {
				exit = fmt.Sprint(*wk.ExitCode)
			}
			deadline := "-"
			if !wk.Deadline.IsZero() {
				deadline = wk.Deadline.Local().Format("2006-01-02 15:04 MST")
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%d/%d\t%d\t%s\n", wk.Name, wk.Role, wk.UID, wk.State, exit,
				wk.Model, wk.TokensUsed, wk.TokenBudget, wk.Calls, deadline)
		}
		return tw.Flush()
	}
	return nil
}

func briefCmd(args []string, rio IO) error {
	fs := newFlags("brief", rio)
	file := fs.String("f", "", "read the brief from `file`")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) == 0 || (*file != "") == (len(pos) > 1) {
		return errUsage
	}
	brief := strings.Join(pos[1:], " ")
	if *file != "" {
		b, err := os.ReadFile(*file)
		if err != nil {
			return fmt.Errorf("read brief: %w", err)
		}
		brief = string(b)
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	e, err := c.SetBrief(context.Background(), pos[0], brief)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(rio.Out, "brief set on %s\n", e.ID)
	return err
}

func proposeCmd(args []string, rio IO) error {
	fs := newFlags("propose", rio)
	rationale := fs.String("rationale", "", "why these workers")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) < 2 {
		return errUsage
	}
	var manifests []string
	for _, p := range pos[1:] {
		b, err := readLimited(p, poapi.MaxBody)
		if err != nil {
			return err
		}
		manifests = append(manifests, string(b))
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	e, err := c.Propose(context.Background(), pos[0], manifests, *rationale)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(rio.Out, "proposal #%d submitted on %s: %s\nreview it with `adim approve %s`\n",
		e.Proposal.Number, e.ID, strings.Join(e.Proposal.Workers, ", "), e.ID)
	return err
}

// approveCmd shows the broker-rendered proposal and approves exactly the
// hash it showed.
func approveCmd(args []string, rio IO) error {
	fs := newFlags("approve", rio)
	yes := fs.Bool("yes", false, "approve without asking")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 {
		return errUsage
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if e, err := c.Get(ctx, pos[0]); err == nil && e.Amendment != nil {
		return approveAmendment(ctx, c, pos[0], *yes, rio)
	}
	v, err := c.Proposal(ctx, pos[0])
	if err != nil {
		return err
	}
	out := rio.Out
	_, _ = fmt.Fprintf(out, "Proposal for %s\n\nBrief:\n%s\n", v.Engagement, indent(safeText(v.Brief)))
	if v.Rationale != "" {
		_, _ = fmt.Fprintf(out, "\nRationale (written by the proposer; it grants nothing):\n%s\n", indent(safeText(v.Rationale)))
	}
	for _, w := range v.Workers {
		_, _ = fmt.Fprintf(out, "\n%s", safeText(w.BlastRadius))
	}
	_, _ = fmt.Fprintf(out, "\nProposal SHA-256: %s\n", v.Hash)
	if !*yes {
		_, _ = fmt.Fprint(out, "\nType yes to approve exactly this proposal: ")
		line, err := bufio.NewReader(rio.In).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read answer: %w", err)
		}
		if strings.TrimSpace(line) != "yes" {
			return errors.New("not approved")
		}
	}
	e, err := c.Approve(ctx, v.Engagement, v.Hash)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "approved; %s is %s with %d worker(s)\n", e.ID, e.State, len(e.Workers))
	return err
}

func denyCmd(args []string, rio IO) error {
	fs := newFlags("deny", rio)
	reason := fs.String("reason", "", "why the proposal or amendment is denied")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 || *reason == "" {
		return errUsage
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if e, err := c.Get(ctx, pos[0]); err == nil && e.Amendment != nil {
		n := e.Amendment.Number
		if _, err := c.DenyAmendment(ctx, pos[0], *reason); err != nil {
			return err
		}
		_, err = fmt.Fprintf(rio.Out, "amendment #%d denied; %s keeps its current manifest\n", n, e.Amendment.Worker)
		return err
	}
	e, err := c.Deny(ctx, pos[0], *reason)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(rio.Out, "denied; %s is back to %s\n", e.ID, e.State)
	return err
}

func workerCmd(cmd string, args []string, rio IO) error {
	if len(args) != 2 {
		return errUsage
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	ctx := context.Background()
	var e *engagement.Engagement
	if cmd == "suspend" {
		e, err = c.Suspend(ctx, args[0], args[1])
	} else {
		e, err = c.Terminate(ctx, args[0], args[1])
	}
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(rio.Out, "%s/%s is %s; %s is %s\n", e.ID, args[1], e.Workers[args[1]].State, e.ID, e.State)
	return err
}

func closeCmd(args []string, rio IO) error {
	if len(args) != 1 {
		return errUsage
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	e, err := c.Close(context.Background(), args[0])
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(rio.Out, "%s closed; sandboxes archived read-only until %s\n", e.ID, e.ArchiveExpires.Format("2006-01-02"))
	return err
}

// safeText is safe for multi-line text: it keeps newlines and tabs and
// escapes every other control or format character.
func safeText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r != '\n' && r != '\t' && (unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r)) {
			fmt.Fprintf(&b, `\u%04x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n  ")
}
