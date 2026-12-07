// Package cli implements the adim PO command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/lawi22/adim/catalog"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/version"
)

const usage = `usage:
  adim version
  adim init [-force] [-api-key-stdin]
  adim up [-images release|local] [-witness <url>] [-force]   (start adimd and adim-proxy)
  adim down [-force]
  adim status
  adim demo [-images release|local] [-no-ui]   (the scripted demo, no API key needed)
  adim repo add <path> [-name <name>]       (connect a git repo; then adim up)
  adim repo list
  adim repo remove <name>
  adim engagement new -repo <name> [-commit <rev>]
  adim engagement list
  adim engagement show <engagement>
  adim brief <engagement> <text...> | -f <file>
  adim ui [-listen 127.0.0.1:7301] [-witness <url>]  (the GUI, in your browser)
  adim pm start <engagement> [-yes]         (an agent PM proposes, monitors and reports)
  adim propose <engagement> [-rationale <text>] <manifest.yaml>...
  adim approve <engagement> [-yes]          (the proposal, or a pending amendment)
  adim deny <engagement> -reason <text>     (the proposal, or a pending amendment)
  adim amend <engagement> [-rationale <text>] <manifest.yaml>
  adim suspend <engagement> <worker>
  adim terminate <engagement> <worker>
  adim review <engagement> [-recheck]
  adim promote <engagement> [-override <check>]... [-yes]
  adim reject <engagement> -feedback <text> | -f <file>
  adim close <engagement>
  adim manifest render [-catalog file.cue] <manifest.yaml>
  adim audit verify [-log <audit.jsonl>] [-witness <url> [-witness-key <file>] [-broker-key <file>]]
  adim audit show [-log <audit.jsonl>] [-engagement eng-0001] [-worker coder-1]

Commands that talk to adimd read the PO token from $ADIM_HOME/token
(default ~/.adim/token) and the address from $ADIM_ADDR
(default http://127.0.0.1:7300).
`

// errUsage marks errors caused by bad arguments; Run exits 2 for them.
var errUsage = errors.New("usage")

// IO is what a command reads from and writes to.
type IO struct {
	In     io.Reader
	Out    io.Writer
	Err    io.Writer
	Getenv func(string) string
}

// Run executes the adim command line and returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return RunIO(args, IO{In: stdin, Out: stdout, Err: stderr, Getenv: os.Getenv})
}

// RunIO is Run with an explicit environment.
func RunIO(args []string, rio IO) int {
	stderr := rio.Err
	err := run(args, rio)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	default:
		_, _ = fmt.Fprintf(stderr, "adim: %v\n", err)
		return 1
	}
}

func run(args []string, rio IO) error {
	if len(args) == 0 {
		return errUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version", "-version", "--version":
		_, err := fmt.Fprintln(rio.Out, version.String("adim"))
		return err
	case "manifest":
		if len(rest) < 1 || rest[0] != "render" {
			return errUsage
		}
		return manifestRender(rest[1:], rio.Out, rio.Err)
	case "audit":
		return auditCmd(rest, rio)
	case "init":
		return initCmd(rest, rio)
	case "up":
		return upCmd(rest, rio)
	case "down":
		return downCmd(rest, rio)
	case "status":
		return statusCmd(rest, rio)
	case "demo":
		return demoCmd(rest, rio)
	case "repo":
		return repoCmd(rest, rio)
	case "engagement":
		return engagementCmd(rest, rio)
	case "brief":
		return briefCmd(rest, rio)
	case "propose":
		return proposeCmd(rest, rio)
	case "approve":
		return approveCmd(rest, rio)
	case "deny":
		return denyCmd(rest, rio)
	case "suspend", "terminate":
		return workerCmd(cmd, rest, rio)
	case "ui":
		return uiCmd(rest, rio)
	case "pm":
		if len(rest) < 1 || rest[0] != "start" {
			return errUsage
		}
		return pmStartCmd(rest[1:], rio)
	case "amend":
		return amendCmd(rest, rio)
	case "review":
		return reviewCmd(rest, rio)
	case "promote":
		return promoteCmd(rest, rio)
	case "reject":
		return rejectCmd(rest, rio)
	case "close":
		return closeCmd(rest, rio)
	default:
		return errUsage
	}
}

func manifestRender(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("manifest render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	catalogPath := fs.String("catalog", "", "profile catalog `file` (default: the built-in catalog)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 {
		return errUsage
	}
	cat, err := loadCatalog(*catalogPath)
	if err != nil {
		return err
	}
	path := fs.Arg(0)
	data, err := readLimited(path, manifest.MaxSize)
	if err != nil {
		return err
	}
	m, err := manifest.Parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	r, err := cat.Validate(m)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return manifest.RenderBlastRadius(stdout, r)
}

func loadCatalog(path string) (*manifest.Catalog, error) {
	if path == "" {
		return manifest.LoadCatalog(catalog.DefaultName, catalog.Default)
	}
	src, err := os.ReadFile(path) //nolint:gosec // G304: the PO names the catalog file.
	if err != nil {
		return nil, fmt.Errorf("read catalog: %w", err)
	}
	return manifest.LoadCatalog(path, src)
}

// readLimited reads at most limit+1 bytes, so an oversized file is
// rejected by manifest.Parse without being read whole.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the PO names the manifest file.
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	defer func() { _ = f.Close() }() // read-only; a close error loses nothing
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", path, err)
	}
	return data, nil
}
