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
  adim manifest render [-catalog file.cue] <manifest.yaml>
  adim audit verify -log <audit.jsonl>
  adim audit show -log <audit.jsonl> [--engagement eng-0001] [--worker coder-1]
`

// errUsage marks errors caused by bad arguments; Run exits 2 for them.
var errUsage = errors.New("usage")

// Run executes the adim command line and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	err := run(args, stdout, stderr)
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

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "version", "-version", "--version":
		_, err := fmt.Fprintln(stdout, version.String("adim"))
		return err
	case "manifest":
		if len(args) < 2 || args[1] != "render" {
			return errUsage
		}
		return manifestRender(args[2:], stdout, stderr)
	case "audit":
		return auditCmd(args[1:], stdout, stderr)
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
