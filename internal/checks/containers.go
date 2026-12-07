package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/lawi22/adim/internal/runtime"
	"github.com/lawi22/adim/internal/sandbox"
)

// DefaultGitleaksImage is the pinned secret scanner.
const DefaultGitleaksImage = "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"

// Limits on check containers.
const (
	SecretsTimeout   = 5 * time.Minute
	TestsTimeout     = 10 * time.Minute
	maxReportBytes   = 4 << 20
	maxTestOutput    = 64 << 10
	scanFiles        = runtime.TargetCheck + "/files"
	scanConfig       = runtime.TargetCheck + "/config"
	candidateTarget  = runtime.TargetCheck + "/repo"
	renamedForScan   = ".adim-scan"
	gitleaksConfig   = "[extend]\nuseDefault = true\n"
	configFindingMsg = "a gitleaks configuration file in the change could hide findings; it was scanned as plain content"
)

// scannerConfigs are file names gitleaks reads from the tree it scans.
var scannerConfigs = []string{".gitleaksignore", ".gitleaks.toml"}

// Runner runs check containers for one engagement.
type Runner struct {
	Runtime    runtime.Runtime
	Engagement string
	Limits     runtime.Limits
	// Layout locates dirs given to check containers, which see them as
	// subpaths of the state volume.
	Layout sandbox.Layout
}

// PrepareScan writes the added and modified files into scanRel, for the
// secret scan, with the scanner's own configuration next to them.
// Scanner config files from the change are renamed so the scanner reads
// them as content, not as settings; they come back as findings.
func (r *Runner) PrepareScan(scanRel string, changes []sandbox.Sourced) ([]Finding, error) {
	dir := r.Layout.Abs(scanRel)
	var findings []Finding
	for _, sub := range []string{"files", "config"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil { //nolint:gosec // G301: check containers run as another uid and must read it.
			return nil, fmt.Errorf("prepare scan: %w", err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "gitleaks.toml"), []byte(gitleaksConfig), 0o644); err != nil { //nolint:gosec // G306: not secret.
		return nil, fmt.Errorf("prepare scan: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "gitleaksignore"), nil, 0o644); err != nil { //nolint:gosec // G306: not secret.
		return nil, fmt.Errorf("prepare scan: %w", err)
	}
	root, err := os.OpenRoot(filepath.Join(dir, "files"))
	if err != nil {
		return nil, fmt.Errorf("prepare scan: %w", err)
	}
	defer func() { _ = root.Close() }()
	for _, c := range changes {
		if c.New == nil || c.New.Kind != sandbox.KindFile {
			continue
		}
		dest := c.Path
		if isScannerConfig(c.Path) {
			findings = append(findings, Finding{Path: c.Path, Rule: "scanner_config", Detail: configFindingMsg})
			dest += renamedForScan
		}
		b, err := sandbox.ReadChanged(c)
		if err != nil {
			return nil, fmt.Errorf("prepare scan: %w", err)
		}
		if err := root.MkdirAll(path.Dir(dest), 0o755); err != nil {
			return nil, fmt.Errorf("prepare scan: %w", err)
		}
		if err := root.WriteFile(dest, b, 0o644); err != nil {
			return nil, fmt.Errorf("prepare scan: %w", err)
		}
	}
	return findings, nil
}

func isScannerConfig(p string) bool {
	base := path.Base(p)
	for _, n := range scannerConfigs {
		if strings.EqualFold(base, n) {
			return true
		}
	}
	return false
}

// ScanSecrets runs gitleaks over a directory made by PrepareScan.
// Findings carry the rule and location only; secrets are redacted by the
// scanner and never read back.
func (r *Runner) ScanSecrets(ctx context.Context, image, scanRel string, pre []Finding) (Result, error) {
	res, err := r.Runtime.RunCheck(ctx, runtime.CheckSpec{
		Engagement: r.Engagement,
		Name:       "secrets",
		Image:      image,
		Cmd: []string{
			"gitleaks", "dir", scanFiles,
			"--config", scanConfig + "/gitleaks.toml",
			"--gitleaks-ignore-path", scanConfig + "/gitleaksignore",
			"--ignore-gitleaks-allow",
			"--no-banner", "--no-color", "--log-level", "error",
			"--redact", "--report-format", "json", "--report-path", "-", "--exit-code", "0",
		},
		Mounts: []runtime.Mount{
			{Subpath: path.Join(scanRel, "files"), Target: scanFiles, ReadOnly: true},
			{Subpath: path.Join(scanRel, "config"), Target: scanConfig, ReadOnly: true},
		},
		Limits:    r.Limits,
		Timeout:   SecretsTimeout,
		MaxOutput: maxReportBytes,
	})
	if err != nil {
		return Result{}, fmt.Errorf("secret scan: %w", err)
	}
	out := Result{Name: Secrets, Findings: pre}
	switch {
	case res.TimedOut:
		return failed(out, "the secret scan timed out"), nil
	case res.Truncated:
		return failed(out, "the secret scan report was too large"), nil
	case res.ExitCode != 0:
		out.Output = Clean(string(res.Output))
		return failed(out, fmt.Sprintf("the secret scanner exited %d", res.ExitCode)), nil
	}
	leaks, err := parseReport(res.Output)
	if err != nil {
		return failed(out, err.Error()), nil
	}
	for _, l := range leaks {
		p := strings.TrimSuffix(strings.TrimPrefix(l.File, scanFiles+"/"), renamedForScan)
		out.Findings = append(out.Findings, Finding{Path: Clean(p), Line: l.StartLine, Rule: Clean(l.RuleID)})
	}
	if len(out.Findings) > 0 {
		out.Status, out.Summary = Fail, fmt.Sprintf("%d possible secret(s) in the change", len(out.Findings))
		return out, nil
	}
	out.Status, out.Summary = Pass, "no secrets found in the changed files"
	return out, nil
}

// leak is the part of a gitleaks finding the broker keeps.
type leak struct {
	RuleID    string `json:"RuleID"`
	File      string `json:"File"`
	StartLine int    `json:"StartLine"`
}

// parseReport reads the JSON report, skipping any log lines before it.
func parseReport(b []byte) ([]leak, error) {
	i := bytes.IndexByte(b, '[')
	if i < 0 {
		return nil, fmt.Errorf("the secret scanner wrote no report")
	}
	var leaks []leak
	if err := json.NewDecoder(bytes.NewReader(b[i:])).Decode(&leaks); err != nil {
		return nil, fmt.Errorf("unreadable secret scan report: %w", err)
	}
	return leaks, nil
}

func failed(r Result, summary string) Result {
	r.Status, r.Summary = Fail, summary
	return r
}

// RunTests reruns a catalog test command on a candidate tree (baseline
// plus the change) in a fresh offline container.
func (r *Runner) RunTests(ctx context.Context, name, image string, cmd []string, candidateRel string) (Result, error) {
	res, err := r.Runtime.RunCheck(ctx, runtime.CheckSpec{
		Engagement: r.Engagement,
		Name:       name,
		Image:      image,
		Cmd:        cmd,
		WorkDir:    candidateTarget,
		Mounts:     []runtime.Mount{{Subpath: candidateRel, Target: candidateTarget, ReadOnly: true}},
		Limits:     r.Limits,
		Timeout:    TestsTimeout,
		MaxOutput:  maxTestOutput,
	})
	if err != nil {
		return Result{}, fmt.Errorf("clean-room tests: %w", err)
	}
	out := Result{Name: name, Output: Clean(string(res.Output))}
	command := strings.Join(cmd, " ")
	switch {
	case res.TimedOut:
		return failed(out, fmt.Sprintf("`%s` timed out after %s", command, TestsTimeout)), nil
	case res.ExitCode != 0:
		return failed(out, fmt.Sprintf("`%s` exited %d in a clean room", command, res.ExitCode)), nil
	}
	out.Status, out.Summary = Pass, fmt.Sprintf("`%s` passed in a clean room", command)
	return out, nil
}
