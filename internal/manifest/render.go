package manifest

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

// mountDescriptions explain each mount in plain words for the PO.
var mountDescriptions = map[string]string{
	MountBaseline:  "a read-only copy of the target repo at the engagement's base commit",
	MountWorkspace: "this worker's own sandbox copy of the repo; nothing leaves it unless you promote it",
	MountSandboxes: "read-only view of every sandbox in this engagement: the baseline and each worker's workspace and inputs",
}

var networkDescriptions = map[string]string{
	"proxy": "model API calls through adim-proxy only; no other network access",
}

// RenderBlastRadius writes, in plain words, what r's worker can read,
// write and reach, computed from the validated manifest and its profile.
func RenderBlastRadius(w io.Writer, r *Resolved) error {
	m := r.Manifest
	var b strings.Builder
	fmt.Fprintf(&b, "Blast radius for %s/%s\n\n", m.Engagement, m.Worker)
	fmt.Fprintf(&b, "  Role:     %s\n", m.Role)
	fmt.Fprintf(&b, "  Model:    %s\n", m.Model)
	fmt.Fprintf(&b, "  Image:    %s (from the catalog)\n", r.Image)
	if len(r.TestCommand) > 0 {
		fmt.Fprintf(&b, "  Tests:    %s (from the catalog)\n", strings.Join(r.TestCommand, " "))
	}
	fmt.Fprintf(&b, "  Purpose:  %s\n", m.Purpose)
	b.WriteString("            (written by the PM; it does not grant anything)\n\n")

	b.WriteString("Reads (everything here is disclosed to the model provider):\n")
	writeItems(&b, m.Read, func(mount string) string {
		if mount == MountInputs {
			return "read-only snapshot of the workspace of " + strings.Join(m.InputsFrom, ", ")
		}
		return mountDescriptions[mount]
	})
	b.WriteString("\nWrites:\n")
	writeItems(&b, m.Write, func(mount string) string { return mountDescriptions[mount] })
	b.WriteString("\nNetwork:\n")
	writeItems(&b, m.Network, func(n string) string { return networkDescriptions[n] })

	b.WriteString("\nLimits (the worker is suspended when either runs out):\n")
	fmt.Fprintf(&b, "  - time:   %s minutes of wall-clock time\n", groupDigits(m.TTLMinutes))
	fmt.Fprintf(&b, "  - tokens: %s model tokens\n", groupDigits(m.TokenBudget))
	fmt.Fprintf(&b, "\nManifest SHA-256: %s\n", r.Hash)

	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write blast radius: %w", err)
	}
	return nil
}

func writeItems(b *strings.Builder, items []string, describe func(string) string) {
	if len(items) == 0 {
		b.WriteString("  - nothing\n")
		return
	}
	for _, it := range items {
		fmt.Fprintf(b, "  - %s: %s\n", it, describe(it))
	}
}

// groupDigits formats n with comma thousands separators.
func groupDigits(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var out []byte
	for i := range len(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, s[i])
	}
	if neg {
		return "-" + string(out)
	}
	return string(out)
}
