package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// pmStartCmd shows the broker-rendered PM and starts exactly the manifest
// it showed.
func pmStartCmd(args []string, rio IO) error {
	fs := newFlags("pm start", rio)
	yes := fs.Bool("yes", false, "start without asking")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 {
		return errUsage
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	ctx := context.Background()
	v, err := c.PM(ctx, pos[0])
	if err != nil {
		return err
	}
	out := rio.Out
	_, _ = fmt.Fprintf(out, "PM for %s\n\nBrief:\n%s\n\n", v.Engagement, indent(safeText(v.Brief)))
	_, _ = fmt.Fprint(out, safeText(v.BlastRadius))
	_, _ = fmt.Fprintln(out, "\nThe PM proposes workers, monitors them and reports. Everything it")
	_, _ = fmt.Fprintln(out, "proposes still needs your approval; it cannot write work product.")
	if !*yes {
		_, _ = fmt.Fprint(out, "\nType yes to start the PM with exactly this manifest: ")
		line, err := bufio.NewReader(rio.In).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read answer: %w", err)
		}
		if strings.TrimSpace(line) != "yes" {
			return errors.New("not started")
		}
	}
	e, err := c.ApprovePM(ctx, v.Engagement, v.Hash)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "PM started on %s (uid %d); it will propose workers for you to approve\n", e.ID, e.PM.UID)
	return err
}
