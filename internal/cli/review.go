package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/lawi22/adim/internal/checks"
	"github.com/lawi22/adim/internal/engagement"
	"github.com/lawi22/adim/internal/poapi"
)

// maxOutputLines is how much of a failed check's output the review shows.
const maxOutputLines = 20

func reviewCmd(args []string, rio IO) error {
	fs := newFlags("review", rio)
	recheck := fs.Bool("recheck", false, "run the checks of the current iteration again")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 {
		return errUsage
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if *recheck {
		e, err := c.Recheck(ctx, pos[0])
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(rio.Out, "checks of %s iteration %d restarted; run `adim review %s` again shortly\n", e.ID, e.Iteration, e.ID)
		return err
	}
	v, err := c.Review(ctx, pos[0])
	if err != nil {
		return err
	}
	return printReview(rio.Out, v)
}

func printReview(w io.Writer, v *engagement.ReviewView) error {
	_, _ = fmt.Fprintf(w, "Review of %s, iteration %d (%s)\nRepo: %s at %s\n", v.Engagement, v.Iteration, v.State, v.Repo, v.Commit)
	_, _ = fmt.Fprintf(w, "\nBrief:\n%s\n", indent(safeText(v.Brief)))
	if v.Feedback != "" {
		_, _ = fmt.Fprintf(w, "\nYour feedback on the previous iteration:\n%s\n", indent(safeText(v.Feedback)))
	}
	printChecks(w, v)
	_, _ = fmt.Fprintln(w, "\nWorkers (TOKENS and CALLS are this iteration's; REFUSED counts model calls the proxy refused):")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "  WORKER\tROLE\tSTATE\tEXIT\tMODEL\tTOKENS\tTOTAL\tCALLS\tREFUSED")
	for _, wk := range v.Workers {
		exit := "-"
		if wk.ExitCode != nil {
			exit = fmt.Sprint(*wk.ExitCode)
		}
		_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%d/%d\t%d\t%d\t%d\n", wk.Name, wk.Role, wk.State, exit, wk.Model,
			wk.TokensUsed, wk.TokenBudget, wk.TotalTokens, wk.Calls, wk.Denials)
	}
	_ = tw.Flush()

	_, _ = fmt.Fprintln(w, "\nDenied attempts (what the sandbox or the proxy refused; reported text is tainted):")
	if len(v.Denials) == 0 {
		_, _ = fmt.Fprintln(w, "  none")
	}
	for _, d := range v.Denials {
		what := d.Resource
		if d.Tool != "" {
			what = d.Tool + " " + d.Resource
		}
		_, _ = fmt.Fprintf(w, "  #%d %s %s: %s (reported by %s)\n", d.Seq, safeText(d.Worker), safeText(what), safeText(d.Reason), safeText(d.ReportedBy))
	}

	printReport(w, v.Report)

	if v.Checks == nil || v.Checks.State != engagement.ReviewDone {
		return nil
	}
	_, _ = fmt.Fprintln(w, "\nChanges (written by agents; tainted until you promote them):")
	if len(v.Files) == 0 {
		_, _ = fmt.Fprintln(w, "  none")
	}
	for _, f := range v.Files {
		_, _ = fmt.Fprintf(w, "\n  %s %s (%s)\n%s\n", f.Status, safeText(f.Path), safeText(f.Worker), indent(indent(safeText(f.Diff))))
		if f.Truncated {
			_, _ = fmt.Fprintf(w, "    [diff truncated at %d lines]\n", engagement.MaxDiffLines)
		}
	}
	return nil
}

func printChecks(w io.Writer, v *engagement.ReviewView) {
	_, _ = fmt.Fprintln(w, "\nChecks (run by the broker; evidence for you, they do not clear taint):")
	switch {
	case v.Checks == nil:
		_, _ = fmt.Fprintln(w, "  not started")
		return
	case v.Checks.State == engagement.ReviewChecking:
		_, _ = fmt.Fprintln(w, "  still running; run `adim review` again shortly")
		return
	case v.Checks.State == engagement.ReviewError:
		_, _ = fmt.Fprintf(w, "  the checks could not run: %s\n  fix the cause, then run `adim review -recheck %s`\n", safeText(v.Checks.Error), v.Engagement)
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, r := range v.Results {
		_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\n", strings.ToUpper(string(r.Status)), r.Name, safeText(r.Summary))
	}
	_ = tw.Flush()
	for _, r := range v.Results {
		if r.Status != checks.Fail {
			continue
		}
		for _, f := range r.Findings {
			loc := f.Path
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.Path, f.Line)
			}
			detail := ""
			if f.Detail != "" {
				detail = ": " + f.Detail
			}
			_, _ = fmt.Fprintf(w, "    %s: %s %s%s\n", r.Name, safeText(loc), safeText(f.Rule), safeText(detail))
		}
		if r.Output != "" {
			_, _ = fmt.Fprintf(w, "    %s output (tainted, last %d lines):\n%s\n", r.Name, maxOutputLines, indent(indent(indent(safeText(tail(r.Output, maxOutputLines))))))
		}
	}
	_, _ = fmt.Fprintf(w, "  Checks SHA-256: %s\n", v.Checks.ChecksHash)
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(s string) error { *l = append(*l, s); return nil }

// promoteCmd shows what will be promoted and promotes exactly that.
func promoteCmd(args []string, rio IO) error {
	fs := newFlags("promote", rio)
	yes := fs.Bool("yes", false, "promote without asking")
	var overrides stringList
	fs.Var(&overrides, "override", "accept a failed `check` (repeatable); the path policy cannot be overridden")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 {
		return errUsage
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	ctx := context.Background()
	v, err := c.Review(ctx, pos[0])
	if err != nil {
		return err
	}
	out := rio.Out
	_, _ = fmt.Fprintf(out, "Promote %s iteration %d into %s\n", v.Engagement, v.Iteration, v.Repo)
	printChecks(out, v)
	if v.Checks == nil || v.Checks.State != engagement.ReviewDone {
		return errors.New("the checks have not finished; nothing can be promoted yet")
	}
	_, _ = fmt.Fprintf(out, "\nFiles (%d):\n", len(v.Files))
	for _, f := range v.Files {
		_, _ = fmt.Fprintf(out, "  %s %s\n", f.Status, safeText(f.Path))
	}
	if len(overrides) > 0 {
		_, _ = fmt.Fprintf(out, "\nYou accept these failed checks: %s\n", strings.Join(overrides, ", "))
	}
	_, _ = fmt.Fprintf(out, "\nThis creates branch adim/%s at a new commit on %s; nothing else in the repo changes.\n", v.Engagement, short(v.Commit))
	if !*yes {
		_, _ = fmt.Fprint(out, "Type promote to promote exactly this review: ")
		line, err := bufio.NewReader(rio.In).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read answer: %w", err)
		}
		if strings.TrimSpace(line) != "promote" {
			return errors.New("not promoted")
		}
	}
	e, err := c.Promote(ctx, v.Engagement, engagement.PromoteRequest{
		Iteration: v.Iteration, ChecksHash: v.Checks.ChecksHash, Overrides: overrides,
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "promoted %s to branch %s (commit %s); the engagement is %s\n",
		e.ID, e.Promotion.Branch, short(e.Promotion.Commit), e.State)
	return err
}

func short(commit string) string {
	if len(commit) > 12 {
		return commit[:12]
	}
	return commit
}

func rejectCmd(args []string, rio IO) error {
	fs := newFlags("reject", rio)
	feedback := fs.String("feedback", "", "what the workers should change")
	file := fs.String("f", "", "read the feedback from `file`")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 || (*feedback == "") == (*file == "") {
		return errUsage
	}
	text := *feedback
	if *file != "" {
		b, err := readLimited(*file, poapi.MaxBody)
		if err != nil {
			return err
		}
		text = string(b)
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	e, err := c.Reject(context.Background(), pos[0], text)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(rio.Out, "rejected; %s is %s, iteration %d\n", e.ID, e.State, e.Iteration)
	return err
}

func amendCmd(args []string, rio IO) error {
	fs := newFlags("amend", rio)
	rationale := fs.String("rationale", "", "why the worker needs the change")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 2 {
		return errUsage
	}
	b, err := readLimited(pos[1], poapi.MaxBody)
	if err != nil {
		return err
	}
	c, err := newClient(rio)
	if err != nil {
		return err
	}
	e, err := c.Amend(context.Background(), pos[0], string(b), *rationale)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(rio.Out, "amendment #%d submitted for %s/%s\nreview it with `adim approve %s`\n",
		e.Amendment.Number, e.ID, e.Amendment.Worker, e.ID)
	return err
}

// approveAmendment shows the broker-rendered amendment and approves
// exactly the hash it showed.
func approveAmendment(ctx context.Context, c *poapi.Client, id string, yes bool, rio IO) error {
	v, err := c.Amendment(ctx, id)
	if err != nil {
		return err
	}
	out := rio.Out
	_, _ = fmt.Fprintf(out, "Amendment #%d for %s/%s (the worker is %s, %d tokens used this iteration)\n",
		v.Number, v.Engagement, v.Worker, v.WorkerState, v.TokensUsed)
	if v.Rationale != "" {
		_, _ = fmt.Fprintf(out, "\nRationale (written by the proposer; it grants nothing):\n%s\n", indent(safeText(v.Rationale)))
	}
	_, _ = fmt.Fprintln(out, "\nChanges:")
	for _, ch := range v.Changes {
		_, _ = fmt.Fprintf(out, "  - %s: %s -> %s (%s)\n", ch.Field, safeText(ch.Old), safeText(ch.New), ch.When)
	}
	_, _ = fmt.Fprintf(out, "\n%s", safeText(v.BlastRadius))
	if !yes {
		_, _ = fmt.Fprint(out, "\nType yes to approve exactly this amendment: ")
		line, err := bufio.NewReader(rio.In).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read answer: %w", err)
		}
		if strings.TrimSpace(line) != "yes" {
			return errors.New("not approved")
		}
	}
	e, err := c.ApproveAmendment(ctx, id, v.Hash)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "amendment approved; %s/%s is %s\n", e.ID, v.Worker, e.Workers[v.Worker].State)
	return err
}

// printReport shows the PM's report: its text is the PM's and tainted;
// what each citation points to is read from the audit log by the broker.
func printReport(w io.Writer, r *engagement.ReportRecord) {
	if r == nil {
		return
	}
	_, _ = fmt.Fprintf(w, "\nPM report (written by the PM, tainted; citations resolved by the broker: %d claim(s), %d uncited, %d unresolved):\n",
		len(r.Claims), r.Uncited, r.Unresolved)
	_, _ = fmt.Fprintf(w, "%s\n", indent(safeText(r.Summary)))
	for i, c := range r.Claims {
		flag := "cited"
		if c.Flag != "" {
			flag = strings.ToUpper(c.Flag)
		}
		_, _ = fmt.Fprintf(w, "\n  %d. [%s] %s\n", i+1, flag, safeText(c.Text))
		for _, ci := range c.Cites {
			if !ci.Resolved {
				_, _ = fmt.Fprintf(w, "       #%d: not an entry of this engagement\n", ci.Seq)
				continue
			}
			who := ""
			if ci.Worker != "" {
				who = " (" + safeText(ci.Worker) + ")"
			}
			_, _ = fmt.Fprintf(w, "       #%d: %s by %s%s\n", ci.Seq, ci.Event, ci.Actor, who)
		}
	}
}
