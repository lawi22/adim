package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/anthropics/anthropic-sdk-go"

	"github.com/lawi22/adim/internal/pmapi"
)

// PMMounts are what a PM container sees: every sandbox, read-only.
var PMMounts = []Mount{
	{Path: "/sandboxes", Dir: "/sandboxes"},
	{Path: "/baseline", Dir: "/baseline"},
}

// PMClient is the PM's socket to adimd.
type PMClient interface {
	Status(ctx context.Context) (*pmapi.Status, error)
	Audit(ctx context.Context, after uint64) (*pmapi.AuditPage, error)
	Propose(ctx context.Context, req pmapi.ProposeRequest) (*pmapi.Status, error)
	Amend(ctx context.Context, req pmapi.AmendRequest) (*pmapi.Status, error)
	Suspend(ctx context.Context, worker string) (*pmapi.Status, error)
	Terminate(ctx context.Context, worker string) (*pmapi.Status, error)
	Report(ctx context.Context, r pmapi.Report) (*pmapi.ReportResult, error)
	Wait(ctx context.Context, req pmapi.WaitRequest) (*pmapi.WaitResult, error)
}

// PMTools are the PM's tools: reading the sandboxes, and the calls its
// socket allows. The PM cannot write a file or run a command.
type PMTools struct {
	FS     *Tools
	Client PMClient
}

// Definitions describes the PM's tools to the model.
func (p *PMTools) Definitions() []anthropic.ToolUnionParam {
	def := func(name, desc string, props schema, required ...string) anthropic.ToolUnionParam {
		if props == nil {
			props = schema{}
		}
		return anthropic.ToolUnionParam{OfTool: &anthropic.ToolParam{
			Name:        name,
			Description: anthropic.String(desc),
			InputSchema: anthropic.ToolInputSchemaParam{Properties: props, Required: required},
		}}
	}
	pathProp := prop("string", "Absolute path under /sandboxes or /baseline.")
	manifests := schema{"type": "array", "items": schema{"type": "string"}, "description": "One YAML manifest per worker."}
	claims := schema{
		"type": "array",
		"items": schema{
			"type": "object",
			"properties": schema{
				"text":  prop("string", "One factual statement."),
				"cites": schema{"type": "array", "items": schema{"type": "integer"}, "description": "Audit sequence numbers that support it."},
			},
			"required": []string{"text", "cites"},
		},
	}
	return []anthropic.ToolUnionParam{
		def("list_dir", "List a directory: one entry per line, directories end with /.", schema{"path": pathProp}, "path"),
		def("read_file", fmt.Sprintf("Read a text file, up to %d KiB.", MaxReadBytes>>10), schema{"path": pathProp}, "path"),
		def("engagement_status", "The engagement's state, workers, pending amendment and check results.", nil),
		def("read_catalog", "The PO's profile catalog (CUE): the roles, models and limits a manifest may use.", nil),
		def("audit_log", "This engagement's audit log entries after a sequence number, one per line: #seq time actor event data.",
			schema{"after_seq": prop("integer", "Return entries after this sequence number; 0 for all.")}),
		def("propose", "Submit one manifest per worker for the PO to approve. Only allowed on a draft engagement.",
			schema{"manifests": manifests, "rationale": prop("string", "Why these workers, for the PO.")}, "manifests", "rationale"),
		def("amend", "Submit a changed manifest for a running worker: only ttl_minutes, token_budget, model and purpose may change. The PO approves it.",
			schema{"manifest": prop("string", "The full YAML manifest."), "rationale": prop("string", "Why, for the PO.")}, "manifest", "rationale"),
		def("suspend", "Freeze a running worker.", schema{"worker": prop("string", "The worker's name.")}, "worker"),
		def("terminate", "Stop a worker for good; its workspace stays for review.", schema{"worker": prop("string", "The worker's name.")}, "worker"),
		def("wait", `Block until something changes ("change"), or until the engagement needs you ("review": the PO denied your proposal, the review checks finished, or the engagement ended).`,
			schema{
				"for":             schema{"type": "string", "enum": []string{pmapi.WaitChange, pmapi.WaitReview}},
				"timeout_seconds": prop("integer", fmt.Sprintf("At most %d.", int(pmapi.MaxWait.Seconds()))),
			}, "for"),
		def("submit_report", "Submit your report on this iteration, once it is in review and its checks have finished. Every claim must cite the audit sequence numbers it rests on; uncited claims are flagged to the PO.",
			schema{"summary": prop("string", "A short overall summary."), "claims": claims}, "summary", "claims"),
		def("finish", "End your work on this iteration. Call it once, after submit_report, or when you cannot continue.",
			schema{"summary": prop("string", "What you did.")}, "summary"),
	}
}

// Run executes one PM tool call.
func (p *PMTools) Run(ctx context.Context, name string, input json.RawMessage) Result {
	var in struct {
		Path           string        `json:"path"`
		AfterSeq       uint64        `json:"after_seq"`
		Manifests      []string      `json:"manifests"`
		Manifest       string        `json:"manifest"`
		Rationale      string        `json:"rationale"`
		Worker         string        `json:"worker"`
		For            string        `json:"for"`
		TimeoutSeconds int           `json:"timeout_seconds"`
		Summary        string        `json:"summary"`
		Claims         []pmapi.Claim `json:"claims"`
	}
	if len(input) == 0 {
		input = json.RawMessage("{}")
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return failed("invalid input for %s: %v", name, err)
	}
	switch name {
	case "list_dir", "read_file":
		return p.FS.Run(ctx, name, input)
	case "engagement_status":
		return jsonResult(p.Client.Status(ctx))
	case "read_catalog":
		st, err := p.Client.Status(ctx)
		if err != nil {
			return apiFailed(err)
		}
		return Result{Text: st.Catalog}
	case "audit_log":
		page, err := p.Client.Audit(ctx, in.AfterSeq)
		if err != nil {
			return apiFailed(err)
		}
		return Result{Text: auditText(page)}
	case "propose":
		return jsonResult(p.Client.Propose(ctx, pmapi.ProposeRequest{Manifests: in.Manifests, Rationale: in.Rationale}))
	case "amend":
		return jsonResult(p.Client.Amend(ctx, pmapi.AmendRequest{Manifest: in.Manifest, Rationale: in.Rationale}))
	case "suspend":
		return jsonResult(p.Client.Suspend(ctx, in.Worker))
	case "terminate":
		return jsonResult(p.Client.Terminate(ctx, in.Worker))
	case "wait":
		res, err := p.Client.Wait(ctx, pmapi.WaitRequest{For: in.For, TimeoutSeconds: in.TimeoutSeconds})
		if err == nil && res.Status != nil {
			res.Status.Catalog = ""
		}
		return jsonResult(res, err)
	case "submit_report":
		return jsonResult(p.Client.Report(ctx, pmapi.Report{Summary: in.Summary, Claims: in.Claims}))
	case "finish":
		return Result{Text: "finished", Summary: in.Summary, Done: true}
	}
	return failed("unknown tool %q", name)
}

// jsonResult renders an API answer for the model. The catalog is left
// out of status answers; read_catalog returns it.
func jsonResult[T any](v *T, err error) Result {
	if err != nil {
		return apiFailed(err)
	}
	if st, ok := any(v).(*pmapi.Status); ok {
		cp := *st
		cp.Catalog = ""
		b, _ := json.MarshalIndent(cp, "", "  ")
		return Result{Text: string(b)}
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return failed("encode result: %v", err)
	}
	return Result{Text: string(b)}
}

func apiFailed(err error) Result {
	var ae *pmapi.APIError
	if errors.As(err, &ae) {
		return failed("adimd refused (%d): %s", ae.Status, ae.Message)
	}
	return failed("adimd: %v", err)
}

func auditText(p *pmapi.AuditPage) string {
	out := &capped{limit: MaxOutputBytes}
	for _, e := range p.Entries {
		_, _ = fmt.Fprintf(out, "#%d %s %s %s %s\n", e.Seq, e.TS, e.Actor, e.Event, compact(e.Data))
	}
	if len(p.Entries) == 0 {
		return "no entries"
	}
	if p.More || out.dropped > 0 {
		last := p.Entries[len(p.Entries)-1].Seq
		_, _ = fmt.Fprintf(out, "[more entries: call audit_log with after_seq %d, or a later seq]\n", last)
	}
	return out.String()
}

func compact(raw json.RawMessage) string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// System is the PM's system prompt.
func (p *PMTools) System(task Task) string {
	return fmt.Sprintf(`You are the project manager (PM) of engagement %s, managed by Adim, for a
human product owner (PO). You plan, staff and review. You never write
code or files, and nothing you propose happens until the PO approves it.

You can read every sandbox of the engagement under /sandboxes (read-only):
the baseline is /sandboxes/baseline, each worker's workspace is
/sandboxes/workers/<worker>/workspace.

How an engagement goes:
1. Read the brief, the code in /sandboxes/baseline and the catalog
   (read_catalog), which sets the roles, models and limits you may use.
2. Propose workers with propose: one YAML manifest each, for example

   engagement: %s
   worker: coder-1
   role: coder
   model: claude-sonnet-5-5
   read: [baseline]
   write: [workspace]
   network: [proxy]
   ttl_minutes: 90
   token_budget: 300000
   purpose: <what this worker must do, in one line>

   A tester reads another worker's output with read: [baseline, inputs]
   and inputs_from: [coder-1]; it starts once coder-1 finishes.
3. wait for "review". If the PO denied your proposal, read the reason in
   the status and propose again. While workers run you may suspend or
   terminate them, or amend their limits.
4. When the engagement is in review and the checks have finished, read
   the audit log, the workspaces and the check results, then call
   submit_report. Every claim must cite the audit sequence numbers (#seq)
   that support it; the broker resolves each citation and flags claims
   without one. Report what happened, including failed checks and denied
   attempts; do not claim anything the audit log does not show.
5. Call finish.`, task.Engagement, task.Engagement)
}

// Prompt is the PM's first message.
func (p *PMTools) Prompt(task Task) string {
	msg := fmt.Sprintf("The engagement brief, from the product owner:\n\n%s\n\nStaff this engagement, follow it through review, and report.",
		strings.TrimSpace(task.Brief))
	if task.Iteration > 1 && strings.TrimSpace(task.Feedback) != "" {
		msg += fmt.Sprintf("\n\nThis is iteration %d. The PO rejected the previous iteration with this feedback; the workers are working on it again:\n\n%s\n\nWait for the review, then report on this iteration.",
			task.Iteration, strings.TrimSpace(task.Feedback))
	}
	return msg
}
