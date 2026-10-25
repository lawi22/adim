package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lawi22/adim/internal/pmapi"
)

type fakePM struct {
	proposed []pmapi.ProposeRequest
	reports  []pmapi.Report
	waits    []pmapi.WaitRequest
}

func (f *fakePM) Status(context.Context) (*pmapi.Status, error) {
	return &pmapi.Status{Engagement: "eng-0001", State: "draft", Catalog: "profiles: coder: {}"}, nil
}
func (f *fakePM) Audit(_ context.Context, after uint64) (*pmapi.AuditPage, error) {
	return &pmapi.AuditPage{Entries: []pmapi.AuditEntry{
		{Seq: after + 1, TS: "2026-10-25T10:00:00Z", Actor: "po", Event: "brief.set", Data: json.RawMessage(`{"brief": "x"}`)},
	}, More: true}, nil
}
func (f *fakePM) Propose(ctx context.Context, req pmapi.ProposeRequest) (*pmapi.Status, error) {
	f.proposed = append(f.proposed, req)
	return f.Status(ctx)
}
func (f *fakePM) Amend(context.Context, pmapi.AmendRequest) (*pmapi.Status, error) {
	return nil, &pmapi.APIError{Status: 409, Message: "not allowed in the current state"}
}
func (f *fakePM) Suspend(ctx context.Context, _ string) (*pmapi.Status, error) { return f.Status(ctx) }
func (f *fakePM) Terminate(ctx context.Context, _ string) (*pmapi.Status, error) {
	return f.Status(ctx)
}
func (f *fakePM) Report(_ context.Context, r pmapi.Report) (*pmapi.ReportResult, error) {
	f.reports = append(f.reports, r)
	return &pmapi.ReportResult{Claims: len(r.Claims)}, nil
}
func (f *fakePM) Wait(ctx context.Context, req pmapi.WaitRequest) (*pmapi.WaitResult, error) {
	f.waits = append(f.waits, req)
	st, _ := f.Status(ctx)
	return &pmapi.WaitResult{Status: st}, nil
}

func TestPMTools(t *testing.T) {
	_, ws, _ := sandbox(t)
	f := &fakePM{}
	pm := &PMTools{FS: &Tools{Mounts: []Mount{{Path: "/sandboxes", Dir: ws}}}, Client: f}
	var names []string
	for _, d := range pm.Definitions() {
		names = append(names, d.OfTool.Name)
	}
	if got := strings.Join(names, ","); got != "list_dir,read_file,engagement_status,read_catalog,audit_log,propose,amend,suspend,terminate,wait,submit_report,finish" {
		t.Errorf("PM tools = %s", got)
	}
	tests := []struct {
		tool, input, want string
		isErr             bool
	}{
		{"read_file", `{"path":"/sandboxes/pkg/a.go"}`, "package pkg", false},
		{"write_file", `{"path":"/sandboxes/x","content":"x"}`, "unknown tool", true},
		{"run_command", `{"command":"id"}`, "unknown tool", true},
		{"engagement_status", ``, `"state": "draft"`, false},
		{"read_catalog", `{}`, "profiles: coder", false},
		{"audit_log", `{"after_seq":4}`, `#5 2026-10-25T10:00:00Z po brief.set {"brief":"x"}`, false},
		{"propose", `{"manifests":["a","b"],"rationale":"r"}`, `"engagement": "eng-0001"`, false},
		{"amend", `{"manifest":"m","rationale":"r"}`, "adimd refused (409)", true},
		{"wait", `{"for":"review","timeout_seconds":30}`, `"status"`, false},
		{"submit_report", `{"summary":"s","claims":[{"text":"t","cites":[3]}]}`, `"claims": 1`, false},
	}
	for _, tt := range tests {
		res := pm.Run(context.Background(), tt.tool, json.RawMessage(tt.input))
		if res.IsError != tt.isErr || !strings.Contains(res.Text, tt.want) {
			t.Errorf("%s: %+v, want %q", tt.tool, res, tt.want)
		}
		if tt.tool == "engagement_status" && strings.Contains(res.Text, "profiles: coder") {
			t.Error("status repeats the catalog")
		}
	}
	if len(f.proposed) != 1 || len(f.proposed[0].Manifests) != 2 || len(f.reports) != 1 || f.reports[0].Claims[0].Cites[0] != 3 ||
		f.waits[0].For != "review" {
		t.Errorf("calls: %+v %+v %+v", f.proposed, f.reports, f.waits)
	}
	if res := pm.Run(context.Background(), "finish", json.RawMessage(`{"summary":"done"}`)); !res.Done {
		t.Error("finish does not end the run")
	}
	if !strings.Contains(pm.Prompt(Task{Brief: "b", Iteration: 2, Feedback: "more tests"}), "more tests") ||
		!strings.Contains(pm.System(Task{Engagement: "eng-0001"}), "engagement: eng-0001") {
		t.Error("PM prompts lack the feedback or the engagement")
	}
}

func TestMainPMNeedsSocket(t *testing.T) {
	env := map[string]string{"ADIM_ROLE": "pm", "ADIM_MODEL": "claude-opus-5-5", "ADIM_PROXY_URL": "http://x", "ADIM_PROXY_TOKEN": "t"}
	var out, errOut strings.Builder
	if code := Main(context.Background(), func(k string) string { return env[k] }, nil, &out, &errOut); code != ExitError ||
		!strings.Contains(errOut.String(), "ADIM_PM_SOCKET") {
		t.Errorf("exit %d: %s", code, errOut.String())
	}
}
