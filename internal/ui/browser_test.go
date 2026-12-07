//go:build browser

// The browser test drives the real app in headless Chrome against an
// in-process adimd with a fake runtime. The test plays the agents: it is
// the PM on its real socket, and it makes the workers exit. Run it with
// `make browser`; it needs Chrome.
package ui

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"

	"github.com/lawi22/adim/catalog"
	"github.com/lawi22/adim/internal/audit"
	"github.com/lawi22/adim/internal/engagement"
	"github.com/lawi22/adim/internal/manifest"
	"github.com/lawi22/adim/internal/pmapi"
	"github.com/lawi22/adim/internal/poapi"
	"github.com/lawi22/adim/internal/runtime"
	"github.com/lawi22/adim/internal/runtime/runtimetest"
	"github.com/lawi22/adim/internal/sandbox"
)

// pwn is agent text that would run script if it were ever parsed as
// HTML. (Control and format characters never get this far: the broker
// refuses them in rationales and reports.)
const pwn = `<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>`

type stack struct {
	svc   *engagement.Service
	fake  *runtimetest.Fake
	state string
	socks string
	url   string
}

func startStack(t *testing.T) *stack {
	t.Helper()
	state, repos := t.TempDir(), t.TempDir()
	repo := filepath.Join(repos, "toy")
	if err := os.MkdirAll(filepath.Join(repo, "pager"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "pager", "pager.go"), []byte("package pager\n\nfunc Pages(n, size int) int { return n / size }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "."}, {"commit", "-q", "-m", "toy"}} {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git: %v %s", err, out)
		}
	}
	cat, err := manifest.LoadCatalog(catalog.DefaultName, catalog.Default)
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(state, "audit.jsonl")
	alog, err := audit.Open(logPath, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	socks, err := os.MkdirTemp("", "uipm")
	if err != nil {
		t.Fatal(err)
	}
	fake := runtimetest.New()
	fake.CheckFunc = func(c runtime.CheckSpec) (*runtime.CheckResult, error) {
		if c.Name == "secrets" {
			return &runtime.CheckResult{Output: []byte("[]")}, nil
		}
		return &runtime.CheckResult{Output: []byte("ok\n")}, nil
	}
	svc, err := engagement.New(engagement.Config{
		StateDir: state, Repos: sandbox.Repos{Root: repos}, Catalog: cat, Runtime: fake,
		Audit: alog, AuditPath: logPath, UIDMin: 70000, UIDMax: 70099, NoChown: os.Geteuid() != 0,
		PMPoll: 20 * time.Millisecond,
		ListenPM: func(id string, _ int) (net.Listener, error) {
			p := filepath.Join(socks, id+".sock")
			_ = os.Remove(p)
			return net.Listen("unix", p)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	const poToken = "po-token-browser-test"
	api, err := poapi.NewServer(svc, poapi.HashToken(poToken), logPath, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	adimd := httptest.NewServer(api.Handler())
	ln, port, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sec, _ := NewSecret()
	ui, err := New(adimd.URL, poToken, sec, port, slog.New(slog.DiscardHandler), Options{})
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: ui.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() {
		_ = hs.Close()
		adimd.Close()
		svc.Shutdown()
		_ = alog.Close()
		_ = os.RemoveAll(socks)
		_ = filepath.WalkDir(state, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	return &stack{svc: svc, fake: fake, state: state, socks: socks, url: fmt.Sprintf("http://127.0.0.1:%s/#s=%s", port, sec)}
}

func (s *stack) wait(t *testing.T, what string, cond func(*engagement.Engagement) bool) *engagement.Engagement {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if e, err := s.svc.Get("eng-0001"); err == nil && cond(e) {
			return e
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
	return nil
}

// exitWorkers makes every running worker exit, as if it finished.
func (s *stack) exitWorkers(t *testing.T, files map[string]string) {
	t.Helper()
	e := s.wait(t, "running workers", func(e *engagement.Engagement) bool { return e.State == engagement.Running })
	ws := filepath.Join(s.state, "sandboxes/eng-0001/workers/coder-1/workspace")
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(ws, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s.fake.Exit(e.Workers["coder-1"].Handle.ContainerID, 0)
	s.wait(t, "review", func(e *engagement.Engagement) bool {
		return e.State == engagement.InReview && e.Review != nil && e.Review.State == engagement.ReviewDone
	})
}

// stale reports whether a query failed because the view re-rendered under
// it, as it does when a new audit entry arrives.
func stale(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "Could not find node") || strings.Contains(err.Error(), "No node with given id"))
}

// chromeOptions starts headless Chrome. CI runners do not allow the user
// namespaces Chrome's sandbox needs; the page is this app, run there
// without the sandbox.
func chromeOptions() []chromedp.ExecAllocatorOption {
	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	if os.Getenv("CI") != "" {
		opts = append(opts, chromedp.NoSandbox)
	}
	return opts
}

func coder(budget int) string {
	return fmt.Sprintf(`engagement: eng-0001
worker: coder-1
role: coder
model: claude-sonnet-5-5
read: [baseline]
write: [workspace]
network: [proxy]
ttl_minutes: 90
token_budget: %d
purpose: Fix the off-by-one in pagination
`, budget)
}

// TestBrowserLoop is M10's done-when on a fake runtime: the whole loop,
// from the idea to the promotion, clicked through the GUI, with hostile
// agent text along the way that must stay text.
func TestBrowserLoop(t *testing.T) {
	s := startStack(t)
	actx, cancelA := chromedp.NewExecAllocator(context.Background(), chromeOptions()...)
	defer cancelA()
	ctx, cancel := chromedp.NewContext(actx)
	defer cancel()
	ctx, cancelT := context.WithTimeout(ctx, 3*time.Minute)
	defer cancelT()
	if err := chromedp.Do(ctx); err != nil {
		t.Fatalf("start Chrome: %v", err)
	}
	// Confirm every dialog: promoting and closing ask first.
	dialogs := chromedp.Events(ctx, page.JavascriptDialogOpening)
	go func() {
		for _, err := range dialogs {
			if err != nil {
				return
			}
			_, _ = chromedp.Call(ctx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true})
		}
	}()
	console := chromedp.Console(ctx)
	var logs []string
	var logMu sync.Mutex
	go func() {
		for m, err := range console {
			if err != nil {
				return
			}
			logMu.Lock()
			logs = append(logs, fmt.Sprint(m.Type, ": ", m.Text))
			logMu.Unlock()
		}
	}()
	fail := func(what string, err error) {
		t.Helper()
		logMu.Lock()
		t.Logf("browser console:\n%s", strings.Join(logs, "\n"))
		logMu.Unlock()
		html, _ := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("body")))
		t.Fatalf("%s: %v\n%s", what, err, html)
	}
	run := func(what string, steps ...chromedp.Action[chromedp.Void]) {
		t.Helper()
		sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if err := chromedp.Do(sctx, steps...); err != nil {
			fail(what, err)
		}
	}
	textOf := func(sel string) string {
		t.Helper()
		var s string
		var err error
		for range 5 {
			if s, err = chromedp.Run(ctx, chromedp.Text(chromedp.CSS(sel))); !stale(err) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			fail("read "+sel, err)
		}
		return s
	}
	css := func(s string) chromedp.CSS { return chromedp.CSS(s) }
	// click retries when the view re-renders between finding the node
	// and clicking it, as it does when a new audit entry arrives.
	click := func(what, sel string) {
		t.Helper()
		var err error
		for range 5 {
			sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			err = chromedp.Do(sctx, chromedp.WaitVisible(css(sel)), chromedp.Click(css(sel)))
			cancel()
			if !stale(err) {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			fail(what, err)
		}
	}
	compose := func(what, msg string) {
		t.Helper()
		run(what, chromedp.WaitVisible(css("#composer-text")),
			chromedp.SetValue(css("#composer-text"), msg),
			chromedp.Click(css("#composer-send")))
	}

	// The idea, then the PM.
	run("open", chromedp.Navigate(s.url))
	click("new", "#new")
	run("repo picker", chromedp.WaitVisible(css("#repo")))
	compose("create", "Users lose the last page of results.")
	click("start pm", "#start-pm button")
	s.wait(t, "the PM", func(e *engagement.Engagement) bool { return e.PM != nil && e.PM.State == engagement.WorkerRunning })
	pm := pmapi.NewClient(filepath.Join(s.socks, "eng-0001.sock"))
	bg := context.Background()

	// The PM proposes; the PO denies from the composer; the PM proposes
	// again with a hostile rationale; the PO approves.
	if _, err := pm.Propose(bg, pmapi.ProposeRequest{Manifests: []string{coder(300000)}, Rationale: "first try"}); err != nil {
		t.Fatal(err)
	}
	run("proposal", chromedp.WaitVisible(css("#proposal")))
	compose("deny", "Give the coder a smaller budget.")
	s.wait(t, "the denial", func(e *engagement.Engagement) bool { return e.State == engagement.Draft && e.Denial != "" })
	if _, err := pm.Propose(bg, pmapi.ProposeRequest{Manifests: []string{coder(200000)}, Rationale: pwn}); err != nil {
		t.Fatal(err)
	}
	// Wait for the new proposal, not the denied one still on screen.
	if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`(document.getElementById("proposal") || {}).textContent?.includes("Proposal #2") === true`)); err != nil {
		fail("second proposal", err)
	}
	if got := textOf("#proposal"); !strings.Contains(got, `<img src=x onerror="window.__pwned=1">`) || !strings.Contains(got, "token_budget") && !strings.Contains(got, "200,000") {
		t.Errorf("proposal card does not show the rationale as text:\n%s", got)
	}
	click("approve", "#proposal button.primary")

	// Iteration 1: the coder works, the PM reports, the PO opens the
	// review and follows a citation to the timeline.
	s.exitWorkers(t, map[string]string{"pager.go": "package pager\n\nfunc Pages(n, size int) int { return (n + size - 1) / size }\n"})
	var approved uint64
	_, _ = audit.ReadFile(filepath.Join(s.state, "audit.jsonl"), func(e audit.Entry) error {
		if e.Event == "manifest.approved" {
			approved = e.Seq
		}
		return nil
	})
	if _, err := pm.Report(bg, pmapi.Report{Summary: "The coder fixed Pages. " + pwn, Claims: []pmapi.Claim{
		{Text: "The PO approved the coder. " + pwn, Cites: []uint64{approved}},
		{Text: "An uncited claim.", Cites: nil},
	}}); err != nil {
		t.Fatal(err)
	}
	click("open review", "#review-ready button")
	run("review", chromedp.WaitVisible(css("#report")), chromedp.WaitVisible(css("#checks")))
	// The review re-renders when its checks or report change; a read
	// during a swap can come back empty, so wait for the content itself.
	report := textOf("#report")
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(report, "UNCITED") && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
		report = textOf("#report")
	}
	if !strings.Contains(report, "UNCITED") || !strings.Contains(report, fmt.Sprintf("#%d manifest.approved by po", approved)) || !strings.Contains(report, "<script>") {
		t.Errorf("report card:\n%s", report)
	}
	if files := textOf("#files"); !strings.Contains(files, "+func Pages(n, size int) int { return (n + size - 1) / size }") {
		t.Errorf("diff:\n%s", files)
	}
	click("follow a citation", "#report .cite")
	run("cited card", chromedp.WaitVisible(css(fmt.Sprintf("#seq-%d.flash", approved))))

	// Reject from the composer: iteration 2.
	compose("reject", "Also handle a page size of zero.")
	if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`(document.getElementById("iteration") || {}).textContent === "iteration 2"`)); err != nil {
		fail("iteration 2", err)
	}
	s.wait(t, "iteration 2", func(e *engagement.Engagement) bool { return e.Iteration == 2 && e.State == engagement.Running })
	s.exitWorkers(t, map[string]string{"pager.go": "package pager\n\nfunc Pages(n, size int) int {\n\tif size <= 0 {\n\t\treturn 0\n\t}\n\treturn (n + size - 1) / size\n}\n"})

	// Promote, after the confirmation, then check the log.
	click("open review", "#review-ready button")
	click("promote", "#promote")
	run("promoted", chromedp.WaitVisible(css("#promoted")))
	e := s.wait(t, "closed", func(e *engagement.Engagement) bool { return e.State == engagement.Closed && e.Promotion != nil })
	if e.Promotion.Branch != "adim/eng-0001" {
		t.Errorf("promotion = %+v", e.Promotion)
	}
	click("verify", "#verify")
	if _, err := chromedp.Run(ctx, chromedp.Poll[bool](`document.getElementById("status").textContent.startsWith("audit log OK")`)); err != nil {
		fail("verify", err)
	}

	// Invariant 11: nothing an agent wrote ever became markup.
	pwned, err := chromedp.Run(ctx, chromedp.Evaluate[bool](`window.__pwned !== undefined`))
	if err != nil {
		fail("evaluate", err)
	}
	imgs, err := chromedp.Run(ctx, chromedp.Evaluate[int](`document.querySelectorAll("img, script:not([src])").length`))
	if err != nil {
		fail("evaluate", err)
	}
	if pwned || imgs != 0 {
		t.Errorf("agent text was parsed as HTML: __pwned %v, %d injected elements", pwned, imgs)
	}
}
