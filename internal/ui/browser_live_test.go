//go:build browser

package ui

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// TestBrowserScriptedDemo is M10's done-when on the real stack: the M7
// scripted demo (toy-fix) clicked through the GUI, from the idea to the
// promotion. It needs a fresh stack in scripted mode and `adim ui`
// running; `make demo-ui-check` sets ADIM_UI_URL to the link it prints.
func TestBrowserScriptedDemo(t *testing.T) {
	link := os.Getenv("ADIM_UI_URL")
	if link == "" {
		t.Skip("set ADIM_UI_URL to the link adim ui printed (see make demo-ui-check)")
	}
	actx, cancelA := chromedp.NewExecAllocator(context.Background(), chromeOptions()...)
	defer cancelA()
	ctx, cancel := chromedp.NewContext(actx)
	defer cancel()
	ctx, cancelT := context.WithTimeout(ctx, 15*time.Minute)
	defer cancelT()
	if err := chromedp.Do(ctx); err != nil {
		t.Fatalf("start Chrome: %v", err)
	}
	dialogs := chromedp.Events(ctx, page.JavascriptDialogOpening)
	go func() {
		for _, err := range dialogs {
			if err != nil {
				return
			}
			_, _ = chromedp.Call(ctx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true})
		}
	}()
	css := func(s string) chromedp.CSS { return chromedp.CSS(s) }
	step := func(what string, d time.Duration, steps ...chromedp.Action[chromedp.Void]) {
		t.Helper()
		sctx, c := context.WithTimeout(ctx, d)
		defer c()
		if err := chromedp.Do(sctx, steps...); err != nil {
			html, _ := chromedp.Run(ctx, chromedp.OuterHTML(css("#view")))
			t.Fatalf("%s: %v\n%s", what, err, html)
		}
	}
	waitJS := func(what, expr string, d time.Duration) {
		t.Helper()
		sctx, c := context.WithTimeout(ctx, d)
		defer c()
		if _, err := chromedp.Run(sctx, chromedp.Poll[bool](expr)); err != nil {
			html, _ := chromedp.Run(ctx, chromedp.OuterHTML(css("#view")))
			t.Fatalf("%s: %v\n%s", what, err, html)
		}
	}
	click := func(what, sel string, d time.Duration) {
		t.Helper()
		var err error
		for range 5 {
			sctx, c := context.WithTimeout(ctx, d)
			err = chromedp.Do(sctx, chromedp.WaitVisible(css(sel)), chromedp.Click(css(sel)))
			c()
			if !stale(err) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	compose := func(what, msg string) {
		t.Helper()
		step(what, 30*time.Second, chromedp.WaitVisible(css("#composer-text")),
			chromedp.SetValue(css("#composer-text"), msg), chromedp.Click(css("#composer-send")))
	}
	text := func(sel string) string {
		t.Helper()
		var s string
		var err error
		for range 5 {
			if s, err = chromedp.Run(ctx, chromedp.Text(css(sel))); !stale(err) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("read %s: %v", sel, err)
		}
		return s
	}
	review := func(iteration string) {
		t.Helper()
		waitJS("iteration "+iteration, `(document.getElementById("iteration") || {}).textContent === "iteration `+iteration+`"`, 5*time.Minute)
		click("open review", "#review-ready button", 5*time.Minute)
		waitJS("the PM's report", `document.getElementById("report") !== null`, 3*time.Minute)
		t.Logf("iteration %s checks:\n%s\nreport:\n%s", iteration, text("#checks"), text("#report"))
	}

	step("open", time.Minute, chromedp.Navigate(link))
	click("new", "#new", time.Minute)
	step("pick the repo", time.Minute, chromedp.WaitVisible(css("#repo")), chromedp.SetValue(css("#repo"), "toy-repo"))
	compose("the idea", "Users lose the last page of results.")
	click("start the PM", "#start-pm button", time.Minute)
	click("approve the PM's proposal", "#proposal button.primary", 3*time.Minute)

	review("1")
	if checks := text("#checks"); !strings.Contains(checks, "FAIL secrets") {
		t.Errorf("the planted secret was not flagged:\n%s", checks)
	}
	if denials := text("#denials"); !strings.Contains(denials, "/baseline/pager/pager.go") {
		t.Errorf("the write to the baseline is not listed:\n%s", denials)
	}
	if report := text("#report"); strings.Contains(report, "UNCITED") || strings.Contains(report, "UNRESOLVED") {
		t.Errorf("the PM's report has flagged claims:\n%s", report)
	}
	compose("reject", "Remove the hard-coded API key from pager/config.go.")

	review("2")
	click("promote", "#promote", time.Minute)
	step("promoted", time.Minute, chromedp.WaitVisible(css("#promoted")))
	t.Logf("promoted: %s", text("#promoted"))
}
