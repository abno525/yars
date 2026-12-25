package web

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
)

// A <summary> is one control: a button or a link inside it is reached by some
// readers only as part of it, and browsers warn.
func TestGrowsNoControlInASummary(t *testing.T) {
	files, err := templateFS.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range files {
		src, err := templateFS.ReadFile("templates/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?s)<summary.*?</summary>`).FindAllString(string(src), -1) {
			n++
			if c := regexp.MustCompile(`<(a|button|input|select|textarea)[ >]`).FindString(m); c != "" {
				t.Errorf("%s: %s in %s", f.Name(), c, m)
			}
		}
	}
	if n < 5 {
		t.Fatalf("%d summaries seen", n)
	}
}

// The closed Original shows its rating beside the result's buttons, and a
// refused result is said in the panel's head: no empty line above the buttons.
func TestGrowsRetestHasNoEmptyRoom(t *testing.T) {
	e := setup(t)
	e.override(t, "medium", "lab host")
	e.retestOfTest(t, "rt")
	b := e.do(t, "alice", "GET", "/e/rt/f/"+fdir, nil, nil).Body.String()
	orig := between(b, `<section class="panel compact orig">`, "</section>")
	if s := between(orig, "<summary>", "</summary>"); !strings.Contains(s, `<div class="origrate"><span class="tag sev-medium">medium</span>`) {
		t.Errorf("the closed Original:\n%s", orig)
	}
	res := between(b, `<section class="panel resultp`, "</section>")
	if head := between(res, `<div class="panelhead">`, "</div>"); strings.Contains(res, "errslot") || !strings.Contains(head, `<span class="req">Needs result</span>`) || strings.Contains(head, "pstate") {
		t.Errorf("the result:\n%s", res)
	}
	// the message has the whole rest of the head, on two lines in a narrow
	// window: its end says what to do
	if err := e.srv.Store.SetRetestResult("rt", fdir, "fixed", wDora); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "alice", "POST", "/e/rt/f/"+fdir+"/retest", url.Values{"result": {"not_fixed"}, "was": {""}}, nil)
	const why = "the result changed since you opened the page; choose again"
	if head := between(between(rec.Body.String(), `<section class="panel resultp`, "</section>"), `<div class="panelhead">`, "</div>"); rec.Code != http.StatusConflict || !strings.Contains(head, `<span class="pstate error" title="`+why+`">`+why+`</span>`) || strings.Contains(head, `class="req"`) {
		t.Errorf("a refused result: %d\n%s", rec.Code, head)
	}
	css := styleSheet(t)
	css.want(t, ".retestgrid:not(:has(> .orig > details[open]))", "align-items: stretch")
	css.want(t, ".resultp .panelhead .pstate", "white-space: normal", "-webkit-line-clamp: 2")
}

// The report preview numbers each chapter as the contents do. A counter would
// start again on every page: the paper is a container, which keeps counters in.
func TestPreviewChapterNumbers(t *testing.T) {
	css := styleSheet(t)
	chapters := export.Input{Coverage: store.Coverage{Tests: []store.CoverageRow{{Test: "WSTG-INFO-01", State: store.CoverageTested}}}}.Chapters()
	if len(chapters) != 4 {
		t.Errorf("%d chapters", len(chapters))
	}
	for _, c := range chapters {
		css.want(t, ".rp-body #"+c.Anchor+"::before", fmt.Sprintf(`content: "%d\2002·\2002"`, c.Number))
	}
	if n := append(css.selectorsWith("rp-chapter"), css.uses("rp-chapter")...); len(n) > 0 {
		t.Errorf("the chapters are counted: %q", n)
	}
}

// The Checks strip, Possible duplicates, the merge targets and the Scans page
// grow with what they show: only the page scrolls.
func TestGrowsWithThePage(t *testing.T) {
	css := styleSheet(t)
	fixed := append([]string{"scrollbar-gutter"}, fixedHeight...)
	// New finding's template list and preview, and the rule test's hits
	for _, sel := range []string{".pvbody", ".benchout"} {
		css.lacks(t, sel, fixed...)
	}
	for _, sel := range []string{".panel.checks", ".newf .dups .dscroll"} {
		css.lacks(t, sel, fixed...)
	}
	// these have no rule: one that comes back does not fix a height
	for _, sel := range []string{".panel.checks.empty", ".panel.checks.strip > .checkbody", ".checks .checkbody", ".side .dups .dscroll", ".mscroll", ".tplscroll", ".tpllist"} {
		css.never(t, sel, fixed...)
	}
	// Scans shares the team board's frame, which fits the window: here each
	// part of it is as high as its content
	css.want(t, ".tboard.scboard", "height: auto", "align-items: start")
	css.want(t, ".scboard .tbscroll", "overflow: visible")
	css.want(t, ".scboard .tbmsgs", "overflow: visible")
	css.want(t, ".scboard .tbthread", "height: auto")
	css.want(t, ".scboard .tbtable th", "position: static")
	css.want(t, ".tpltable input[type=radio]", "vertical-align: middle") // on the text's line, as the tick boxes
	// the merge page: a severity tag keeps its room to the panel's edge, a CVSS
	// vector breaks instead of widening the page
	css.want(t, ".mtable th.c-tag:last-child", "width: 160px")
	css.want(t, ".newside table.kv td", "overflow-wrap: anywhere")
	// a preview opened from far down a long list starts in sight. The place is
	// kept on the root: htmx takes a style off a swapped element with an id
	// (#scans, #scan-open) when it settles
	css.want(t, ".scboard .tbthread", "margin-top: var(--scan-top, 0)")
	js := setup(t).do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	fn := between(js, "function yarsScanInSight(", "\n}")
	if !strings.Contains(fn, "document.documentElement.style") || !strings.Contains(fn, "setProperty('--scan-top', ") || strings.Contains(fn, "open.style") {
		t.Errorf("app.js: the preview's place:\n%s", fn)
	}
}
