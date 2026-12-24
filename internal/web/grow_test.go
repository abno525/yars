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

// cssRules are all bodies of the rules with exactly this selector.
func cssRules(css, sel string) string {
	var b strings.Builder
	for _, m := range regexp.MustCompile(`(?m)^\s*`+regexp.QuoteMeta(sel)+` \{([^}]*)\}`).FindAllStringSubmatch(css, -1) {
		b.WriteString(m[1])
	}
	return b.String()
}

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
	css := stylesheet(t)
	wantAll(t, "style.css", css, ".retestgrid:not(:has(> .orig > details[open])) { align-items: stretch; }")
	if r := cssRules(css, ".resultp .panelhead .pstate"); !strings.Contains(r, "white-space: normal;") || !strings.Contains(r, "-webkit-line-clamp: 2;") {
		t.Errorf("a refused result is cut off after one line: %q", r)
	}
}

// The report preview numbers each chapter as the contents do. A counter would
// start again on every page: the paper is a container, which keeps counters in.
func TestPreviewChapterNumbers(t *testing.T) {
	css := stylesheet(t)
	chapters := export.Input{Coverage: store.Coverage{Tests: []store.CoverageRow{{Test: "WSTG-INFO-01", State: store.CoverageTested}}}}.Chapters()
	if len(chapters) != 4 {
		t.Errorf("%d chapters", len(chapters))
	}
	for _, c := range chapters {
		sel, want := ".rp-body #"+c.Anchor+"::before", fmt.Sprintf(`content: "%d\2002·\2002";`, c.Number)
		if r := cssRules(css, sel); !strings.Contains(r, want) {
			t.Errorf("%s lacks %s: %q", sel, want, r)
		}
	}
	if strings.Contains(css, "rp-chapter") {
		t.Error("the chapters are counted")
	}
}

// The Checks strip, Possible duplicates, the merge targets and the Scans page
// grow with what they show: only the page scrolls.
func TestGrowsWithThePage(t *testing.T) {
	css := stylesheet(t)
	for _, sel := range []string{".panel.checks", ".panel.checks.empty", ".panel.checks.strip > .checkbody", ".checks .checkbody",
		".newf .dups .dscroll", ".side .dups .dscroll", ".mscroll"} {
		if r := cssRules(css, sel); regexp.MustCompile(`(^|[ ;])(height|max-height):|overflow|scrollbar-gutter`).MatchString(r) {
			t.Errorf("%s does not grow: %s", sel, r)
		}
	}
	// three duplicates have their place whatever is found
	if r := cssRules(css, ".newf .dups .dscroll"); !strings.Contains(r, "min-height: 200px;") {
		t.Errorf("the duplicates of New finding: %q", r)
	}
	// Scans shares the team board's frame, which fits the window: here each
	// part of it is as high as its content
	for sel, want := range map[string]string{
		".tboard.scboard":             "height: auto; align-items: start;",
		".scboard .tbscroll":          "overflow: visible;",
		".scboard .tbmsgs":            "overflow: visible;",
		".scboard .tbthread":          "height: auto;",
		".scboard .tbtable th":        "position: static;",
		".tpltable input[type=radio]": "vertical-align: middle;", // on the text's line, as the tick boxes
	} {
		if r := cssRules(css, sel); !strings.Contains(r, want) {
			t.Errorf("%s lacks %s: %q", sel, want, r)
		}
	}
	// the merge page: a severity tag keeps its room to the panel's edge, a CVSS
	// vector breaks instead of widening the page
	for sel, want := range map[string]string{
		".mtable th.c-tag:last-child": "width: 152px;",
		".newside table.kv td":        "overflow-wrap: anywhere;",
	} {
		if r := cssRules(css, sel); !strings.Contains(r, want) {
			t.Errorf("%s lacks %s: %q", sel, want, r)
		}
	}
	// a preview opened from far down a long list starts in sight. The place is
	// kept on the root: htmx takes a style off a swapped element with an id
	// (#scans, #scan-open) when it settles
	if r := cssRules(css, ".scboard .tbthread"); !strings.Contains(r, "margin-top: var(--scan-top, 0);") {
		t.Errorf("the preview's place: %q", r)
	}
	js := setup(t).do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	fn := between(js, "function yarsScanInSight(", "\n}")
	if !strings.Contains(fn, "document.documentElement.style") || !strings.Contains(fn, "setProperty('--scan-top', ") || strings.Contains(fn, "open.style") {
		t.Errorf("app.js: the preview's place:\n%s", fn)
	}
}
