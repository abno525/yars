package web

import (
	"regexp"
	"strings"
	"testing"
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
	if strings.Contains(res, "errslot") || !strings.Contains(between(res, `<div class="panelhead">`, "</div>"), `<span class="pstate error" title=""></span>`) {
		t.Errorf("the result:\n%s", res)
	}
	wantAll(t, "style.css", stylesheet(t), ".retestgrid:not(:has(> .orig > details[open])) { align-items: stretch; }", ".resultp .panelhead .pstate { flex: 1; width: auto; }")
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
	// a preview opened from far down a long list starts in sight
	js := setup(t).do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", js, "function yarsScanInSight(open) {", "open.style.marginTop = ")
}
