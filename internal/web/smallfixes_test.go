package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// A refused Save of Retention keeps the four numbers as they were typed.
func TestSmallRetentionKeepsWhatWasTyped(t *testing.T) {
	e := setup(t)
	rec := e.do(t, "dora", "POST", "/admin/system/retention", retentionForm("365", "4000", "7", "90"), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("%d", rec.Code)
	}
	wantAll(t, "the refused panel", between(rec.Body.String(), `id="retention"`, "</form>"),
		`name="audit_days" min="0" max="3650" value="365"`, `name="check_run_days" min="0" max="3650" value="4000" autofocus`,
		`name="session_days" min="0" max="3650" value="7"`, `name="archive_days" min="0" max="3650" value="90"`)
	if b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(); !strings.Contains(b, `name="audit_days" min="0" max="3650" value="0"`) {
		t.Error("the page shows a refused number as saved")
	}
}

// An editor's empty row is not one more: the badge counts the filled ones.
func TestSmallBadgeCountsFilledRows(t *testing.T) {
	e := setup(t)
	badge := func(what, b, want string) {
		t.Helper()
		if !strings.Contains(between(b, `<div class="panelname">`, "</div>"), want) {
			t.Errorf("%s: %s", what, between(b, `<div class="panelname">`, "</div>"))
		}
	}
	for _, p := range []string{"refs", "assets"} {
		badge(p+", none", e.do(t, "alice", "GET", fpath+"/"+p+"/edit", nil, hxReq).Body.String(), `<span class="badge0">0</span>`)
	}
	for _, p := range []string{contactsPath, testAccountsPath, targetsIn} {
		badge(p+", none", e.do(t, "alice", "GET", p+"/edit", nil, hxReq).Body.String(), `<span class="badge0">0</span>`)
	}
	badge("one and an empty row", e.do(t, "alice", "POST", fpath+"/refs", url.Values{"n": {"1"}, "ref_0": {"CWE-89"}, "op": {"add"}}, hxReq).Body.String(), `<span class="badge">1</span>`)
	badge("a text that is no ID", e.do(t, "alice", "POST", fpath+"/refs", url.Values{"n": {"2"}, "ref_0": {"CWE-89"}, "ref_1": {"x"}, "op": {"draw"}}, hxReq).Body.String(), `<span class="badge">2</span>`)
}

// The Issue page's Change must be filled, and says so.
func TestSmallIssueChangeIsMarkedRequired(t *testing.T) {
	tplHas(t, "issue.html", `<label class="field"><span>Change <span class="req">Required</span></span><input name="change"`)
}

// A severity that was refused for a lead does not stay on its select.
func TestSmallRefusedLeadSeverityGoesBack(t *testing.T) {
	js := script(t, "app.js")
	wantAll(t, "app.js", jsFunc(t, js, "function yarsSevBack(evt)", "\n}\n"), "f.matches('form.tbsev')")
}

// Widths and places that a column's head, a parameter's name, a guide's
// heading and the Add user form need.
func TestSmallPlacesFit(t *testing.T) {
	css := styleSheet(t)
	// Destinations: the columns beside the name are as wide as their heads and
	// tags with 12 px at each side, so that the name has the rest. Server key is
	// 79 px, Marks reported 117, the tag of a kind 120, Edit 96 before the edge
	css.want(t, ".desttable th", "padding: 0 12px")
	css.want(t, ".desttable td", "padding: 0 12px")
	for col, px := range map[string]float64{"c-key": 79 + 24, "c-mark": 117 + 24, "c-kind": 120 + 24, "c-act": 12 + 96 + 20} {
		if w := css.px(t, ".table.desttable th."+col, "width"); w < px || w > px+8 {
			t.Errorf("Destinations %s has %gpx, its content %gpx", col, w, px)
		}
	}
	// Section on the Test bench: Steps to Reproduce is 123 px, 12 before it and
	// the panel's 20 after it
	if w := css.px(t, ".benchtable th.c-where", "width"); w < 12+123+20 {
		t.Errorf("Section on the Test bench has %gpx", w)
	}
	// a parameter's name stays on one line: 7.8 px a letter
	room := css.firstPx(t, ".prow", "grid-template-columns")
	b := setup(t).do(t, "alice", "GET", "/docs/mcp", nil, nil).Body.String()
	names := regexp.MustCompile(`<span class="pn">([^<]*)</span>`).FindAllStringSubmatch(b, -1)
	if len(names) < 10 {
		t.Fatalf("%d parameters", len(names))
	}
	for _, n := range names {
		if float64(len(n[1]))*7.8 > room {
			t.Errorf("%s is wider than its column (%g px)", n[1], room)
		}
	}
	css.want(t, ".doc h2", "scroll-margin-top: 24px")
	css.want(t, ".doc h3", "scroll-margin-top: 24px")
	at := css.below(t, ".sidegrid.usersgrid", "@media", 1600)
	css.wantIn(t, at, ".usersgrid > .sidecol", "order: -1")
	css.wantIn(t, at, ".usersgrid .vfields", "display: grid")
}
