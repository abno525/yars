package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// Two CVSS 4.0 vectors, of another rating each. The server of the tests scores
// in 3.1.
const (
	vec40a = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	vec40b = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
)

const (
	pasteOther = "CVSS 3.1 vector expected"
	versionNow = "CVSS version changed to 3.1"
)

// has40 gives the test finding a 4.0 vector, as a push of before would have.
func has40(t *testing.T) *env {
	t.Helper()
	e := setup(t)
	e.pushMeta(t, "severity", cvss.Derive(vec40a, ""))
	e.pushMeta(t, "cvss", vec40a)
	return e
}

// scoreOf is a complete vector's score as the pages write it.
func scoreOf(t *testing.T, vector string) string {
	t.Helper()
	v, err := cvss.Parse(vector)
	if err != nil {
		t.Fatal(err)
	}
	sc, _ := cvss.Score(v)
	return cvss.FormatScore(sc)
}

// notRating is a severity that is not the vector's rating.
func notRating(vector string) string {
	return config.RatingSeverities[(slices.Index(config.RatingSeverities, cvss.Derive(vector, ""))+1)%len(config.RatingSeverities)]
}

// wantVersion checks the version, the vector and the metrics a calculator shows.
func wantVersion(t *testing.T, what, b, version, vector string) {
	t.Helper()
	metrics := 0
	for _, m := range cvss.MetricsOf(version) {
		if strings.Contains(b, `<span class="mcode">`+m.Key+`</span></span>`) {
			metrics++
		}
	}
	title := "<h2>CVSS " + version + "</h2>"
	if hasSwitch(b) {
		title = `id="cvss-v` + version[:1] + `" aria-pressed="true"`
	}
	if form := editorForm(b); form.Get("version") != version || len(form["version"]) != 1 || !strings.Contains(b, title) ||
		!strings.Contains(b, `<code class="vector" title="`+vector+`">`) || metrics != len(cvss.MetricsOf(version)) ||
		strings.Count(b, `<div class="mrow">`) != metrics+1 || !strings.Contains(b, `placeholder="CVSS:`+version+`/`) {
		t.Fatalf("%s: version %q, %d metrics, want %s with %q:\n%s", what, form["version"], metrics, version, vector, b)
	}
}

// A vector from before YARS read CVSS 4.0 has its score now, and the severity
// beside it counts until somebody saves the calculator.
func TestForeignVectorKeepsSeverity(t *testing.T) {
	e := setup(t)
	sev := notRating(vec40a)
	rating, score := cvss.Derive(vec40a, ""), scoreOf(t, vec40a)
	e.pushMeta(t, "severity", sev)
	e.pushMeta(t, "cvss", vec40a)
	file, before := e.meta(t), e.commits(t)
	pill := `<span class="tag sev-` + sev + `">` + sev + `</span><span class="tag score">` + score + `</span>`
	if b := e.do(t, "alice", "GET", fshort, nil, nil).Body.String(); !strings.Contains(b, `<span id="sevpill" class="sevpill">`+pill) {
		t.Errorf("the head:\n%s", between(b, `id="sevpill"`, `class="muted by"`))
	}
	if b := e.do(t, "alice", "GET", "/e/acme", nil, nil).Body.String(); !strings.Contains(b, "sev-"+sev) || !strings.Contains(b, score) {
		t.Errorf("the list has no %s or no %s", sev, score)
	}
	if e.meta(t) != file || e.commits(t) != before {
		t.Fatalf("reading wrote:\n%s", e.meta(t))
	}

	form := e.opened(t, "alice", "/cvss/edit")
	if form.Get("severity") != rating {
		t.Fatalf("the calculator shows %q, not the rating", form.Get("severity"))
	}
	if rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", form}), hxReq); rec.Code != 200 || e.commits(t) != before || e.meta(t) != file {
		t.Fatalf("Save all of an untouched calculator: %d, %d commits", rec.Code, e.commits(t)-before)
	}

	// a colleague's override made since stays
	other := notRating(vec40a)
	e.setSeverity(t, wBob, other, "bob: lab host")
	e.saved(t, "over bob's override", form, "")
	e.wantSeverity(t, "bob's override", other, "bob: lab host")

	e.pushMeta(t, "severity_reason", nil)
	n := e.commits(t)
	if rec := e.saveCVSS(t, "alice", e.opened(t, "alice", "/cvss/edit")); rec.Code != 200 || e.commits(t) != n+1 {
		t.Fatalf("an unchanged Save: %d, %d commits", rec.Code, e.commits(t)-n)
	}
	e.wantSeverity(t, "after the Save", rating, "")
	if !strings.Contains(e.meta(t), "\ncvss: "+vec40a+"\n") {
		t.Fatalf("the vector's line:\n%s", e.meta(t))
	}
}

// The panel of a 4.0 vector has its version, score and eleven metrics. The
// team's usual values are of 3.1, so none of them is off the standard.
func TestPanel40(t *testing.T) {
	e := has40(t)
	b := e.do(t, "alice", "GET", fshort+"/cvss", nil, nil).Body.String()
	wantAll(t, "the panel", b, `<h2 id="s-cvss">CVSS 4.0 <code class="vector" title="`+vec40a+`">`, `<div class="mgrid flush v4">`, `title="Subsequent System Availability">SA<`)
	if n := strings.Count(b, `<div class="mcell">`); n != 11 || strings.Contains(b, "nsval") || strings.Contains(b, "reasons-view") {
		t.Errorf("%d cells, or one off the standard:\n%s", n, b)
	}
	if page := e.do(t, "alice", "GET", fshort, nil, nil).Body.String(); !strings.Contains(page, `<span class="tag score">`+scoreOf(t, vec40a)+`</span>`) {
		t.Error("the head has no score")
	}
	e.rated(t)
	if b := e.do(t, "alice", "GET", fshort+"/cvss", nil, nil).Body.String(); !strings.Contains(b, `<h2 id="s-cvss">CVSS 3.1 `) || !strings.Contains(b, `<div class="mgrid flush">`) {
		t.Errorf("the panel of a 3.1 vector:\n%s", b)
	}
	wantAll(t, "style.css", stylesheet(t), "\n.mgrid.v4 { grid-template-columns: repeat(6, minmax(0, 1fr)); }", "\n.mgrid.v4 > :nth-child(6) { grid-column: 1; }")
}

// The calculator of a 4.0 vector stays one: a pick, Save and its reasons.
func TestCalculator40(t *testing.T) {
	e := has40(t)
	b := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	wantVersion(t, "opened", b, "4.0", vec40a)
	if strings.Contains(b, `class="std"`) || strings.Contains(b, "Not std") {
		t.Errorf("a usual value of 3.1 is shown:\n%s", b)
	}
	wantAll(t, "the metrics", b, `<span class="mname" title="Vulnerable System Confidentiality">Confidentiality<span class="mcode">VC</span></span>`)
	// each impact is there twice: a heading says of which system
	for _, g := range []struct{ system, before, first string }{{"Vulnerable System", "UI", "VC"}, {"Subsequent System", "VA", "SC"}} {
		head := `<h3 class="subhead mgroup">` + g.system + `</h3>`
		at := strings.Index(b, head)
		if strings.Count(b, head) != 1 || at < strings.Index(b, `id="cvss-`+g.before+`-N"`) || at > strings.Index(b, `id="cvss-`+g.first+`-N"`) {
			t.Errorf("%s is not headed once, right before %s", g.system, g.first)
		}
	}
	css := stylesheet(t)
	wantAll(t, "style.css", css, "\n.cvsstd th.c-metric { width: 304px; }")
	if strings.Index(css, "\n.cvsstd th.c-metric {") < strings.Index(css, "\n.table th.c-metric {") {
		t.Error("the general width of a metric's column comes later and wins")
	}

	b = e.calc(t, with(editorForm(b), "SI", "L", "allreasons", "1"))
	want := strings.Replace(vec40a, "SI:N", "SI:L", 1)
	wantVersion(t, "a pick", b, "4.0", want)
	wantAll(t, "the reasons", b, `<span class="rname">Subsequent System Integrity</span>`)
	form := with(editorForm(b), "reason_SI", "reaches the backup")

	gone := with(form)
	gone.Del("AT")
	e.refused(t, "a metric missing", gone, http.StatusBadRequest, "All 11 base metrics required")
	e.saved(t, "a 4.0 vector", form, "set CVSS "+scoreOf(t, want))
	if m := e.meta(t); !strings.Contains(m, "\ncvss: "+want+"\n") || !strings.Contains(m, "SI: reaches the backup") {
		t.Fatalf("saved:\n%s", m)
	}
}

// Without its 4.0 vector the finding is one like the others: the next one is
// of the team's version.
func TestClearThen31(t *testing.T) {
	e := has40(t)
	e.saved(t, "a clear", with(e.opened(t, "alice", "/cvss/edit"), "action", "clear"), "clear CVSS")
	b := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	wantVersion(t, "after the clear", b, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U")
}

// A 4.0 calculator of a finding that has a 3.1 vector now comes back in 3.1
// with what means the same there, and writes nothing.
func TestCalculatorVersionGone(t *testing.T) {
	e := has40(t)
	form := with(editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "allreasons", "1", "AC", "H"))), "reason_VC", "reads every table")
	untouched := e.opened(t, "alice", "/cvss/edit")
	st := e.srv.Store
	if err := st.UpdateCVSS("acme", fdir, "", nil, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCVSS("acme", fdir, strings.Replace(vec98, "S:U", "S:C", 1), map[string]string{"C": "bob: customers", "I": "bob: orders"}, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	b := e.refused(t, "the version is gone", form, http.StatusConflict, versionNow)
	// Scope is not in 4.0: the stored vector's
	wantVersion(t, "drawn again", b, "3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H")
	now := editorForm(b)
	if now.Get("reason_C") != "reads every table" || now.Has("reason_VC") {
		t.Fatalf("her words: %v", now)
	}
	if !strings.Contains(cvssFormTag(t, b), "data-unsaved") {
		t.Fatal("it is not unsaved")
	}
	// her bases are of before bob's vector
	b = e.refused(t, "over bob's vector", now, http.StatusConflict, conflictText)
	if got := editorForm(b).Get("reason_C"); got != "reads every table" {
		t.Fatalf("her words the second time: %q", got)
	}

	// a clear says nothing of a version
	if b := e.do(t, "alice", "POST", fshort+"/cvss", with(untouched, "action", "clear"), hxReq).Body.String(); strings.Contains(b, versionNow) {
		t.Fatalf("a clear:\n%s", b)
	}
}

// Without a vector to fill it, a metric that means nothing in the other
// version stays unpicked.
func TestCalculatorVersionGoneWithoutVector(t *testing.T) {
	e := has40(t)
	form := with(e.opened(t, "alice", "/cvss/edit"), "UI", "P", "AC", "H")
	if err := e.srv.Store.UpdateCVSS("acme", fdir, "", nil, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	b := e.refused(t, "no vector", form, http.StatusConflict, versionNow)
	now := editorForm(b)
	if now.Has("UI") || now.Has("S") || now.Get("AC") != "H" || now.Get("C") != "H" {
		t.Fatalf("picked: %v", now)
	}
	e.refused(t, "two unpicked", now, http.StatusBadRequest, "All 8 base metrics required")
}

// A paste is of the team's version, or of the vector's the finding has.
func TestPasteOtherVersion(t *testing.T) {
	e := setup(t)
	form := with(e.opened(t, "alice", "/cvss/edit"), "paste", vec40a)
	if b := e.calc(t, form); !strings.Contains(b, `<p class="error">`+pasteOther+`</p>`) || editorForm(b).Get("version") != "3.1" {
		t.Fatalf("Apply:\n%s", b)
	}
	e.refused(t, "Save", form, http.StatusBadRequest, pasteOther)

	e = has40(t)
	form = with(e.opened(t, "alice", "/cvss/edit"), "paste", vec98)
	wantVersion(t, "a 3.1 paste", e.calc(t, form), "3.1", vec98)
	// saved without Apply, with a reason typed before
	form = with(editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "allreasons", "1"))), "reason_VC", "reads every table", "reason_SC", "no other system", "paste", vec98)
	e.saved(t, "a 3.1 paste", form, "set CVSS 9.8")
	if m := e.meta(t); !strings.Contains(m, "\ncvss: "+vec98+"\n") || !strings.Contains(m, "C: reads every table") || strings.Contains(m, "no other system") || strings.Contains(m, "VC:") {
		t.Fatalf("saved:\n%s", m)
	}
	e.refused(t, "back to 4.0", with(e.opened(t, "alice", "/cvss/edit"), "paste", vec40a), http.StatusBadRequest, pasteOther)
}

// A stored reason stays with its own metric: a paste of the other version
// takes only words typed since along.
func TestPasteLeavesStoredReason(t *testing.T) {
	e := has40(t)
	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec40a, map[string]string{"VC": "the stored words"}, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	b := e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "paste", vec98))
	if strings.Contains(b, "the stored words") {
		t.Fatalf("under the metric of another version:\n%s", reasonBoxes(b))
	}
}

// A stored reason is told from a typed one also when the vector it was read
// with is gone from the file, and whatever line ends it is stored with: a text
// box sends CRLF.
func TestStoredReasonNotTyped(t *testing.T) {
	for _, stored := range []string{"the stored words", "line one\nline two", "line one\nline two\n", "line one\r\nline two"} {
		e := has40(t)
		e.pushMeta(t, "cvss_reasons", map[string]string{"VC": stored})
		form := editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "AC", "H", "allreasons", "1")))
		box := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(form.Get("reason_VC")), "\r\n", "\n"), "\n", "\r\n")
		if box == "" {
			t.Fatalf("%q: not in its box: %v", stored, form)
		}
		form = with(form, "reason_VC", box, "reason_VI", "writes every\r\ntable")

		now := editorForm(e.calc(t, with(form, "paste", vec98)))
		if now.Get("reason_C") != "" || now.Get("reason_I") == "" {
			t.Errorf("%q, a paste: C %q, I %q", stored, now.Get("reason_C"), now.Get("reason_I"))
		}
		if err := e.srv.Store.UpdateCVSS("acme", fdir, "", nil, "", e.authorOf(wBob)); err != nil {
			t.Fatal(err)
		}
		now = editorForm(e.refused(t, "the vector is gone", form, http.StatusConflict, versionNow))
		if now.Get("reason_C") != "" || now.Get("reason_I") == "" {
			t.Errorf("%q, cleared: C %q, I %q", stored, now.Get("reason_C"), now.Get("reason_I"))
		}
	}
}

// The calculator of a page from before the version was sent is a 3.1 one, and
// its mark of what it opened with still counts.
func TestFormWithoutVersion(t *testing.T) {
	e := setup(t)
	for _, version := range []string{"", "9.9"} {
		form := vecForm(map[string]string{"reason_AC": "race condition"})
		if version != "" {
			form.Set("version", version)
		}
		if rec := e.do(t, "alice", "POST", fshort+"/cvss", form, hxReq); rec.Code != 200 || !strings.Contains(e.meta(t), "\ncvss: CVSS:3.1/AV:N/AC:H/") {
			t.Fatalf("version %q: %d\n%s", version, rec.Code, e.meta(t))
		}
		if err := e.srv.Store.UpdateCVSS("acme", fdir, "", nil, "", e.authorOf(wAlice)); err != nil {
			t.Fatal(err)
		}
	}
	// opened as 1.0 made it: the vector, then each reason after its metric
	e.rated(t)
	form := e.opened(t, "alice", "/cvss/edit")
	form.Del("version")
	was := store.RowHash(vec98 + "\x00C\x00reads every table\x00I\x00writes every table\x00A\x00drops the database")
	if form.Get("opened") != was {
		t.Fatalf("opened %q, 1.0 made %q", form.Get("opened"), was)
	}
	// also when the vector is another one since
	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec81, nil, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	before := e.commits(t)
	if rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", form}), hxReq); rec.Code != 200 || e.commits(t) != before {
		t.Fatalf("an untouched one: %d, %d commits", rec.Code, e.commits(t)-before)
	}
}

// The browser's draft has the version, so Restore draws the same metrics.
func TestDraftKeepsVersion(t *testing.T) {
	e := has40(t)
	b := e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "SA", "H"))
	draft := draftOf(t, b, fshort+"/cvss")
	if draft.Get("version") != "4.0" {
		t.Fatalf("the draft's fields: %v", draft)
	}
	for _, m := range cvss.MetricsOf("4.0") { // the script takes the picked buttons too
		draft.Set(m.Key, editorForm(b).Get(m.Key))
	}
	wantVersion(t, "restored", e.calc(t, draft), "4.0", strings.Replace(vec40a, "SA:N", "SA:H", 1))
}

// Save all writes nothing for a calculator of a version that is gone: it
// closes when nobody touched it, and comes back when somebody did.
func TestSaveAllOtherVersion(t *testing.T) {
	e := has40(t)
	form := e.opened(t, "alice", "/cvss/edit")
	if err := e.srv.Store.UpdateCVSS("acme", fdir, "", nil, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	// not what the 4.0 vector would be in 3.1
	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec81, nil, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	before := e.commits(t)
	for _, c := range []struct {
		what   string
		form   url.Values
		status int
		editor bool
	}{
		{"untouched", form, 200, false},
		{"changed", with(form, "PR", "L"), http.StatusConflict, true},
	} {
		rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", c.form}), hxReq)
		b := rec.Body.String()
		if rec.Code != c.status || e.commits(t) != before || strings.Contains(b, `class="panel editing cvss"`) != c.editor || strings.Contains(b, versionNow) != c.editor {
			t.Errorf("%s: %d, %d commits\n%s", c.what, rec.Code, e.commits(t)-before, b)
		}
	}
}

// A template's calculator goes by its vector's version too.
func TestTemplatePanelVersion(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	b := e.do(t, "alice", "GET", "/templates/hsts/cvss/edit", nil, hxReq).Body.String()
	if editorForm(b).Get("version") != "3.1" {
		t.Fatalf("without a vector:\n%s", b)
	}
	form := with(editorForm(b), "paste", vec40a)
	if rec := e.do(t, "alice", "POST", "/templates/hsts/cvss", form, hxReq); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), pasteOther) {
		t.Fatalf("a 4.0 paste: %d\n%s", rec.Code, rec.Body.String())
	}

	// one that has a 4.0 vector stays with it
	err := e.srv.Store.SaveTemplate("hsts", e.authorOf(wDora), func(cur *finding.Finding) (*finding.Finding, error) {
		return cur, cur.SetMeta("cvss", vec40a)
	})
	if err != nil {
		t.Fatal(err)
	}
	b = e.do(t, "alice", "GET", "/templates/hsts/cvss", nil, nil).Body.String()
	wantAll(t, "the panel", b, `<h2 id="s-cvss">CVSS 4.0 <code class="vector" title="`+vec40a+`">`, `<div class="mgrid flush v4">`)
	b = e.do(t, "alice", "GET", "/templates/hsts/cvss/edit", nil, hxReq).Body.String()
	form = editorForm(b)
	if form.Get("version") != "4.0" || strings.Count(b, `<div class="mrow">`) != 11 || !strings.Contains(b, `id="cvss-v4" aria-pressed="true"`) {
		t.Fatalf("the calculator:\n%s", b)
	}
	if rec := e.do(t, "alice", "POST", "/templates/hsts/cvss", with(form, "SI", "L"), hxReq); rec.Code != 200 {
		t.Fatalf("Save: %d\n%s", rec.Code, rec.Body.String())
	}
	tp, err := e.srv.Store.Template("hsts")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(vec40a, "SI:N", "SI:L", 1); tp.F.Meta.CVSS != want || tp.F.Meta.Severity != cvss.Derive(want, "") {
		t.Fatalf("saved %s, %s", tp.F.Meta.CVSS, tp.F.Meta.Severity)
	}
}
