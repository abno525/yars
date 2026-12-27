package web

import (
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/gitrepo"
)

// allMetrics are the CVSS 3.1 base metrics in their order.
var allMetrics = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

// reasonBoxes is the editor's Reasoning table, from its head to its end.
func reasonBoxes(b string) string {
	return between(b, `<div class="reasoning flush">`, "</table>")
}

// reasonTag is the opening tag of the reason box of metric k (of version 3.1),
// up to what its state adds. Its name says whose reason it is: the table's row
// says it to the eye alone.
func reasonTag(k string) string {
	ms := cvss.MetricsOf("3.1")
	m := ms[slices.IndexFunc(ms, func(m cvss.Metric) bool { return m.Key == k })]
	return `<textarea name="reason_` + k + `" id="reason-` + k + `" aria-label="Reason for ` + m.Name + `" rows="2"`
}

// The All reasons button of the CVSS editor gives every metric of the
// vector a reason box, in metric order. Only a non-standard value's box is
// required and counted as missing; the others are optional.
func TestCVSSAllReasonsShowsEveryMetric(t *testing.T) {
	e := setup(t)
	usualCIA(e)
	f := vecForm(nil) // AC, C and I are not at the team standard
	f.Set("allreasons", "1")
	b := e.do(t, "alice", "POST", fpath+"/cvss/calc", f, nil).Body.String()
	head := between(b, `<div class="panelhead">`, `<div class="metrics flush">`)
	if !strings.Contains(head, `aria-pressed="true"`) || !strings.Contains(head, `<input type="hidden" name="allreasons" value="1" data-draft>`) {
		t.Fatalf("the button is not on:\n%s", head)
	}
	tbl := reasonBoxes(b)
	at := -1
	for _, k := range allMetrics {
		box := reasonTag(k) + `></textarea>`
		if k == "AC" || k == "C" || k == "I" {
			box = reasonTag(k) + ` aria-invalid="true" placeholder="Required"></textarea>`
		}
		i := strings.Index(tbl, box)
		if i < 0 || i < at {
			t.Fatalf("%s: no box %s in metric order:\n%s", k, box, tbl)
		}
		at = i
	}
	if n := strings.Count(tbl, "<textarea"); n != 8 || !strings.Contains(b, `<span class="pstate error" data-pstate>3 reasons missing</span>`) {
		t.Fatalf("%d boxes, or the missing count is wrong:\n%s", n, between(b, `<div class="reasoning flush">`, "</form>"))
	}
}

// The button sits at the right end of the editor's head, 128 px wide and
// labelled the same in both states. It redraws the editor through the
// calculator, and its state rides in the form: a metric click and Apply of
// a pasted vector keep it.
func TestCVSSAllReasonsSurvivesRedraws(t *testing.T) {
	e := setup(t)
	usualCIA(e)
	const off = `<button type="button" id="cvss-allreasons" class="btn ghost sm w128" aria-pressed="false" hx-post="/e/acme/f/001/cvss/calc" hx-include="closest form" hx-vals='{"allreasons": "1"}' hx-target="#cvss" hx-swap="outerHTML" hx-sync="closest form:replace">All reasons</button>`
	const on = `<button type="button" id="cvss-allreasons" class="btn ghost sm w128" aria-pressed="true" hx-post="/e/acme/f/001/cvss/calc" hx-include="closest form" hx-vals='{"allreasons": ""}' hx-target="#cvss" hx-swap="outerHTML" hx-sync="closest form:replace">All reasons</button>`
	open := e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil).Body.String()
	head := between(open, `<div class="panelhead">`, `<div class="metrics flush">`)
	if !strings.Contains(head, off) || !strings.Contains(head, `<input type="hidden" name="allreasons" value="" data-draft>`) {
		t.Fatalf("the fresh editor's head:\n%s", head)
	}
	if strings.Index(head, off) < strings.Index(head, `class="scorebox"`) {
		t.Fatalf("the button is not after the score:\n%s", head)
	}
	calc := func(f url.Values) string {
		t.Helper()
		rec := e.do(t, "alice", "POST", fpath+"/cvss/calc", f, nil)
		if rec.Code != 200 {
			t.Fatalf("calc %d:\n%s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	all := func(what, b string) {
		t.Helper()
		if !strings.Contains(b, on) || strings.Count(reasonBoxes(b), "<textarea") != 8 {
			t.Fatalf("%s: the button is not on:\n%s", what, between(b, `<div class="panelhead">`, "</form>"))
		}
	}
	// the editor as a browser posts it: its fields as drawn, the radios as
	// picked, allreasons as the hidden field or the press (hx-vals) sets it
	posted := func(b string, radios url.Values, allreasons string) url.Values {
		f := formOf(b)
		for _, k := range allMetrics {
			f.Set(k, radios.Get(k))
		}
		f.Set("allreasons", allreasons)
		return f
	}
	// the press
	radios := vecForm(nil)
	b := calc(posted(open, radios, "1"))
	all("press", b)
	// a metric click sends the hidden field along
	radios.Set("C", "L")
	b = calc(posted(b, radios, "1"))
	all("metric click", b)
	// so does Apply of a pasted vector
	apply := posted(b, radios, "1")
	apply.Set("paste", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	all("apply", calc(apply))
	// pressed again, with the 8 boxes sent as drawn, all empty: the optional
	// boxes go, those of AC, C and I stay
	f := posted(b, radios, "")
	for _, k := range allMetrics {
		if !f.Has("reason_"+k) || f.Get("reason_"+k) != "" {
			t.Fatalf("the %s box is not sent empty: %v", k, f)
		}
	}
	b = calc(f)
	if !strings.Contains(b, off) || strings.Count(reasonBoxes(b), "<textarea") != 3 {
		t.Fatalf("off again:\n%s", between(b, `<div class="panelhead">`, "</form>"))
	}
	for _, k := range []string{"AC", "C", "I"} {
		if !strings.Contains(reasonBoxes(b), `name="reason_`+k+`"`) {
			t.Fatalf("off again, no %s box:\n%s", k, reasonBoxes(b))
		}
	}
}

// Save with All reasons on, as a browser posts it: every metric's box is
// sent, most of them empty. Only the row the user wrote is saved; an empty
// box the user did not touch stores nothing and does not undo a reason
// stored meanwhile.
func TestCVSSSaveAllReasonsOn(t *testing.T) {
	e := setup(t)
	vec := "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec, map[string]string{"AV": "internet facing", "AC": "race", "C": "c", "I": "i"}, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	f := formOf(e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil).Body.String())
	for k, v := range vecForm(map[string]string{"allreasons": "1"}) {
		f[k] = v
	}
	f = formOf(e.do(t, "alice", "POST", fpath+"/cvss/calc", f, nil).Body.String())
	for k, v := range vecForm(map[string]string{"allreasons": "1"}) {
		f[k] = v
	}
	for _, k := range allMetrics {
		if !f.Has("reason_" + k) {
			t.Fatalf("no %s box: %v", k, f)
		}
	}
	// a UI reason is stored meanwhile (MCP); its box here is still empty
	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec, map[string]string{"UI": "no click"}, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	f.Set("reason_PR", "no login")
	if rec := e.do(t, "alice", "POST", fpath+"/cvss", f, nil); rec.Code != 200 {
		t.Fatalf("save %d: %s", rec.Code, between(rec.Body.String(), `<span class="pstate`, "</span>"))
	}
	if got := e.lastCommit(t); got != "alice|F-001: edit CVSS reason PR" {
		t.Fatalf("commit %q", got)
	}
	ref, _ := e.srv.Store.Finding("acme", fdir)
	want := map[string]string{"AV": "internet facing", "AC": "race", "PR": "no login", "UI": "no click", "C": "c", "I": "i"}
	if !maps.Equal(ref.F.Meta.CVSSReasons, want) {
		t.Fatalf("reasons %v", ref.F.Meta.CVSSReasons)
	}
}

// The editor's head is wider with All reasons in it than the panel at a
// common desktop width with the chat shown: only the vector code gives way.
// The title keeps its width, as the score, the rating and the button do.
func TestCVSSEditorHeadClipsOnlyTheVector(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".panel.cvss.editing .panelhead h2", "flex: none")
	css.want(t, ".vector", "font: 500 14px var(--mono)", "color: var(--muted)", "white-space: nowrap", "overflow: hidden", "text-overflow: ellipsis", "min-width: 0")
	css.want(t, ".scorehead", "display: flex", "align-items: center", "gap: 12px", "min-width: 0")
}

// The editor head's score, rating and All reasons button are one size: the
// button's 128 × 32. The rating's empty slot is a tag, so it keeps that size.
func TestCVSSEditorHeadOneSize(t *testing.T) {
	css := styleSheet(t)
	for _, sel := range []string{".scorehead .scorebox", ".scorehead .tag"} {
		css.want(t, sel, "width: 128px", "height: 32px", "min-width: 0")
	}
	e := setup(t)
	b := e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil).Body.String()
	head := between(b, `<div class="scorehead">`, "</div>")
	for _, want := range []string{`<span class="scorebox">`, `<span class="tag `, `class="btn ghost sm w128"`} {
		if !strings.Contains(head, want) {
			t.Fatalf("the head lacks %s:\n%s", want, head)
		}
	}
}

// A reason typed for a metric at its team standard stays in sight with All
// reasons off: its box is drawn, optional, and no hidden field carries it.
// A standard metric without text has no box.
func TestCVSSStandardReasonStaysVisible(t *testing.T) {
	e := setup(t)
	usualCIA(e)
	// an empty PR box is sent (as after All reasons is turned off)
	f := vecForm(map[string]string{"reason_AV": "internet facing"})
	f.Set("reason_PR", "")
	f.Set("allreasons", "")
	b := e.do(t, "alice", "POST", fpath+"/cvss/calc", f, nil).Body.String()
	tbl := reasonBoxes(b)
	if !strings.Contains(tbl, reasonTag("AV")+`>internet facing</textarea>`) || strings.Contains(b, `type="hidden" name="reason_AV"`) {
		t.Fatalf("the typed standard reason is not in sight:\n%s", between(b, `<div class="paste flush">`, "</form>"))
	}
	if strings.Contains(b, `name="reason_PR"`) {
		t.Fatalf("a box for an empty standard metric:\n%s", tbl)
	}
	if strings.Index(tbl, `name="reason_AV"`) > strings.Index(tbl, `name="reason_AC"`) {
		t.Fatalf("the rows are not in metric order:\n%s", tbl)
	}
	// it counts as unsaved: the editor opened with the team standards and
	// no reason
	std := vecForm(map[string]string{"AC": "L", "C": "N", "I": "N"})
	if tag := cvssFormTag(t, e.do(t, "alice", "POST", fpath+"/cvss/calc", std, nil).Body.String()); strings.Contains(tag, "data-unsaved") {
		t.Fatalf("the standards drawn again are unsaved: %s", tag)
	}
	std.Set("reason_AV", "internet facing")
	if tag := cvssFormTag(t, e.do(t, "alice", "POST", fpath+"/cvss/calc", std, nil).Body.String()); !strings.Contains(tag, "data-unsaved") {
		t.Fatalf("a typed standard reason is not unsaved: %s", tag)
	}
}

// A reason stored after the editor opened (another user, an MCP agent)
// fills the box of a metric the user did not write, once a redraw draws it.
// That row is read then: its base is the current one, so Save does not write
// it. The user's own change is no conflict, and a removal meanwhile stays.
func TestCVSSStoredReasonFillsWithItsBase(t *testing.T) {
	const vec = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
	setAV := func(t *testing.T, e *env, r string) {
		t.Helper()
		if err := e.srv.Store.UpdateCVSS("acme", fdir, vec, map[string]string{"AC": "race", "C": "c", "I": "i", "AV": r}, "", e.authorOf(wAlice)); err != nil {
			t.Fatal(err)
		}
	}
	// the editor as a browser posts it after a redraw (the radios as sent)
	calc := func(t *testing.T, e *env, form url.Values) url.Values {
		t.Helper()
		rec := e.do(t, "alice", "POST", fpath+"/cvss/calc", form, nil)
		if rec.Code != 200 {
			t.Fatalf("calc %d", rec.Code)
		}
		next := formOf(rec.Body.String())
		for _, k := range append(allMetrics, "allreasons") {
			next.Set(k, form.Get(k))
		}
		return next
	}
	// opened with no AV reason and All reasons off (no AV box); then the AV
	// reason is stored and All reasons pressed: the box shows it
	pressed := func(t *testing.T, e *env) url.Values {
		t.Helper()
		setAV(t, e, "")
		form := formOf(e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil).Body.String())
		if form.Has("reason_AV") || form.Get("base:AV") == "" {
			t.Fatalf("the editor as opened: %v", form)
		}
		for k, v := range vecForm(nil) {
			form[k] = v
		}
		setAV(t, e, "internet facing")
		form.Set("allreasons", "1")
		form = calc(t, e, form)
		if form.Get("reason_AV") != "internet facing" {
			t.Fatalf("the AV box: %v", form)
		}
		return form
	}
	save := func(t *testing.T, e *env, form url.Values) map[string]string {
		t.Helper()
		if rec := e.do(t, "alice", "POST", fpath+"/cvss", form, nil); rec.Code != 200 {
			t.Fatalf("save %d: %s", rec.Code, between(rec.Body.String(), `<span class="pstate`, "</span>"))
		}
		ref, _ := e.srv.Store.Finding("acme", fdir)
		return ref.F.Meta.CVSSReasons
	}
	t.Run("own change", func(t *testing.T) {
		e := setup(t)
		form := pressed(t, e)
		form.Set("reason_AC", "needs a race")
		if r := save(t, e, form); r["AC"] != "needs a race" || r["AV"] != "internet facing" {
			t.Fatalf("reasons %v", r)
		}
	})
	t.Run("removed meanwhile", func(t *testing.T) {
		e := setup(t)
		form := pressed(t, e)
		setAV(t, e, "")
		if r := save(t, e, form); r["AV"] != "" {
			t.Fatalf("the removed reason is back: %v", r)
		}
	})
	// the stored reason left its box at another value (cut) and fills it
	// again back at its value: the one stored meanwhile
	t.Run("back at its value", func(t *testing.T) {
		e := setup(t)
		form := pressed(t, e)
		form.Set("AV", "A")
		form = calc(t, e, form)
		if form.Get("reason_AV") != "" || !form.Has("reasoncut_AV") {
			t.Fatalf("at another value: %v", form)
		}
		setAV(t, e, "port 443 open")
		form.Set("AV", "N")
		form = calc(t, e, form)
		if form.Get("reason_AV") != "port 443 open" {
			t.Fatalf("back at its value: %v", form)
		}
		form.Set("reason_AC", "needs a race")
		if r := save(t, e, form); r["AC"] != "needs a race" || r["AV"] != "port 443 open" {
			t.Fatalf("reasons %v", r)
		}
	})
	// a box the user emptied keeps the base it was read with: changed
	// meanwhile, the removal is a conflict
	t.Run("emptied by the user", func(t *testing.T) {
		e := setup(t)
		form := pressed(t, e)
		setAV(t, e, "port 443 open")
		form.Set("reason_AV", "")
		form = calc(t, e, form)
		if rec := e.do(t, "alice", "POST", fpath+"/cvss", form, nil); rec.Code != 409 {
			t.Fatalf("save %d", rec.Code)
		}
	})
}

// Save keeps the reason of any metric whose box was sent, also one at its
// standard; an empty box stores nothing, and emptying a stored one removes
// it. The read panel lists a standard reason without the non-standard mark.
func TestCVSSSaveStandardReason(t *testing.T) {
	e := setup(t)
	f := vecForm(map[string]string{"reason_AC": "race", "reason_C": "c", "reason_I": "i", "reason_AV": "internet facing"})
	f.Set("reason_PR", "") // sent empty
	if rec := e.do(t, "alice", "POST", fpath+"/cvss", f, nil); rec.Code != 200 {
		t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
	}
	ref, _ := e.srv.Store.Finding("acme", fdir)
	if r := ref.F.Meta.CVSSReasons; r["AV"] != "internet facing" || r["AC"] != "race" {
		t.Fatalf("reasons %v", r)
	}
	if _, ok := ref.F.Meta.CVSSReasons["PR"]; ok {
		t.Fatalf("an empty box stored a reason: %v", ref.F.Meta.CVSSReasons)
	}
	p := e.do(t, "alice", "GET", fpath+"/cvss", nil, nil).Body.String()
	view := between(p, `<table class="table reasons-view">`, "</table>")
	if !strings.Contains(view, `<td class="c-chosen">Network</td><td class="text">internet facing</td>`) || !strings.Contains(view, `<td class="c-chosen nsval">High</td><td class="text">race</td>`) {
		t.Fatalf("the read panel's reasons:\n%s", view)
	}
	if strings.Contains(view, "Privileges Required") || strings.Index(view, "Attack Vector") > strings.Index(view, "Attack Complexity") {
		t.Fatalf("a row without a reason, or out of order:\n%s", view)
	}
	// the editor as a browser posts it, with the box emptied
	editor := e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil).Body.String()
	if !strings.Contains(reasonBoxes(editor), reasonTag("AV")+`>internet facing</textarea>`) {
		t.Fatalf("the editor does not show the stored standard reason:\n%s", reasonBoxes(editor))
	}
	form := formOf(editor)
	for k, v := range vecForm(nil) {
		form[k] = v
	}
	form.Set("reason_AV", "")
	// drawn again, the emptied box stays: the stored words do not come back
	b := e.do(t, "alice", "POST", fpath+"/cvss/calc", form, nil).Body.String()
	if !strings.Contains(reasonBoxes(b), reasonTag("AV")+`></textarea>`) || !strings.Contains(cvssFormTag(t, b), "data-unsaved") {
		t.Fatalf("the emptied box:\n%s", between(b, `<div class="paste flush">`, "</form>"))
	}
	if rec := e.do(t, "alice", "POST", fpath+"/cvss", form, nil); rec.Code != 200 {
		t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
	}
	ref, _ = e.srv.Store.Finding("acme", fdir)
	if _, ok := ref.F.Meta.CVSSReasons["AV"]; ok || ref.F.Meta.CVSSReasons["AC"] != "race" {
		t.Fatalf("the emptied reason stayed: %v", ref.F.Meta.CVSSReasons)
	}
	// and added again as a browser posts it: the editor with its row bases,
	// All reasons pressed for the box
	form = formOf(e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil).Body.String())
	for k, v := range vecForm(map[string]string{"allreasons": "1"}) {
		form[k] = v
	}
	form = formOf(e.do(t, "alice", "POST", fpath+"/cvss/calc", form, nil).Body.String())
	if form.Get("base:AV") == "" || !form.Has("reason_AV") {
		t.Fatalf("the editor form: %v", form)
	}
	for k, v := range vecForm(map[string]string{"allreasons": "1"}) {
		form[k] = v
	}
	form.Set("reason_AV", "reachable from the internet")
	if rec := e.do(t, "alice", "POST", fpath+"/cvss", form, nil); rec.Code != 200 {
		t.Fatalf("save %d: %s", rec.Code, between(rec.Body.String(), `<span class="pstate`, "</span>"))
	}
	ref, _ = e.srv.Store.Finding("acme", fdir)
	if ref.F.Meta.CVSSReasons["AV"] != "reachable from the internet" || ref.F.Meta.CVSSReasons["AC"] != "race" {
		t.Fatalf("the added reason: %v", ref.F.Meta.CVSSReasons)
	}
}

// A reason pushed without a vector explains no value. The editor opens with
// the team standards and does not offer it (Save would drop it), and a
// redraw with All reasons on neither shows it nor counts as a change.
func TestCVSSOrphanReasonNotOffered(t *testing.T) {
	e := setup(t)
	usualCIA(e)
	ref, _ := e.srv.Store.Finding("acme", fdir)
	if ref.F.Meta.CVSS != "" {
		t.Fatalf("the fixture has a vector: %s", ref.F.Meta.CVSS)
	}
	ref.F.SetMeta("cvss_reasons", map[string]string{"PR": "orphan words"})
	rel := filepath.Join("engagements", "acme", "findings", fdir, "finding.md")
	if err := os.WriteFile(filepath.Join(e.dir, rel), ref.F.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	er, _ := e.srv.Store.EngRepo("acme")
	if err := er.Commit([]string{"findings/" + fdir + "/finding.md"}, "ext", gitrepo.Author{Name: "x", Email: "x@x"}); err != nil {
		t.Fatal(err)
	}
	if ref, _ = e.srv.Store.Finding("acme", fdir); ref.F.Meta.CVSSReasons["PR"] != "orphan words" {
		t.Fatalf("not stored: %v", ref.F.Meta.CVSSReasons)
	}
	if b := e.do(t, "alice", "GET", fpath+"/cvss/edit", nil, nil).Body.String(); strings.Contains(b, "orphan words") {
		t.Fatalf("the editor offers the reason:\n%s", reasonBoxes(b))
	}
	std := vecForm(map[string]string{"AC": "L", "C": "N", "I": "N", "allreasons": "1"})
	b := e.do(t, "alice", "POST", fpath+"/cvss/calc", std, nil).Body.String()
	if strings.Contains(b, "orphan words") || strings.Contains(cvssFormTag(t, b), "data-unsaved") {
		t.Fatalf("a redraw shows the reason or is unsaved: %s\n%s", cvssFormTag(t, b), reasonBoxes(b))
	}
}
