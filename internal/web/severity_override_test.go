package web

import (
	"html"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// The vectors of the severity tests, named by their score: 9.8 and 9.1 are
// critical, 8.1 is high.
const (
	vec98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	vec91 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
	vec81 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
)

// rated gives the test finding the vector 9.8, with the reasons it needs.
func (e *env) rated(t *testing.T) {
	t.Helper()
	reasons := map[string]string{"C": "reads every table", "I": "writes every table", "A": "drops the database"}
	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec98, reasons, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
}

// setSeverity sets the test finding's severity over its vector as user; the
// rating itself, without a reason, ends an override.
func (e *env) setSeverity(t *testing.T, user config.User, sev, reason string) {
	t.Helper()
	if _, err := e.srv.Store.UpdateCVSSRows("acme", fdir, store.CVSSChange{Severity: &sev, SeverityReason: reason}, e.authorOf(user)); err != nil {
		t.Fatal(err)
	}
}

// override gives the test finding 9.8 with its reasons, and sev over it.
func (e *env) override(t *testing.T, sev, reason string) {
	t.Helper()
	e.rated(t)
	e.setSeverity(t, wAlice, sev, reason)
}

// pushMeta sets key of the test finding's file (nil removes it) and commits
// it, as a push would bring it.
func (e *env) pushMeta(t *testing.T, key string, val any) {
	t.Helper()
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.F.SetMeta(key, val); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "finding.md"), ref.F.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	er, err := e.srv.Store.EngRepo("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := er.Commit([]string{"findings/" + fdir + "/finding.md"}, "push", gitrepo.Author{Name: "x", Email: "x@x"}); err != nil {
		t.Fatal(err)
	}
}

// The read panel's table starts with the overridden severity and its reason,
// also where no metric has a reason; without an override it has no such row.
func TestOverrideShownInPanel(t *testing.T) {
	e := setup(t)
	panel := func() string {
		t.Helper()
		return e.do(t, "alice", "GET", fshort+"/cvss", nil, nil).Body.String()
	}
	body := func(b string) string {
		return strings.TrimSpace(strings.TrimPrefix(between(b, "<tbody>", "</tbody>"), "<tbody>"))
	}
	e.rated(t)
	if b := panel(); !strings.Contains(b, "reads every table") || strings.Contains(b, `class="c-metric">Severity</th>`) {
		t.Fatalf("without an override:\n%s", b)
	}
	e.setSeverity(t, wAlice, "medium", "lab host")
	const row = `<tr><th scope="row" class="c-metric">Severity</th><td class="c-chosen nsval">medium</td><td class="text">lab host</td></tr>`
	if b := body(panel()); !strings.HasPrefix(b, row) || !strings.Contains(b, "reads every table") {
		t.Fatalf("the first row is not the severity's:\n%s", b)
	}
	e.setSeverity(t, wAlice, "medium", `<script>alert(1)</script>`)
	if b := panel(); strings.Contains(b, "<script>") || !strings.Contains(b, `<td class="text">&lt;script&gt;alert(1)&lt;/script&gt;</td>`) {
		t.Fatalf("the reason is not escaped:\n%s", b)
	}

	// every metric at the team standard and no reason: the table is the
	// severity's alone
	c := e.srv.conf()
	c.CVSS.Standard = maps.Clone(c.CVSS.Standard)
	c.CVSS.Standard["C"], c.CVSS.Standard["I"], c.CVSS.Standard["A"] = "H", "H", "H"
	e.srv.Store.SetConfig(c)
	if err := e.srv.Store.UpdateCVSS("acme", fdir, vec98, map[string]string{"C": "", "I": "", "A": ""}, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	e.setSeverity(t, wAlice, "medium", "lab host")
	if b := body(panel()); b != row {
		t.Fatalf("the severity alone:\n%s", b)
	}
	e.setSeverity(t, wAlice, "critical", "")
	if b := panel(); strings.Contains(b, "reasons-view") {
		t.Fatalf("a table without a row:\n%s", b)
	}
}

// The head marks an overridden severity beside the vector's score, in the
// page, in the head's own refresh and in what a Save sends along. One that
// follows the vector has no mark, and neither have the lists.
func TestOverrideMarksHead(t *testing.T) {
	e := setup(t)
	const over = `<span class="tag sev-medium over">medium</span><span class="tag score">9.8</span></span>`
	const none = `<span class="tag sev-critical">critical</span><span class="tag score">9.8</span></span>`
	pills := func(what, want string) {
		t.Helper()
		for _, p := range []string{fshort, fshort + "/head"} {
			if b := e.do(t, "alice", "GET", p, nil, nil).Body.String(); !strings.Contains(b, `<span id="sevpill" class="sevpill">`+want) {
				t.Fatalf("%s, %s:\n%s", what, p, between(b, `id="sevpill"`, `class="muted by"`))
			}
		}
	}
	e.rated(t)
	pills("without an override", none)
	e.setSeverity(t, wAlice, "medium", "lab host")
	pills("with an override", over)
	form := e.opened(t, "alice", "/cvss/edit")
	form.Set("reason_C", "reads most tables")
	rec := e.do(t, "alice", "POST", fshort+"/cvss", form, hxReq)
	if b := rec.Body.String(); rec.Code != 200 || !strings.Contains(b, `<span id="sevpill" class="sevpill" hx-swap-oob="true">`+over) {
		t.Fatalf("after a Save: %d\n%s", rec.Code, b)
	}
	for _, p := range []string{"/e/acme", "/e/acme/board", "/inbox"} {
		if b := e.do(t, "alice", "GET", p, nil, nil).Body.String(); strings.Contains(b, ` over"`) || p == "/e/acme" && !strings.Contains(b, "sev-medium") {
			t.Errorf("%s marks the severity, or does not show it:\n%s", p, b)
		}
	}
	// a severity that differs without a reason is no override
	e.pushMeta(t, "severity_reason", nil)
	pills("a stale severity", none)

	// the mark takes its width from the padding: the tag's box and text stay
	css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String()
	wantAll(t, "style.css", css, ".sevpill .tag.over { padding: 0 5px; border: 2px dashed var(--ink); background-clip: padding-box; }",
		".reasons-view td.c-chosen { font-weight: 600; overflow-wrap: anywhere; }")
}

// calc is the CVSS editor drawn again from form, as a choice in it does.
func (e *env) calc(t *testing.T, form url.Values) string {
	t.Helper()
	rec := e.do(t, "alice", "POST", fshort+"/cvss/calc", form, hxReq)
	if rec.Code != 200 {
		t.Fatalf("calc %d:\n%s", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// with is a copy of form with the fields kv (name, value, …) set.
func with(form url.Values, kv ...string) url.Values {
	out := maps.Clone(form)
	for i := 0; i < len(kv); i += 2 {
		out.Set(kv[i], kv[i+1])
	}
	return out
}

// wantSevRow checks the Severity row of the CVSS editor b, its ninth: the
// select shows sev, and an override has its mark and its reason's box, first
// in the Reasoning table; otherwise the slot is empty and the reason rides
// in a hidden field.
func wantSevRow(t *testing.T, what, b, sev string, over bool, reason string) {
	t.Helper()
	if n := strings.Count(b, `<div class="mrow">`); n != 9 {
		t.Fatalf("%s: %d rows:\n%s", what, n, b)
	}
	row := between(b, `<span class="mname">Severity</span>`, `<div class="paste flush">`)
	slot, boxes := `<span class="ns none"></span>`, 0
	if over {
		slot, boxes = `<span class="ns">Override</span>`, 1
	}
	form := editorForm(b)
	if form.Get("severity") != sev || !strings.Contains(row, slot) || form.Get("reason_severity") != reason || len(form["reason_severity"]) != 1 {
		t.Fatalf("%s: severity %q, reason %q; want %q, override %v, %q:\n%s", what, form.Get("severity"), form["reason_severity"], sev, over, reason, row)
	}
	tbl := reasonBoxes(b)
	if strings.Count(b, `<textarea name="reason_severity"`) != boxes || over && strings.Index(tbl, "<textarea") != strings.Index(tbl, `<textarea name="reason_severity"`) {
		t.Fatalf("%s: the reason's box:\n%s", what, tbl)
	}
	if over && !strings.Contains(tbl, `<span class="rname">Severity</span><span class="mchange">`+html.EscapeString(sev)+`</span>`) {
		t.Fatalf("%s: the reason's row:\n%s", what, tbl)
	}
}

// required is the editor's box of a severity reason that is not written yet.
const required = `<textarea name="reason_severity" rows="2" aria-invalid="true" placeholder="Required"></textarea>`

// The CVSS editor's ninth row is the severity: the vector's rating until
// another one is picked, which then needs a reason. The head keeps the
// rating. A template has no such row.
func TestSeverityRowInEditor(t *testing.T) {
	e := setup(t)
	wantSevRow(t, "no vector yet", e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String(), "info", false, "")
	e.rated(t)
	open := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	wantSevRow(t, "fresh", open, "critical", false, "")
	if strings.Contains(cvssFormTag(t, open), "data-unsaved") || strings.Contains(open, "missing</span>") {
		t.Fatalf("the fresh editor:\n%s", open)
	}
	b := e.calc(t, with(editorForm(open), "severity", "medium"))
	wantSevRow(t, "medium picked", b, "medium", true, "")
	head := between(b, `<div class="scorehead">`, "</div>")
	if !strings.Contains(b, required) || !strings.Contains(b, `<span class="pstate error">1 reason missing</span>`) || !strings.Contains(head, `<span class="tag sev-critical">critical</span>`) ||
		!strings.Contains(cvssFormTag(t, b), "data-unsaved") {
		t.Fatalf("medium picked:\n%s", b)
	}
	// written, the reason is no longer missing
	b = e.calc(t, with(editorForm(b), "reason_severity", "lab host\r\nno data\r\n"))
	wantSevRow(t, "with its reason", b, "medium", true, "lab host\nno data")
	if strings.Contains(b, "missing</span>") {
		t.Fatalf("the reason counts as missing:\n%s", b)
	}
	// a vector without a rating has no severity to pick; the row stays
	form := editorForm(b)
	form.Del("AV")
	b = e.calc(t, form)
	tag := tagOf(b, "cvss-severity")
	row := between(b, `<span class="mname">Severity</span>`, `<div class="paste flush">`)
	if n := strings.Count(b, `<div class="mrow">`); n != 9 || !strings.HasSuffix(tag, " disabled>") || !strings.Contains(row, `<option value="" selected>—</option>`) || strings.Count(row, " selected") != 1 ||
		!strings.Contains(row, `<span class="ns none"></span>`) {
		t.Fatalf("without a rating, %d rows:\n%s", n, row)
	}

	e.addTemplate(t, "hsts", "Missing HSTS header")
	b = e.do(t, "alice", "GET", "/templates/hsts/cvss/edit", nil, hxReq).Body.String()
	if n := strings.Count(b, `<div class="mrow">`); n != 8 || strings.Contains(b, "cvss-severity") || strings.Contains(b, `name="rating"`) || strings.Contains(b, "reason_severity") {
		t.Fatalf("a template's editor, %d rows:\n%s", n, b)
	}
	css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String()
	wantAll(t, "style.css", css, ".sevform select { width: 240px; }", ".mrow .sevform select { height: 32px; font-size: 14px; }",
		".mrow .sevform select:disabled { border-color: var(--line-soft); color: var(--off-fg); }")
}

// A metric that changes the rating sets the row back to it, and returning to
// the stored rating shows the stored override again. The reason goes as a
// metric's: a stored one explains its own severity only, typed words stay.
func TestSeverityRowFollowsRating(t *testing.T) {
	e := setup(t)
	e.override(t, "medium", "lab host")
	open := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	wantSevRow(t, "stored", open, "medium", true, "lab host")
	unsaved := func(what, b string, want bool) {
		t.Helper()
		if got := strings.Contains(cvssFormTag(t, b), "data-unsaved"); got != want {
			t.Fatalf("%s: unsaved %v", what, got)
		}
	}
	unsaved("stored", open, false)
	high := e.calc(t, with(editorForm(open), "AC", "H"))
	wantSevRow(t, "AC High", high, "high", false, "")
	unsaved("AC High", high, true)
	b := e.calc(t, with(editorForm(high), "AC", "L"))
	wantSevRow(t, "AC Low again", b, "medium", true, "lab host")
	unsaved("AC Low again", b, false)

	// the stored words do not explain another severity, nor the same one at
	// another rating: the box is empty, and what is typed there stays
	b = e.calc(t, with(editorForm(open), "severity", "low"))
	wantSevRow(t, "low picked", b, "low", true, "")
	b = e.calc(t, with(editorForm(high), "severity", "medium"))
	wantSevRow(t, "medium at high", b, "medium", true, "")
	if !strings.Contains(b, required) || !strings.Contains(b, `<input type="hidden" name="reasoncut_severity" value="1">`) {
		t.Fatalf("medium at high:\n%s", b)
	}
	for range 2 {
		b = e.calc(t, with(editorForm(b), "reason_severity", "lab host"))
		wantSevRow(t, "typed at high", b, "medium", true, "lab host")
	}

	// typed words outlive the rating picked in between
	b = e.calc(t, with(editorForm(open), "severity", "low", "reason_severity", "test data"))
	wantSevRow(t, "low with a reason", b, "low", true, "test data")
	b = e.calc(t, with(editorForm(b), "severity", "critical"))
	wantSevRow(t, "the rating picked", b, "critical", false, "test data")
	unsaved("the rating picked", b, true)
	b = e.calc(t, with(editorForm(b), "severity", "low"))
	wantSevRow(t, "low picked again", b, "low", true, "test data")
}

// The form of a page opened before the Severity row existed sends none of
// its fields: the row is drawn as the finding has it.
func TestSeverityRowFormWithoutIt(t *testing.T) {
	e := setup(t)
	e.override(t, "medium", "lab host")
	form := e.opened(t, "alice", "/cvss/edit")
	for _, k := range []string{"severity", "rating", "reason_severity", "base:severity"} {
		if !form.Has(k) {
			t.Fatalf("the editor sends no %s: %v", k, form)
		}
		form.Del(k)
	}
	b := e.calc(t, form)
	wantSevRow(t, "without its fields", b, "medium", true, "lab host")
	if strings.Contains(cvssFormTag(t, b), "data-unsaved") {
		t.Fatalf("unsaved: %s", cvssFormTag(t, b))
	}
	ref, _ := e.srv.Store.Finding("acme", fdir)
	if got := editorForm(b).Get("base:severity"); got != store.SeverityHash(ref.F.Meta) {
		t.Fatalf("base %q", got)
	}
}

// The select always has the severity it shows, also one the configuration
// no longer names.
func TestSeverityRowNotConfigured(t *testing.T) {
	e := setup(t)
	was := e.srv.conf()
	c := was
	c.Severities = append(slices.Clone(c.Severities), "moderate")
	e.srv.Store.SetConfig(c)
	e.override(t, "moderate", "lab host")
	e.srv.Store.SetConfig(was)
	b := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	wantSevRow(t, "not configured", b, "moderate", true, "lab host")
	if !strings.Contains(b, `<option value="moderate" selected>moderate</option>`) {
		t.Fatalf("no option:\n%s", between(b, `id="cvss-severity"`, "</select>"))
	}
	// another one picked, it is no longer offered
	if b := e.calc(t, with(editorForm(b), "severity", "low")); strings.Contains(b, "moderate") {
		t.Fatalf("still offered:\n%s", between(b, `id="cvss-severity"`, "</select>"))
	}
}

// A severity and a reason a push brought are text in every field.
func TestSeverityRowEscapes(t *testing.T) {
	e := setup(t)
	const bad, esc = `"><script>`, `&#34;&gt;&lt;script&gt;`
	e.rated(t)
	e.pushMeta(t, "severity", bad)
	e.pushMeta(t, "severity_reason", bad)
	b := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq).Body.String()
	wantSevRow(t, "pushed", b, bad, true, bad)
	wantAll(t, "the editor", b, `<option value="`+esc+`" selected>`+esc+`</option>`, `rows="2">`+esc+`</textarea>`)
	hidden := e.calc(t, with(editorForm(b), "severity", "critical", "reason_severity", bad+"2"))
	wantSevRow(t, "the rating picked", hidden, "critical", false, bad+"2")
	if !strings.Contains(hidden, `<input type="hidden" name="reason_severity" value="`+esc+`2" data-draft>`) {
		t.Fatalf("the hidden reason:\n%s", hidden)
	}
	for _, b := range []string{b, hidden} {
		if strings.Contains(b, "<script>") {
			t.Fatalf("not escaped:\n%s", b)
		}
	}
}

// A retest shows the original's severity as the original has it.
func TestRetestOriginalOverride(t *testing.T) {
	e := setup(t)
	e.override(t, "medium", "lab host")
	e.retestOfTest(t, "rt")
	b := e.do(t, "alice", "GET", "/e/rt/f/F-001-sql-injection", nil, nil).Body.String()
	if orig := between(b, `<details class="panel compact orig">`, "</details>"); !strings.Contains(orig, `<span class="tag sev-medium">medium</span>`) {
		t.Fatalf("the original:\n%s", orig)
	}
}
