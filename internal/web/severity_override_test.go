package web

import (
	"html"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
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

// requiredNow is the same box after a Save it stopped: it takes the focus.
const requiredNow = `<textarea name="reason_severity" rows="2" aria-invalid="true" placeholder="Required" autofocus></textarea>`

// The CVSS editor's ninth row is the severity: the vector's rating until
// another one is picked, which then needs a reason. The head keeps the
// rating. A template has no such row.
func TestSeverityRowInEditor(t *testing.T) {
	e := setup(t)
	usualCIA(e)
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

// saveCVSS posts the CVSS editor's form to its own Save.
func (e *env) saveCVSS(t *testing.T, user string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, user, "POST", fshort+"/cvss", form, hxReq)
}

// wantSeverity checks the severity and its reason in the test finding's
// file; without a reason the file has no key for one.
func (e *env) wantSeverity(t *testing.T, what, sev, reason string) {
	t.Helper()
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	if m := ref.F.Meta; m.Severity != sev || m.SeverityReason != reason {
		t.Fatalf("%s: severity %q, reason %q; want %q, %q", what, m.Severity, m.SeverityReason, sev, reason)
	}
	if reason == "" && strings.Contains(e.meta(t), "severity_reason") {
		t.Fatalf("%s: the key is left:\n%s", what, e.meta(t))
	}
}

// saved posts form as alice and wants it saved in one commit named commit
// ("": none).
func (e *env) saved(t *testing.T, what string, form url.Values, commit string) string {
	t.Helper()
	before, n := e.commits(t), 0
	if commit != "" {
		n = 1
	}
	rec := e.saveCVSS(t, "alice", form)
	if b := rec.Body.String(); rec.Code != 200 || e.commits(t) != before+n || n == 1 && e.lastCommit(t) != "alice|F-001: "+commit {
		t.Fatalf("%s: %d, %d commits, last %q: %s", what, rec.Code, e.commits(t)-before, e.lastCommit(t), between(b, `<p class="error">`, "</p>"))
	}
	return rec.Body.String()
}

// refused posts form as alice and wants status with msg on the editor's
// message line, and nothing written. It returns the editor.
func (e *env) refused(t *testing.T, what string, form url.Values, status int, msg string) string {
	t.Helper()
	before, file := e.commits(t), e.meta(t)
	rec := e.saveCVSS(t, "alice", form)
	b := rec.Body.String()
	if rec.Code != status || !strings.Contains(b, `<p class="error">`+msg+`</p>`) || !strings.Contains(b, `class="panel editing cvss"`) {
		t.Fatalf("%s: %d:\n%s", what, rec.Code, b)
	}
	if e.commits(t) != before || e.meta(t) != file {
		t.Fatalf("%s wrote:\n%s", what, e.meta(t))
	}
	return b
}

// Save writes the severity picked with its reason, and picking the rating
// again ends the override. Without a reason nothing is written.
func TestOverrideSaveOnWeb(t *testing.T) {
	e := setup(t)
	e.rated(t)
	form := editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "severity", "medium")))
	for _, blank := range []string{"", " \r\n "} {
		b := e.refused(t, "no reason", with(form, "reason_severity", blank), http.StatusBadRequest, "Severity reason required")
		wantSevRow(t, "no reason", b, "medium", true, "")
		if !strings.Contains(b, requiredNow) {
			t.Fatalf("the box is not marked:\n%s", reasonBoxes(b))
		}
	}
	b := e.saved(t, "an override", with(form, "reason_severity", "lab host\r\nno data\r\n"), "override severity medium")
	e.wantSeverity(t, "an override", "medium", "lab host\nno data")
	wantAll(t, "the panel", b, `<td class="c-chosen nsval">medium</td><td class="text">lab host`, `<span class="tag sev-medium over">medium</span>`)

	// saved again as it opened, a text box's line ends included
	form = e.opened(t, "alice", "/cvss/edit")
	e.saved(t, "nothing changed", with(form, "reason_severity", "lab host\r\nno data"), "")
	e.saved(t, "another reason", with(form, "reason_severity", "test data"), "edit severity reason")
	form = editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "severity", "critical")))
	b = e.saved(t, "the rating", form, "clear severity override")
	e.wantSeverity(t, "the rating", "critical", "")
	if strings.Contains(b, ` over"`) || strings.Contains(b, `class="c-metric">Severity</th>`) {
		t.Fatalf("the panel after the clear:\n%s", b)
	}
}

// Other edits of the panel keep an override while the rating stays, and end
// it when the rating changes.
func TestOverrideOtherEdits(t *testing.T) {
	e := setup(t)
	e.override(t, "medium", "lab host")
	e.saved(t, "nothing changed", e.opened(t, "alice", "/cvss/edit"), "")
	e.saved(t, "a reason", with(e.opened(t, "alice", "/cvss/edit"), "reason_AC", "no race"), "edit CVSS reason AC")
	e.wantSeverity(t, "a reason", "medium", "lab host")
	e.saved(t, "the same rating", editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "A", "N"))), "set CVSS 9.1")
	e.wantSeverity(t, "the same rating", "medium", "lab host")
	form := editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "A", "H", "AC", "H")))
	e.saved(t, "another rating", form, "set CVSS 8.1")
	e.wantSeverity(t, "another rating", "high", "")

	e.override(t, "medium", "lab host")
	e.saved(t, "a clear", with(e.opened(t, "alice", "/cvss/edit"), "action", "clear"), "clear CVSS")
	e.wantSeverity(t, "a clear", "medium", "")
}

// Save takes the paste field without Apply. A paste that changes the rating
// under a severity the user just picked is refused once: the editor then
// shows the rating it would write, and the next Save writes that. An
// override left as it was read goes with its rating, as with a metric.
func TestOverridePasteAtSave(t *testing.T) {
	const said = "CVSS rating changed to "
	// alice's own pick over the rating of the metrics, with its reason
	pick := func(t *testing.T, e *env, form url.Values) url.Values {
		t.Helper()
		form = editorForm(e.calc(t, with(form, "severity", "medium")))
		return with(form, "reason_severity", "lab host")
	}
	t.Run("own Save", func(t *testing.T) {
		e := setup(t)
		e.rated(t)
		form := with(pick(t, e, e.opened(t, "alice", "/cvss/edit")), "paste", vec81)
		b := e.refused(t, "8.1 pasted", form, http.StatusBadRequest, said+"high")
		wantSevRow(t, "8.1 pasted", b, "high", false, "lab host")
		if !strings.Contains(b, `name="AC" value="H" checked`) || !strings.Contains(cvssFormTag(t, b), "data-unsaved") {
			t.Fatalf("not drawn at the paste:\n%s", b)
		}
		e.saved(t, "the editor as drawn", editorForm(b), "set CVSS 8.1")
		e.wantSeverity(t, "the editor as drawn", "high", "")
	})
	t.Run("Save all", func(t *testing.T) {
		e := setup(t)
		e.rated(t)
		for _, c := range []struct{ what, ac, paste, rating string }{
			{"another vector", "L", vec81, "high"},
			// at another rating than the stored vector's, which is pasted: the
			// metrics are as the editor opened, the pick is not
			{"the stored vector", "H", vec98, "critical"},
		} {
			form := editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "AC", c.ac)))
			form = with(pick(t, e, form), "paste", c.paste)
			impact := with(e.opened(t, "alice", "/s/Impact/edit"), "body", "Reads every table.")
			before := e.commits(t)
			rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", form}, sent{"s/Impact", impact}), hxReq)
			b := rec.Body.String()
			if rec.Code != http.StatusBadRequest || e.commits(t) != before || !strings.Contains(b, `<p class="error">`+said+c.rating+`</p>`) {
				t.Fatalf("%s: %d, %d commits:\n%s", c.what, rec.Code, e.commits(t)-before, b)
			}
			if tags := oobTags(b); len(tags) != 1 || !strings.Contains(tags[0], `class="panel editing cvss" id="cvss"`) {
				t.Fatalf("%s: out of band %q", c.what, tags)
			}
			wantSevRow(t, c.what, b, c.rating, false, "lab host")
		}
	})
	t.Run("a stored override", func(t *testing.T) {
		e := setup(t)
		e.override(t, "medium", "lab host")
		e.saved(t, "8.1 pasted", with(e.opened(t, "alice", "/cvss/edit"), "paste", vec81), "set CVSS 8.1")
		e.wantSeverity(t, "8.1 pasted", "high", "")
	})
}

// The editor is taller than the screen and its message stands at the top: a
// Save refused for the severity puts the focus, and so the page, on the field
// to fill or the row that changed. A redraw that is no refusal takes none.
func TestOverrideRefusalTakesFocus(t *testing.T) {
	e := setup(t)
	e.rated(t)
	impact := with(e.opened(t, "alice", "/s/Impact/edit"), "body", "Reads every table.")
	opened := e.opened(t, "alice", "/cvss/edit")
	drawn := e.calc(t, with(opened, "severity", "medium"))
	if strings.Contains(drawn, "autofocus") {
		t.Fatalf("a pick takes the focus off the select:\n%s", drawn)
	}
	form := editorForm(drawn)
	b := e.refused(t, "no reason", form, http.StatusBadRequest, "Severity reason required")
	if !strings.Contains(b, requiredNow) || strings.Count(b, "autofocus") != 1 {
		t.Fatalf("the reason has not the focus:\n%s", b)
	}
	b = e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", form}, sent{"s/Impact", impact}), hxReq).Body.String()
	if !strings.Contains(b, requiredNow) || strings.Count(b, "autofocus") != 1 {
		t.Fatalf("Save all: the reason has not the focus:\n%s", b)
	}
	b = e.refused(t, "8.1 pasted", with(form, "reason_severity", "lab host", "paste", vec81), http.StatusBadRequest, "CVSS rating changed to high")
	if !strings.Contains(tagOf(b, "cvss-severity"), " autofocus") || strings.Count(b, "autofocus") != 1 {
		t.Fatalf("the Severity row has not the focus:\n%s", b)
	}
	if b = e.calc(t, editorForm(b)); strings.Contains(b, "autofocus") {
		t.Fatalf("the focus is taken again at the next redraw:\n%s", b)
	}
}

// The severity is a row of its own among what two people edit: only the row
// both changed is a conflict, and the Save after it writes what the editor
// then shows, never a colleague's override away unseen.
func TestOverrideTwoPeople(t *testing.T) {
	conflict := func(t *testing.T, e *env, form url.Values) string {
		t.Helper()
		return e.refused(t, "alice's Save", form, http.StatusConflict, conflictText)
	}
	for _, c := range []struct {
		name, sev, reason string // stored when alice opens the editor ("": no override)
		run               func(t *testing.T, e *env, form url.Values)
	}{
		{"another row", "", "", func(t *testing.T, e *env, form url.Values) {
			e.setSeverity(t, wBob, "medium", "bob's words")
			e.saved(t, "alice's Save", with(form, "reason_AC", "no race"), "edit CVSS reason AC")
			e.wantSeverity(t, "alice's Save", "medium", "bob's words")
		}},
		{"a vector that drops it", "", "", func(t *testing.T, e *env, form url.Values) {
			form = editorForm(e.calc(t, with(form, "AC", "H")))
			e.setSeverity(t, wBob, "medium", "bob's words")
			b := conflict(t, e, form)
			wantSevRow(t, "the conflict", b, "high", false, "")
			e.saved(t, "the second Save", editorForm(b), "set CVSS 8.1")
			e.wantSeverity(t, "the second Save", "high", "")
		}},
		{"two overrides", "", "", func(t *testing.T, e *env, form url.Values) {
			form = with(editorForm(e.calc(t, with(form, "severity", "low"))), "reason_severity", "alice's words")
			e.setSeverity(t, wBob, "medium", "bob's words")
			b := conflict(t, e, form)
			wantSevRow(t, "the conflict", b, "low", true, "alice's words")
			e.saved(t, "the second Save", editorForm(b), "override severity low")
			e.wantSeverity(t, "the second Save", "low", "alice's words")
		}},
		{"a conflict of another row", "", "", func(t *testing.T, e *env, form url.Values) {
			e.setSeverity(t, wBob, "medium", "bob's words")
			if err := e.srv.Store.UpdateCVSS("acme", fdir, vec98, map[string]string{"AC": "bob: no race"}, "", e.authorOf(wBob)); err != nil {
				t.Fatal(err)
			}
			b := conflict(t, e, with(form, "reason_AC", "no race"))
			wantSevRow(t, "the conflict", b, "medium", true, "bob's words")
			e.saved(t, "the second Save", editorForm(b), "edit CVSS reason AC")
			e.wantSeverity(t, "the second Save", "medium", "bob's words")
		}},
		{"a cleared override", "medium", "lab host", func(t *testing.T, e *env, form url.Values) {
			e.setSeverity(t, wBob, "critical", "")
			b := conflict(t, e, with(form, "reason_severity", "alice's words"))
			wantSevRow(t, "the conflict", b, "medium", true, "alice's words")
		}},
		{"words written before a metric moved and back", "medium", "lab host", func(t *testing.T, e *env, form url.Values) {
			e.setSeverity(t, wBob, "low", "bob's words")
			form = editorForm(e.calc(t, with(form, "reason_severity", "alice's words", "AC", "H")))
			b := e.calc(t, with(form, "AC", "L"))
			wantSevRow(t, "back at the rating", b, "low", true, "alice's words")
			conflict(t, e, editorForm(b))
		}},
		{"an untouched row after a metric moved and back", "medium", "lab host", func(t *testing.T, e *env, form url.Values) {
			form = editorForm(e.calc(t, with(form, "AC", "H")))
			e.setSeverity(t, wBob, "low", "bob's words")
			b := e.calc(t, with(form, "AC", "L"))
			wantSevRow(t, "back at the rating", b, "low", true, "bob's words")
			// the row is bob's, read now: alice's reason is no conflict with it
			e.saved(t, "alice's Save", with(editorForm(b), "reason_AC", "no race"), "edit CVSS reason AC")
			e.wantSeverity(t, "alice's Save", "low", "bob's words")
		}},
		{"a row untouched since bob's change", "medium", "lab host", func(t *testing.T, e *env, form url.Values) {
			e.setSeverity(t, wBob, "low", "bob's words")
			b := e.calc(t, with(form, "AC", "H"))
			wantSevRow(t, "AC High", b, "high", false, "")
			b = e.calc(t, with(editorForm(b), "AC", "L"))
			wantSevRow(t, "back at the rating", b, "low", true, "bob's words")
			e.saved(t, "alice's Save", with(editorForm(b), "reason_AC", "no race"), "edit CVSS reason AC")
			e.wantSeverity(t, "alice's Save", "low", "bob's words")
		}},
		{"a row untouched since bob's clear", "medium", "lab host", func(t *testing.T, e *env, form url.Values) {
			e.setSeverity(t, wBob, "critical", "")
			b := e.calc(t, with(editorForm(e.calc(t, with(form, "AC", "H"))), "AC", "L"))
			wantSevRow(t, "back at the rating", b, "critical", false, "")
			e.saved(t, "alice's Save", with(editorForm(b), "reason_AC", "no race"), "edit CVSS reason AC")
			e.wantSeverity(t, "alice's Save", "critical", "")
		}},
		{"the words as read under another pick", "medium", "lab host", func(t *testing.T, e *env, form url.Values) {
			// they explain medium only, as without bob's change
			e.setSeverity(t, wBob, "high", "bob's words")
			wantSevRow(t, "low picked", e.calc(t, with(form, "severity", "low")), "low", true, "")
			b := e.calc(t, with(form, "severity", "high"))
			wantSevRow(t, "bob's severity picked", b, "high", true, "bob's words")
			e.saved(t, "alice's Save", editorForm(b), "")
		}},
		{"the words as read typed again after bob's clear", "medium", "lab host", func(t *testing.T, e *env, form url.Values) {
			e.setSeverity(t, wBob, "critical", "")
			b := e.calc(t, with(form, "severity", "low"))
			wantSevRow(t, "low picked", b, "low", true, "")
			for range 2 {
				b = e.calc(t, with(editorForm(b), "reason_severity", "lab host"))
				wantSevRow(t, "typed again", b, "low", true, "lab host")
			}
			b = conflict(t, e, editorForm(b))
			wantSevRow(t, "the conflict", b, "low", true, "lab host")
			e.saved(t, "the second Save", editorForm(b), "override severity low")
			e.wantSeverity(t, "the second Save", "low", "lab host")
		}},
		{"an override at the rating alice's metric gives", "medium", "lab host", func(t *testing.T, e *env, form url.Values) {
			form = editorForm(e.calc(t, with(form, "AC", "H")))
			if err := e.srv.Store.UpdateCVSS("acme", fdir, vec81, nil, "", e.authorOf(wBob)); err != nil {
				t.Fatal(err)
			}
			e.setSeverity(t, wBob, "low", "bob's words")
			b := conflict(t, e, form)
			wantSevRow(t, "the conflict", b, "low", true, "bob's words")
			e.saved(t, "the second Save", editorForm(b), "")
			e.wantSeverity(t, "the second Save", "low", "bob's words")
		}},
		{"the rating picked", "medium", "lab host", func(t *testing.T, e *env, form url.Values) {
			form = editorForm(e.calc(t, with(form, "severity", "critical")))
			e.setSeverity(t, wBob, "low", "bob's words")
			b := conflict(t, e, form)
			wantSevRow(t, "the conflict", b, "critical", false, "")
			e.saved(t, "the second Save", editorForm(b), "clear severity override")
		}},
		{"a refused clear", "", "", func(t *testing.T, e *env, form url.Values) {
			own := with(editorForm(e.calc(t, with(form, "severity", "low"))), "reason_severity", "alice's words", "reason_AC", "no race", "action", "clear")
			if err := e.srv.Store.UpdateCVSS("acme", fdir, vec91, nil, "", e.authorOf(wBob)); err != nil {
				t.Fatal(err)
			}
			b := conflict(t, e, own)
			wantSevRow(t, "the conflict", b, "low", true, "alice's words")
			if got := editorForm(b).Get("reason_AC"); got != "no race" {
				t.Fatalf("the metric's reason is %q", got)
			}
			// a row alice left alone is the file's
			e.setSeverity(t, wBob, "medium", "bob's words")
			wantSevRow(t, "untouched", conflict(t, e, with(form, "action", "clear")), "medium", true, "bob's words")
		}},
		{"words typed while the rating is shown", "", "", func(t *testing.T, e *env, form url.Values) {
			form = editorForm(e.calc(t, with(form, "severity", "medium")))
			b := e.refused(t, "8.1 pasted", with(form, "reason_severity", "alice's words", "paste", vec81), http.StatusBadRequest, "CVSS rating changed to high")
			if err := e.srv.Store.UpdateCVSS("acme", fdir, vec91, nil, "", e.authorOf(wBob)); err != nil {
				t.Fatal(err)
			}
			b = conflict(t, e, editorForm(b))
			wantSevRow(t, "the conflict", b, "high", false, "alice's words")
			wantSevRow(t, "medium picked again", e.calc(t, with(editorForm(b), "severity", "medium")), "medium", true, "alice's words")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			e.rated(t)
			if c.sev != "" {
				e.setSeverity(t, wAlice, c.sev, c.reason)
			}
			c.run(t, e, e.opened(t, "alice", "/cvss/edit"))
		})
	}
}

// A page opened before the Severity row existed (or a draft of one) read no
// override: a vector that would drop one made since is a conflict, as in an
// editor that has the row.
func TestOverrideFormWithoutIt(t *testing.T) {
	for _, c := range []struct {
		name string
		form func(t *testing.T, e *env, form url.Values) url.Values
	}{
		{"a metric", func(t *testing.T, e *env, form url.Values) url.Values {
			return editorForm(e.calc(t, with(form, "AC", "H")))
		}},
		{"a paste with Save", func(t *testing.T, e *env, form url.Values) url.Values {
			return with(form, "paste", vec81)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			e.rated(t)
			form := e.opened(t, "alice", "/cvss/edit")
			for _, k := range []string{"severity", "rating", "reason_severity", "base:severity"} {
				form.Del(k)
			}
			e.setSeverity(t, wBob, "medium", "bob's words")
			b := e.refused(t, "alice's Save", c.form(t, e, form), http.StatusConflict, conflictText)
			wantSevRow(t, "the conflict", b, "high", false, "")
			e.saved(t, "the second Save", editorForm(b), "set CVSS 8.1")
			e.wantSeverity(t, "the second Save", "high", "")
		})
	}
	// at the stored rating the row shows the override: read now, it stays
	e := setup(t)
	e.rated(t)
	form := e.opened(t, "alice", "/cvss/edit")
	for _, k := range []string{"severity", "rating", "reason_severity", "base:severity"} {
		form.Del(k)
	}
	e.setSeverity(t, wBob, "medium", "bob's words")
	b := e.calc(t, with(editorForm(e.calc(t, with(form, "AC", "H"))), "AC", "L"))
	wantSevRow(t, "back at the rating", b, "medium", true, "bob's words")
	e.saved(t, "a reason", with(editorForm(b), "reason_AC", "no race"), "edit CVSS reason AC")
	e.wantSeverity(t, "a reason", "medium", "bob's words")
}

// Save all takes the severity as any other change of an open editor: alone
// it is one, without its reason it refuses them all, and an editor left as
// it opened writes nothing, whatever a colleague did meanwhile.
func TestSaveAllOverride(t *testing.T) {
	e := setup(t)
	e.rated(t)
	cv := editorForm(e.calc(t, with(e.opened(t, "alice", "/cvss/edit"), "severity", "medium")))
	impact := with(e.opened(t, "alice", "/s/Impact/edit"), "body", "Reads every table.")
	before := e.commits(t)
	rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", cv}, sent{"s/Impact", impact}), hxReq)
	b := rec.Body.String()
	if tags := oobTags(b); rec.Code != http.StatusBadRequest || e.commits(t) != before || len(tags) != 1 || !strings.Contains(tags[0], `class="panel editing cvss" id="cvss"`) ||
		!strings.Contains(b, `<p class="error">Severity reason required</p>`) {
		t.Fatalf("no reason: %d, %d commits, %q:\n%s", rec.Code, e.commits(t)-before, tags, b)
	}
	rec = e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", with(cv, "reason_severity", "lab host")}, sent{"s/Impact", impact}), hxReq)
	if b := rec.Body.String(); rec.Code != 200 || e.commits(t) != before+1 || e.lastCommit(t) != "alice|F-001: override severity medium, edit Impact" ||
		!strings.Contains(b, `<span class="tag sev-medium over">medium</span>`) || strings.Count(b, `id="sevpill"`) != 1 {
		t.Fatalf("an override: %d, %d commits, last %q:\n%s", rec.Code, e.commits(t)-before, e.lastCommit(t), b)
	}
	e.wantSeverity(t, "an override", "medium", "lab host")

	// opened with the override, which bob ends; opened without, and bob sets
	// one: alice's editor is as it opened
	for _, c := range []struct{ sev, reason string }{{"critical", ""}, {"low", "bob's words"}} {
		cv := e.opened(t, "alice", "/cvss/edit")
		e.setSeverity(t, wBob, c.sev, c.reason)
		before := e.commits(t)
		rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"cvss", cv}), hxReq)
		if rec.Code != 200 || e.commits(t) != before || strings.Contains(tagOf(rec.Body.String(), "cvss"), "editing") {
			t.Fatalf("untouched, bob set %s: %d, %d commits:\n%s", c.sev, rec.Code, e.commits(t)-before, rec.Body.String())
		}
		e.wantSeverity(t, "untouched", c.sev, c.reason)
	}
}

// Who may not edit the finding sees the severity and its reason, and can
// change neither.
func TestOverrideLocked(t *testing.T) {
	e := setup(t)
	e.override(t, "medium", "lab host")
	form := with(e.opened(t, "alice", "/cvss/edit"), "reason_severity", "another reason")
	e.toComplete(t)
	locked := func(what string) {
		t.Helper()
		before := e.commits(t)
		if rec := e.saveCVSS(t, "alice", form); rec.Code != http.StatusForbidden || e.commits(t) != before {
			t.Fatalf("%s: a Save is %d", what, rec.Code)
		}
		if rec := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: the editor is %d", what, rec.Code)
		}
		b := e.do(t, "alice", "GET", fshort+"/cvss", nil, hxReq).Body.String()
		if !strings.Contains(b, `<td class="c-chosen nsval">medium</td><td class="text">lab host</td>`) || strings.Contains(b, "/cvss/edit") {
			t.Fatalf("%s: the panel:\n%s", what, b)
		}
		e.wantSeverity(t, what, "medium", "lab host")
	}
	locked("a complete finding")
	if err := e.srv.Store.Transition("acme", fdir, workflow.Reopen, "wrong host", wDora); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, hxReq); rec.Code != 200 {
		t.Fatalf("reopened: the editor is %d", rec.Code)
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	locked("an archived engagement")
}

// A draft keeps the picked severity with its reason and the base they were
// written on: drawn back later it is saved against that base.
func TestOverrideDraftDrawnBack(t *testing.T) {
	e := setup(t)
	e.override(t, "medium", "lab host")
	open := e.opened(t, "alice", "/cvss/edit")
	page := e.calc(t, with(editorForm(e.calc(t, with(open, "severity", "low"))), "reason_severity", "test data"))
	draft := draftOf(t, page, fshort+"/cvss")
	for k, want := range map[string]string{"severity": "low", "rating": "critical", "reason_severity": "test data", "base:severity": open.Get("base:severity")} {
		if draft.Get(k) != want {
			t.Fatalf("the draft's %s is %q, want %q: %v", k, draft.Get(k), want, draft)
		}
	}
	for _, mt := range cvss.MetricsOf(cvss.V31) { // the checked radios
		draft.Set(mt.Key, editorForm(page).Get(mt.Key))
	}
	e.setSeverity(t, wBob, "high", "bob's words")
	b := e.calc(t, with(draft, "op", "draw"))
	wantSevRow(t, "the draft", b, "low", true, "test data")
	if form := editorForm(b); form.Get("base:severity") != open.Get("base:severity") || !strings.Contains(cvssFormTag(t, b), "data-unsaved") {
		t.Fatalf("base %q, %s", form.Get("base:severity"), cvssFormTag(t, b))
	}
	e.refused(t, "the draft's Save", editorForm(b), http.StatusConflict, conflictText)

	// one written before the row existed
	for _, k := range []string{"severity", "rating", "reason_severity", "base:severity"} {
		draft.Del(k)
	}
	wantSevRow(t, "an older draft", e.calc(t, with(draft, "op", "draw")), "high", true, "bob's words")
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
