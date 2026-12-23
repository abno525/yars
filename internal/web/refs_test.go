package web

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/refs"
	"github.com/abno525/yars/internal/store"
)

// setRefs stores ids on the test finding.
func (e *env) setRefs(t *testing.T, ids ...string) {
	t.Helper()
	if err := e.srv.Store.UpdateReferences("acme", fdir, ids, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
}

// refsNow are the stored references of the test finding, and their base.
func (e *env) refsNow(t *testing.T) ([]string, string) {
	t.Helper()
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	return ref.F.Meta.References.Items(), store.ReferencesHash(ref.F.Meta)
}

// refsByHand writes v under references into the test finding's file, as a
// commit from before the key was checked has it.
func (e *env) refsByHand(t *testing.T, v any) {
	t.Helper()
	er, err := e.srv.Store.EngRepo("acme")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(er.Dir, "findings", fdir, "finding.md")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	f, err := finding.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.SetMeta("references", v); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, f.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := er.Commit([]string{"findings/" + fdir + "/finding.md"}, "by hand", gitrepo.Author{Name: "x", Email: "x@x"}); err != nil {
		t.Fatal(err)
	}
	e.srv.Store.Invalidate("acme")
}

// refsPanel is the Classification panel of the page at path.
func (e *env) refsPanel(t *testing.T, user, path string) string {
	t.Helper()
	b := between(e.do(t, user, "GET", path, nil, nil).Body.String(), ` id="refs"`, "</section>")
	if b == "" {
		t.Fatalf("%s: no Classification panel", path)
	}
	return b
}

// refsForm is the editor's form with rows over base.
func refsForm(base string, rows ...string) url.Values {
	f := url.Values{"base": {base}, "n": {strconv.Itoa(len(rows))}}
	for i, row := range rows {
		f.Set("ref_"+strconv.Itoa(i), row)
	}
	return f
}

// The panel stands after CVSS and shows each ID with its kind and its page,
// which opens beside YARS.
func TestRefsPanel(t *testing.T) {
	e := setup(t)
	page := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	if c, r, d := strings.Index(page, ` id="cvss"`), strings.Index(page, ` id="refs"`), strings.Index(page, ` id="s-description"`); c < 0 || r < c || d < r {
		t.Fatalf("not CVSS, Classification, Description: %d %d %d", c, r, d)
	}
	b := e.refsPanel(t, "alice", fpath)
	wantAll(t, "the empty panel", b, `<h2 id="s-classification">Classification</h2><span class="badge0">0</span>`, `<tr class="emptyrow"><td colspan="3">—</td></tr>`,
		`<thead><tr><th class="c-kind">Kind</th><th class="c-refid">ID</th><th>Name</th></tr></thead>`)
	e.setRefs(t, "CWE-89", "A03:2021", "CVE-2024-3094")
	b = e.refsPanel(t, "alice", fpath)
	wantAll(t, "the panel", b, `<span class="badge">3</span>`,
		`<td>CWE</td><td class="clip mono" title="CWE-89"><a href="https://cwe.mitre.org/data/definitions/89.html" target="_blank" rel="noopener">CWE-89</a></td>`,
		`<td>OWASP</td><td class="clip mono" title="A03:2021">`,
		`<td>CVE</td><td class="clip mono" title="CVE-2024-3094"><a href="https://www.cve.org/CVERecord?id=CVE-2024-3094" target="_blank" rel="noopener">CVE-2024-3094</a></td><td class="clip" title="">—</td>`)
	noInline(t, "the panel", b)
	// a file from before 1.1: its text is shown, without a kind or a link
	e.refsByHand(t, "see below")
	b = e.refsPanel(t, "alice", fpath)
	wantAll(t, "a text", b, `<td>—</td><td class="clip mono" title="see below">see below</td><td class="clip" title="">—</td>`)
	if strings.Contains(b, "<a ") {
		t.Errorf("a text has a link:\n%s", b)
	}
}

// A name is shown whole on hover, and as text.
func TestRefsPanelNames(t *testing.T) {
	e := setup(t)
	var out bytes.Buffer
	v := refsView{Rows: []refs.Ref{{Kind: refs.OWASP, ID: "A03:2021", Name: `<b>"x"</b>`, URL: "https://example.com/a"}}}
	v.Options = v.Rows
	const esc = `&lt;b&gt;&#34;x&#34;&lt;/b&gt;`
	for tpl, want := range map[string][]string{
		"refs_panel":  {`<td class="clip" title="` + esc + `">` + esc + `</td>`},
		"refs_editor": {`<td class="clip" title="` + esc + `">` + esc + `</td>`, `<option value="A03:2021">` + esc + `</option>`},
	} {
		out.Reset()
		if err := e.srv.pages["finding.html"].ExecuteTemplate(&out, tpl, v); err != nil {
			t.Fatal(err)
		}
		wantAll(t, tpl, out.String(), want...)
	}
}

// Save writes the IDs in their one spelling, in one commit as the account,
// and answers the panel.
func TestRefsEditSaves(t *testing.T) {
	e := setup(t)
	rec := e.do(t, "alice", "GET", fshort+"/refs/edit", nil, hxReq)
	b := rec.Body.String()
	wantAll(t, "the editor", b, `<section class="panel editing" id="refs" data-kpanel>`, `data-draft-via="`+fshort+`/refs" data-guard>`,
		`<input type="text" name="ref_0" value="" aria-label="ID" list="reflist"`, `<option value="API10:2023">`, `<th class="c-x"><span class="sr">Remove</span></th>`)
	if n := strings.Count(b, "<option "); n != 30 {
		t.Errorf("%d suggestions", n)
	}
	noInline(t, "the editor", b)
	form := e.opened(t, "alice", "/refs/edit")
	if form.Get("n") != "1" || !form.Has("ref_0") || form.Get("base") == "" {
		t.Fatalf("the editor sends %v", form)
	}
	before := e.commits(t)
	form = refsForm(form.Get("base"), "cwe 89", "", "a3-2021", "CWE-89")
	rec = e.do(t, "alice", "POST", fshort+"/refs", form, hxReq)
	if rec.Code != 200 || e.commits(t) != before+1 || e.lastCommit(t) != "alice|F-001: edit classification" {
		t.Fatalf("save %d, last %q\n%s", rec.Code, e.lastCommit(t), rec.Body.String())
	}
	b = rec.Body.String()
	wantAll(t, "the saved panel", b, `<section class="panel" id="refs"`, "sse:content", ">CWE-89</a>", `title="A03:2021"`)
	if rows, _ := e.refsNow(t); !slices.Equal(rows, []string{"CWE-89", "A03:2021"}) {
		t.Fatalf("stored %q", rows)
	}
	if b := e.do(t, "alice", "GET", fshort+"/refs", nil, hxReq).Body.String(); !strings.Contains(b, ">CWE-89</a>") {
		t.Errorf("Cancel:\n%s", b)
	}
}

// Add row, Remove and Restore draw the rows as typed, write nothing, and
// leave the editor unsaved where they differ from the saved list. A row shows
// the kind of the ID it can be read as.
func TestRefsEditorRows(t *testing.T) {
	e := setup(t)
	e.setRefs(t, "CWE-89", "CWE-79")
	_, base := e.refsNow(t)
	before := e.commits(t)
	op := func(op string, rows ...string) string {
		t.Helper()
		f := refsForm(base, rows...)
		f.Set("op", op)
		rec := e.do(t, "alice", "POST", fshort+"/refs", f, hxReq)
		b := rec.Body.String()
		if rec.Code != 200 || editorForm(b).Get("base") != base {
			t.Fatalf("%s: %d\n%s", op, rec.Code, b)
		}
		return b
	}
	rows := func(what, b string, unsaved bool, want ...string) {
		t.Helper()
		got := editorForm(b)
		if got.Get("n") != strconv.Itoa(len(want)) {
			t.Errorf("%s: %s rows, want %d", what, got.Get("n"), len(want))
		}
		for i, w := range want {
			if k := "ref_" + strconv.Itoa(i); got.Get(k) != w {
				t.Errorf("%s: %s is %q, want %q", what, k, got.Get(k), w)
			}
		}
		if strings.Contains(b, " data-unsaved>") != unsaved || strings.Contains(b, " data-dirty>") != unsaved {
			t.Errorf("%s: unsaved is not %v:\n%s", what, unsaved, b)
		}
	}
	rows("an empty row more", op("add", "CWE-89", "CWE-79"), false, "CWE-89", "CWE-79", "")
	rows("another spelling", op("draw", "cwe 89", "CWE-79"), false, "cwe 89", "CWE-79")
	b := op("add", "CWE-89", "CWE-79", "cve-2024-3094", "nope")
	rows("typed", b, true, "CWE-89", "CWE-79", "cve-2024-3094", "nope", "")
	if n := strings.Count(b, "<td>CVE</td>"); n != 1 {
		t.Errorf("%d rows of kind CVE:\n%s", n, b)
	}
	rows("a row removed", op("del-0", "CWE-89", "CWE-79"), true, "CWE-79")
	rows("no such row", op("del-9", "CWE-89", "CWE-79"), false, "CWE-89", "CWE-79")
	rows("every row removed", op("del-0", "CWE-89"), true, "")
	// Add row stops where Save would
	full := make([]string, store.MaxReferences)
	rows("the longest list", op("add", full...), true, full...)
	if e.commits(t) != before {
		t.Fatal("a row's button wrote")
	}
	// the fields a draft keeps draw it again
	draft := draftOf(t, op("draw", "CWE-1", "x"), fshort+"/refs")
	if draft.Get("n") != "2" || draft.Get("ref_1") != "x" {
		t.Errorf("the draft holds %v", draft)
	}
	// a form that names more rows than it has
	if rec := e.do(t, "alice", "POST", fshort+"/refs", url.Values{"op": {"draw"}, "n": {"999999999"}}, hxReq); rec.Code != 200 {
		t.Errorf("a wrong n: %d", rec.Code)
	}
}

// A refused Save writes nothing and keeps what was typed: a text that is no
// ID with the base it was typed over, a conflict with the one now.
func TestRefsRefused(t *testing.T) {
	e := setup(t)
	form := e.opened(t, "alice", "/refs/edit")
	old := form.Get("base")
	e.setRefs(t, "CWE-79")
	before := e.commits(t)
	for _, c := range []struct{ typed, msg string }{
		{"A11:2021", "reference 2: A11:2021 is not in the OWASP Top 10 of 2021 or 2025 or the API Security Top 10 of 2023"},
		{"https://example.com", "reference 2: https://example.com is not a CWE, OWASP or CVE ID (CWE-89, A03:2021, CVE-2024-3094)"},
	} {
		rec := e.do(t, "alice", "POST", fshort+"/refs", refsForm(old, "cwe-89", c.typed), hxReq)
		b := rec.Body.String()
		if got := editorForm(b); rec.Code != http.StatusBadRequest || got.Get("base") != old || got.Get("ref_0") != "cwe-89" || got.Get("ref_1") != c.typed {
			t.Fatalf("%s: %d\n%s", c.typed, rec.Code, b)
		}
		wantAll(t, c.typed, b, `<span class="pstate error" title="`+c.msg+`">`+c.msg+`</span>`, " data-guard data-unsaved>")
	}
	rec := e.do(t, "alice", "POST", fshort+"/refs", refsForm(old, "cwe-89"), hxReq)
	b := rec.Body.String()
	_, now := e.refsNow(t)
	if again := editorForm(b); rec.Code != http.StatusConflict || again.Get("base") != now || again.Get("ref_0") != "cwe-89" || !strings.Contains(b, conflictText) {
		t.Fatalf("a conflict: %d\n%s", rec.Code, b)
	}
	if e.commits(t) != before {
		t.Fatal("a refused Save wrote")
	}
	if rec := e.do(t, "alice", "POST", fshort+"/refs", editorForm(b), hxReq); rec.Code != 200 {
		t.Fatalf("the second Save: %d", rec.Code)
	}
	if rows, _ := e.refsNow(t); !slices.Equal(rows, []string{"CWE-89"}) {
		t.Fatalf("stored %q", rows)
	}
}

// Who may not edit the finding gets no editor and writes nothing: outside the
// team, on a complete finding, in an archived engagement.
func TestRefsLocked(t *testing.T) {
	e := setup(t)
	e.outsider(t)
	e.toComplete(t)
	before := e.commits(t)
	refused := func(what, user string, code int) {
		t.Helper()
		for _, op := range []string{"", "add", "draw"} {
			f := refsForm("", "CWE-89")
			if op != "" {
				f.Set("op", op)
			}
			if rec := e.do(t, user, "POST", fshort+"/refs", f, hxReq); rec.Code != code {
				t.Errorf("%s: %q answered %d, want %d", what, op, rec.Code, code)
			}
		}
		if rec := e.do(t, user, "GET", fshort+"/refs/edit", nil, hxReq); rec.Code != code {
			t.Errorf("%s: the editor answered %d, want %d", what, rec.Code, code)
		}
	}
	// as the finding's page: it is not there for her
	page := e.do(t, "eve", "GET", fpath, nil, nil).Code
	if page != http.StatusNotFound {
		t.Fatalf("outside the team: the page answered %d", page)
	}
	refused("outside the team", "eve", page)
	refused("a complete finding", "alice", http.StatusForbidden)
	if b := e.refsPanel(t, "alice", fpath); !strings.Contains(b, `<span class="slot w96 lockslot">`) || strings.Contains(b, "/refs/edit") {
		t.Errorf("a complete finding:\n%s", b)
	}
	if b := e.do(t, "alice", "GET", fshort+"/refs", nil, hxReq).Body.String(); !strings.Contains(b, "lockslot") {
		t.Errorf("a complete finding's refresh:\n%s", b)
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	refused("an archived engagement", "dora", http.StatusForbidden)
	if b := e.refsPanel(t, "dora", fpath); strings.Contains(b, "data-comment") || !strings.Contains(b, `<span class="slot w96"></span>`) || !strings.Contains(b, "lockslot") {
		t.Errorf("an archived finding:\n%s", b)
	}
	if e.commits(t) != before+1 { // the archive's own
		t.Errorf("%d commits", e.commits(t)-before)
	}
}

// A list the editor could not send back does not open it.
func TestRefsEditorOnlyOnAListItSends(t *testing.T) {
	e := setup(t)
	many := make([]string, maxEditorRefs+1)
	for i := range many {
		many[i] = "CWE-" + strconv.Itoa(i+1)
	}
	for what, v := range map[string]any{"a row too many": many, "a form over 2 MiB": []string{strings.Repeat("é", formMax/6)}} {
		e.refsByHand(t, v)
		if b := e.refsPanel(t, "alice", fpath); strings.Contains(b, "/refs/edit") || !strings.Contains(b, `<button type="button" class="btn ghost sm w96" disabled>Edit</button>`) {
			t.Errorf("%s: Edit is on", what)
		}
		if rec := e.do(t, "alice", "GET", fshort+"/refs/edit", nil, hxReq); rec.Code != http.StatusUnprocessableEntity || strings.Contains(rec.Body.String(), "<") {
			t.Errorf("%s: the editor opened: %d", what, rec.Code)
		}
	}
	e.refsByHand(t, many[:maxEditorRefs])
	if form := e.opened(t, "alice", "/refs/edit"); form.Get("ref_"+strconv.Itoa(maxEditorRefs-1)) != many[maxEditorRefs-1] {
		t.Error("the longest list is cut")
	}
}

// In the simple workflow every account edits, also a complete finding.
func TestRefsSimple(t *testing.T) {
	e := setupSimple(t)
	e.toCompleteSimple(t)
	form := e.opened(t, "ben", "/refs/edit")
	form.Set("ref_0", "cwe-89")
	if rec := e.do(t, "ben", "POST", fshort+"/refs", form, hxReq); rec.Code != 200 || e.lastCommit(t) != "ben|F-001: edit classification" {
		t.Fatalf("save %d, last %q", rec.Code, e.lastCommit(t))
	}
	if ref, _ := e.srv.Store.Finding("acme", fdir); ref.F.Meta.Status != "complete" {
		t.Errorf("status %s", ref.F.Meta.Status)
	}
}

// A template has the panel too, without Comment and live refresh. A finding
// made from it takes the list.
func TestTemplateRefs(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "sqli", "SQL injection")
	const at = "/templates/sqli"
	page := e.do(t, "alice", "GET", at, nil, nil).Body.String()
	if c, r, d := strings.Index(page, ` id="cvss"`), strings.Index(page, ` id="refs"`), strings.Index(page, ` id="s-description"`); c < 0 || r < c || d < r {
		t.Fatalf("not CVSS, Classification, Description: %d %d %d", c, r, d)
	}
	b := e.refsPanel(t, "alice", at)
	wantAll(t, "the panel", b, `<span class="slot w96"></span>`, `hx-get="`+at+`/refs/edit"`)
	if strings.Contains(b, "data-comment") || strings.Contains(b, "hx-trigger") {
		t.Errorf("Comment or a live refresh:\n%s", b)
	}
	old := editorForm(e.do(t, "alice", "GET", at+"/refs/edit", nil, hxReq).Body.String())
	old.Set("ref_0", "cwe-89")
	// without a session: the login, and nothing is written
	last := e.mainCommit(t)
	for _, c := range []struct {
		method, path string
		form         url.Values
	}{{"GET", at + "/refs", nil}, {"GET", at + "/refs/edit", nil}, {"POST", at + "/refs", old}} {
		if rec := e.do(t, "", c.method, c.path, c.form, nil); rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
			t.Errorf("%s %s without a session: %d to %q", c.method, c.path, rec.Code, rec.Header().Get("Location"))
		}
	}
	if got := e.mainCommit(t); got != last {
		t.Errorf("a Save without a session wrote %q", got)
	}
	rec := e.do(t, "alice", "POST", at+"/refs", old, hxReq)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), ">CWE-89</a>") || e.mainCommit(t) != "alice|templates: save sqli" {
		t.Fatalf("save %d, last %q\n%s", rec.Code, e.mainCommit(t), rec.Body.String())
	}
	old.Set("ref_0", "CWE-79")
	rec = e.do(t, "bob", "POST", at+"/refs", old, hxReq)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "The template changed since you read it") {
		t.Fatalf("a conflict: %d\n%s", rec.Code, rec.Body.String())
	}
	if rec := e.do(t, "alice", "GET", "/templates/nope/refs/edit", nil, hxReq); rec.Code != http.StatusNotFound {
		t.Errorf("no template: %d", rec.Code)
	}
	rec = e.do(t, "alice", "POST", "/e/acme/findings/new", url.Values{"title": {"SQLi in export"}, "mode": {"template"}, "template": {"sqli"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d", rec.Code)
	}
	if b := e.refsPanel(t, "alice", "/e/acme/f/002"); !strings.Contains(b, ">CWE-89</a>") {
		t.Errorf("the new finding:\n%s", b)
	}
}

// A comment on the panel links back to it, and the panel's Comment names it.
func TestRefsComment(t *testing.T) {
	e := setup(t)
	if b := e.refsPanel(t, "alice", fpath); !strings.Contains(b, `data-comment="Classification"`) {
		t.Fatalf("no Comment:\n%s", b)
	}
	if rec := e.do(t, "bob", "POST", fpath+"/chat", url.Values{"text": {"CWE-89, surely"}, "section": {"Classification"}}, nil); rec.Code >= 400 {
		t.Fatalf("comment %d %s", rec.Code, rec.Body.String())
	}
	list := between(e.do(t, "alice", "GET", fpath, nil, nil).Body.String(), ` id="chat"`, "</section>")
	wantAll(t, "the chat", list, `#s-classification`, "CWE-89, surely")
}

// The panel's two buttons keep their places, and its columns fit beside the
// chat: the table is 615px wide in a window of 1280 and about 374px in one of
// 1024, where the editor has the Remove column too. The widths on the screen
// are checked in a browser.
func TestRefsSlots(t *testing.T) {
	e := setup(t)
	slots := func(what string) {
		t.Helper()
		if b := between(e.refsPanel(t, "alice", fpath), `<div class="panel-tools">`, "</div>"); strings.Count(b, " w96") != 2 {
			t.Errorf("%s: the buttons:\n%s", what, b)
		}
	}
	slots("a draft")
	e.refsByHand(t, []string{strings.Repeat("a", formMax)})
	slots("a list too long")
	if err := withdrawOther(e.srv.Store, fdir, "dup", wDora); err != nil {
		t.Fatal(err)
	}
	slots("a withdrawn finding")
	css := stylesheet(t)
	px := func(re string) int {
		t.Helper()
		m := regexp.MustCompile(`(?m)` + re).FindStringSubmatch(css)
		if m == nil {
			t.Fatalf("no rule %s", re)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	kind, x := px(`^\.rtable th\.c-kind \{ width: (\d+)px; \}`), px(`^\.atable th\.c-x \{ width: (\d+)px; \}`)
	wide, narrow := px(`^\.rtable th\.c-refid \{ width: (\d+)px; \}`), px(`^@container \(width < 560px\) \{ \.rtable th\.c-refid \{ width: (\d+)px; \} \}`)
	if name := 615 - kind - wide - x; name < 240 {
		t.Errorf("Name gets %dpx of 615px in the editor", name)
	}
	if name := 374 - kind - narrow; name < 100 {
		t.Errorf("Name gets %dpx of 374px", name)
	}
	// CVE-2024-30940 is 14 characters of 7.8px (IBM Plex Mono at 13px), inside
	// the cell's 16px and, in the editor, the field's
	if narrow-32 < 110 {
		t.Errorf("an ID has %dpx", narrow-32)
	}
	wantAll(t, "style.css", css, "\n#refs { container-type: inline-size; }")
}

// Save all writes the list with the other editors in one commit. Left as it
// opened it writes nothing, also over a list changed since and over texts that
// are no IDs; a wrong ID comes back as its own Save draws it.
func TestSaveAllRefs(t *testing.T) {
	e := setup(t)
	title, form := e.opened(t, "alice", "/title/edit"), e.opened(t, "alice", "/refs/edit")
	title.Set("title", "Blind SQL injection")
	form.Set("ref_0", "nope")
	before := e.commits(t)
	save := func(code int, eds ...sent) string {
		t.Helper()
		rec := e.do(t, "alice", "POST", saveAll, allForm(eds...), hxReq)
		if rec.Code != code {
			t.Fatalf("%d, want %d:\n%s", rec.Code, code, rec.Body.String())
		}
		return rec.Body.String()
	}
	b := save(http.StatusBadRequest, sent{"title", title}, sent{"refs", form})
	if tags := oobTags(b); len(tags) != 1 || !strings.Contains(tags[0], `class="panel editing" id="refs"`) || !strings.Contains(b, ">reference 1: nope is not") || e.commits(t) != before {
		t.Fatalf("a wrong ID: %q\n%s", tags, b)
	}
	form.Set("ref_0", "cwe-89")
	b = save(200, sent{"title", title}, sent{"refs", form})
	if e.commits(t) != before+1 || e.lastCommit(t) != "alice|F-001: edit title, edit classification" || !strings.Contains(b, ">CWE-89</a>") {
		t.Fatalf("%d commits, last %q", e.commits(t)-before, e.lastCommit(t))
	}
	form = e.opened(t, "alice", "/refs/edit")
	e.setRefs(t, "CWE-79")
	before = e.commits(t)
	if b := save(200, sent{"refs", form}); e.commits(t) != before || !strings.Contains(b, ">CWE-79</a>") {
		t.Fatalf("untouched over a newer list:\n%s", b)
	}
	form.Set("ref_0", "CWE-20")
	save(http.StatusConflict, sent{"refs", form})
	e.refsByHand(t, "see\nbelow")
	form = e.opened(t, "alice", "/refs/edit")
	form.Set("ref_0", strings.ReplaceAll(form.Get("ref_0"), "\n", "")) // as a browser sends it
	before = e.commits(t)
	if save(200, sent{"refs", form}); e.commits(t) != before {
		t.Fatal("untouched over a text wrote")
	}
}

// Save as template keeps the IDs unless they are ticked under Strip.
func TestSaveAsTemplateRefs(t *testing.T) {
	e := setup(t)
	const box = `<input type="checkbox" name="strip" value="refs">`
	if b := e.do(t, "alice", "GET", fshort+"/template", nil, nil).Body.String(); strings.Contains(b, box) {
		t.Fatal("Strip offers a list that is not there")
	}
	e.setRefs(t, "CWE-89", "A03:2021")
	b := e.do(t, "alice", "GET", fshort+"/template", nil, nil).Body.String()
	wantAll(t, "Strip", b, box+`<span class="strong">Classification</span><span class="mono clip" title="CWE-89, A03:2021">CWE-89, A03:2021</span>`)
	for title, strip := range map[string][]string{"With IDs": {"details"}, "Without IDs": {"details", "refs"}} {
		if rec := e.do(t, "alice", "POST", fshort+"/template", url.Values{"title": {title}, "strip": strip}, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d", title, rec.Code)
		}
	}
	for slug, want := range map[string][]string{"with-ids": {"CWE-89", "A03:2021"}, "without-ids": nil} {
		tp, err := e.srv.Store.Template(slug)
		if err != nil {
			t.Fatal(err)
		}
		if got := tp.F.Meta.References.Items(); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", slug, got, want)
		}
	}
	// a title refused keeps the tick
	rec := e.do(t, "alice", "POST", fshort+"/template", url.Values{"title": {""}, "strip": {"refs"}}, nil)
	if !strings.Contains(rec.Body.String(), `name="strip" value="refs" checked>`) {
		t.Error("the tick is lost")
	}
}

// The Merge page counts the IDs that move; texts that are none stay.
func TestMergePageRefs(t *testing.T) {
	e := setup(t)
	if _, err := e.srv.Store.CreateFinding("acme", "SQL injection in export", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	e.refsByHand(t, []string{"CWE-89", "CWE-79", "see below"})
	b := e.do(t, "dora", "GET", fshort+"/merge", nil, nil).Body.String()
	wantAll(t, "the Merge page", b, `<tr><td>Affected assets</td><td class="num">0</td></tr><tr><td>Classification</td><td class="num">2</td></tr>`)
	if rec := e.do(t, "dora", "POST", fshort+"/merge", url.Values{"into": {"F-002"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("merge %d", rec.Code)
	}
	if p := e.refsPanel(t, "alice", "/e/acme/f/002"); strings.Count(p, "<tr><td>CWE</td>") != 2 || strings.Contains(p, "see below") {
		t.Errorf("the target:\n%s", p)
	}
}

// A Search row found by an ID says Classification and opens there; the
// findings list's box finds it too.
func TestSearchRowReferences(t *testing.T) {
	e := setup(t)
	e.setRefs(t, "CWE-89", "A03:2021")
	rows := between(e.searched(t, "alice", "?q=a03:2021"), "<tbody>", "</tbody>")
	if got := linksOf(rows); len(got) != 1 || got[0] != fshort+"#refs" {
		t.Errorf("links %q", got)
	}
	wantAll(t, "the row", rows, `<span class="mwhere">Classification</span><span class="mtext"><mark>A03:2021</mark></span>`)
	if b := e.do(t, "alice", "GET", "/e/acme?q=cwe-89", nil, nil).Body.String(); !strings.Contains(b, `id="row-`+fdir+`"`) {
		t.Error("the findings list does not find it")
	}
}

// The Inbox lists an open thread on the panel with a link to it.
func TestRefsThreadInInbox(t *testing.T) {
	e := setup(t)
	if _, err := e.srv.Store.PostChat("acme", fdir, chat.Message{Text: "which CWE?", Section: "Classification"}, wBob); err != nil {
		t.Fatal(err)
	}
	if b := e.do(t, "alice", "GET", "/inbox", nil, nil).Body.String(); !strings.Contains(b, "#s-classification") {
		t.Error("the Inbox has no link to the panel")
	}
}
