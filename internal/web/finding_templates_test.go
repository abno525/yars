package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// addTemplate stores a template with a description and a low severity.
func (e *env) addTemplate(t *testing.T, slug, title string) {
	t.Helper()
	st := e.srv.Store
	err := st.SaveTemplate(slug, e.authorOf(wDora), func(*finding.Finding) (*finding.Finding, error) {
		f := st.NewTemplate(title)
		f.SetSection("Description", "The server does not send "+title+".")
		if err := f.SetMeta("cvss", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"); err != nil {
			return nil, err
		}
		return f, f.SetMeta("severity", "low")
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The bar over the templates list bottom-aligns its items (.filterbar, made
// for Activity's labelled fields): the "N of M" count is a 40px slot whose
// text is centred, level with the 40px search field and Search beside it,
// not resting on their bottom edge.
func TestTemplatesCountLevel(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "missing-hsts", "Missing HSTS")
	b := e.do(t, "dora", "GET", "/templates", nil, nil).Body.String()
	bar := between(b, `<form class="filterbar" method="get" action="/templates">`, "</form>")
	if !strings.Contains(bar, `<span class="mono slot">1 of 1</span>`) {
		t.Fatalf("templates bar:\n%s", bar)
	}
	css := styleSheet(t)
	css.want(t, ".filterbar", "align-items: flex-end")
	css.want(t, ".slot", "display: inline-flex", "align-items: center", "min-height: 40px")
}

// A template shows its version, owner (who made it) and last edit from
// git; History lists every version.
func TestTemplateOwnerAndVersions(t *testing.T) {
	e := setupSerial(t) // counts git processes
	if rec := e.do(t, "bob", "POST", "/templates/new", url.Values{"title": {"SQL injection"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d", rec.Code)
	}
	if rec := e.do(t, "dora", "POST", "/templates/sql-injection", url.Values{"title": {"SQL injection"}, "severity": {"high"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d %s", rec.Code, rec.Body.String())
	}
	// the day of the last edit, as the page writes a time: UTC, in an element
	// the browser fills with the viewer's day
	today := `<time datetime="[0-9T:-]+Z" data-t="day">(` + time.Now().UTC().Format("2006-01-02") + `|` + time.Now().UTC().Add(-time.Minute).Format("2006-01-02") + `)</time>`
	b := e.do(t, "alice", "GET", "/templates", nil, nil).Body.String()
	for _, want := range []string{`<span class="tplver mono">v2</span>`, ">Last edited</th>", ">Owner</th>", `<td class="owner" title="bob">bob</td>`} {
		if !strings.Contains(b, want) {
			t.Fatalf("list lacks %q:\n%s", want, b)
		}
	}
	if !regexp.MustCompile(`<td class="mono edited">` + today + ` · dora</td>`).MatchString(b) {
		t.Fatalf("list lacks the last edit:\n%s", between(b, "<tbody", "</tbody>"))
	}
	noInline(t, "templates", b)
	p := e.do(t, "alice", "GET", "/templates/sql-injection", nil, nil).Body.String()
	if !regexp.MustCompile(`Used 0 · dora · ` + today).MatchString(p) {
		t.Fatalf("template page lacks the last edit:\n%s", p)
	}
	for _, want := range []string{`<span class="idchip" id="tpl-ver">v2</span>`, `<a class="btn secondary w128" href="/templates/sql-injection/history" aria-keyshortcuts="Shift+H">History</a>`, "Owner bob"} {
		if !strings.Contains(p, want) {
			t.Fatalf("template page lacks %q:\n%s", want, p)
		}
	}
	rec := e.do(t, "alice", "GET", "/templates/sql-injection/history", nil, nil)
	h := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("history %d", rec.Code)
	}
	for _, want := range []string{"<thead>", ">Version</th>", ">Date</th>", ">Author</th>", ">Change</th>", ">v2</td>", ">v1</td>", "templates: save sql-injection"} {
		if !strings.Contains(h, want) {
			t.Fatalf("history lacks %q:\n%s", want, h)
		}
	}
	if strings.Index(h, ">v2</td>") > strings.Index(h, ">v1</td>") {
		t.Fatal("history not newest first")
	}
	noInline(t, "template history", h)
	if rec := e.do(t, "alice", "GET", "/templates/nope/history", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown template history %d", rec.Code)
	}
	// the list reads git once per change of the main repo
	before := gitrepo.Spawned()
	e.do(t, "alice", "GET", "/templates", nil, nil)
	if n := gitrepo.Spawned() - before; n != 0 {
		t.Fatalf("%d git processes for the templates page", n)
	}
}

// The version and the last edit in a template's head come with the answer to
// each save of a part, which draws only its own panel.
func TestTemplateHeadFollowsASave(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	page := e.do(t, "alice", "GET", "/templates/hsts", nil, nil).Body.String()
	wantAll(t, "the page", page, `<span class="idchip" id="tpl-ver">v1</span>`, `<span class="mono usedcount" id="tpl-used" title="hsts">Owner dora · Used 0 · dora · `)
	for i, c := range []struct{ user, part, field, value string }{
		{"alice", "/s/Description", "body", "Send HSTS."},
		{"bob", "/details", "row:Location", "every response"},
		{"alice", "/cvss", "paste", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
		{"bob", "/refs", "ref_0", "CWE-319"},
	} {
		at := "/templates/hsts" + c.part
		form := with(editorForm(e.do(t, c.user, "GET", at+"/edit", nil, hxReq).Body.String()), c.field, c.value)
		rec := e.do(t, c.user, "POST", at, form, hxReq)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d\n%s", c.part, rec.Code, rec.Body.String())
		}
		wantAll(t, "the answer of "+c.part, rec.Body.String(), `<span class="idchip" id="tpl-ver" hx-swap-oob="true">v`+strconv.Itoa(i+2)+`</span>`,
			`<span class="mono usedcount" id="tpl-used" hx-swap-oob="true" title="hsts">Owner dora · Used 0 · `+c.user+` · `)
	}
	// a finding has no such head
	form := with(editorForm(e.do(t, "alice", "GET", fshort+"/refs/edit", nil, hxReq).Body.String()), "ref_0", "CWE-319")
	if b := e.do(t, "alice", "POST", fshort+"/refs", form, hxReq).Body.String(); !strings.Contains(b, ">CWE-319</a>") || strings.Contains(b, "tpl-ver") {
		t.Fatalf("a finding's panel:\n%s", b)
	}
}

// A template's History says how many findings came from each version.
func TestTemplateHistoryUsed(t *testing.T) {
	e := setup(t)
	e.templated(t, wAlice)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	b := e.do(t, "alice", "GET", "/templates/missing-hsts/history", nil, nil).Body.String()
	if !strings.Contains(b, `<th class="c-num">Used</th><th class="c-hash">Commit</th>`) {
		t.Fatalf("no Used column:\n%s", between(b, "<thead>", "</thead>"))
	}
	for ver, want := range map[string]string{">v1</td>": `<td class="num"><span class="badge">1</span></td>`, ">v2</td>": `<td class="num"><span class="badge0">0</span></td>`} {
		if row := between(b, ver, "</tr>"); !strings.Contains(row, want) {
			t.Errorf("%s: %s", ver, row)
		}
	}
	styleSheet(t).want(t, ".tplhist th.c-num", "width: 88px")
}

func TestTemplatesPage(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "missing-hsts", "Missing HSTS header")
	e.srv.Store.CreateFindingFrom("acme", "HSTS on api", "missing-hsts", e.authorOf(wAlice))
	// everyone reads
	rec := e.do(t, "alice", "GET", "/templates", nil, nil)
	b := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(b, "Missing HSTS header") || !strings.Contains(b, `class="tag sev-low"`) || !strings.Contains(b, "<th") {
		t.Fatalf("code %d:\n%s", rec.Code, b)
	}
	if !strings.Contains(b, `<span class="badge">1</span>`) {
		t.Fatalf("usage badge missing:\n%s", b)
	}
	noInline(t, "templates", b)
	// every account gets New template, a pentester too
	for _, u := range []string{"alice", "bob"} {
		if b := e.do(t, u, "GET", "/templates", nil, nil).Body.String(); !strings.Contains(b, `action="/templates/new"`) || strings.Contains(b, `class="slot w152"`) {
			t.Fatalf("%s lacks New template:\n%s", u, b)
		}
	}
	rec = e.do(t, "bob", "POST", "/templates/new", url.Values{"title": {"Open redirect"}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/templates/open-redirect" {
		t.Fatalf("create %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := e.srv.Store.Template("open-redirect"); err != nil {
		t.Fatal(err)
	}
}

func TestTemplateEdit(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	b := e.do(t, "dora", "GET", "/templates/hsts", nil, nil).Body.String()
	if !strings.Contains(b, `hx-get="/templates/hsts/s/Description/edit"`) || !strings.Contains(b, `value="Missing HSTS header"`) {
		t.Fatalf("editor page:\n%s", b)
	}
	noInline(t, "template edit", b)
	// a pentester edits too
	if b := e.do(t, "alice", "GET", "/templates/hsts", nil, nil).Body.String(); !strings.Contains(b, "/s/Description/edit") || !strings.Contains(b, `action="/templates/hsts"`) {
		t.Fatalf("pentester cannot edit:\n%s", b)
	}
	if rec := e.do(t, "alice", "GET", "/templates/hsts/s/Description/edit", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("pentester editor %d", rec.Code)
	}
	ed := e.do(t, "dora", "GET", "/templates/hsts/s/Description/edit", nil, nil).Body.String()
	if !strings.Contains(ed, `hx-post="/templates/hsts/s/Description"`) || !strings.Contains(ed, `hx-post="/preview"`) {
		t.Fatalf("section editor:\n%s", ed)
	}
	tp, _ := e.srv.Store.Template("hsts")
	body, _ := tp.F.Section("Description")
	rec := e.do(t, "dora", "POST", "/templates/hsts/s/Description", url.Values{"body": {"Send HSTS."}, "base": {store.BodyHash(body)}}, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Send HSTS.") {
		t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
	}
	if rec := e.do(t, "dora", "POST", "/templates/hsts/s/Description", url.Values{"body": {"x"}, "base": {store.BodyHash(body)}}, nil); rec.Code != http.StatusConflict {
		t.Fatalf("stale save %d", rec.Code)
	}
	// the title; the vector sets the severity, and the form writes no vector
	// (the CVSS panel does)
	rec = e.do(t, "dora", "POST", "/templates/hsts", url.Values{"title": {"HSTS missing"}, "severity": {"medium"}, "cvss": {""}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("meta save %d %s", rec.Code, rec.Body.String())
	}
	tp, _ = e.srv.Store.Template("hsts")
	if tp.F.Meta.Title != "HSTS missing" || tp.F.Meta.Severity != "low" || tp.F.Meta.CVSS != "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N" {
		t.Fatalf("meta %+v", tp.F.Meta)
	}
	if rec := e.do(t, "dora", "POST", "/templates/hsts", url.Values{"title": {"x"}, "severity": {"huge"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad severity %d", rec.Code)
	}
	if rec := e.do(t, "dora", "POST", "/templates/hsts", url.Values{"title": {""}}, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Title: one line") {
		t.Fatalf("no title %d", rec.Code)
	}
	if rec := e.do(t, "dora", "POST", "/templates/hsts/delete", nil, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete %d", rec.Code)
	}
	if rec := e.do(t, "dora", "GET", "/templates/hsts", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("after delete %d", rec.Code)
	}
}

// A template's CVSS editor takes a CVSS:3.0 vector as the 3.1 vector of the
// same metrics, as a finding's does, and says so: after Apply, and in the
// panel after a Save that took the paste; a 3.1 vector says nothing.
func TestTemplateCVSS30IsSaid(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	const said = `<p class="error">CVSS:3.0 vector, stored as CVSS:3.1</p>`
	save := func(vec string) string {
		t.Helper()
		form := formOf(e.do(t, "dora", "GET", "/templates/hsts/cvss/edit", nil, nil).Body.String())
		form.Set("paste", vec)
		if b := e.do(t, "dora", "POST", "/templates/hsts/cvss/calc", form, nil).Body.String(); strings.Contains(b, footSays(said30)) != strings.HasPrefix(vec, "CVSS:3.0/") {
			t.Fatalf("Apply of %s:\n%s", vec, b)
		}
		rec := e.do(t, "dora", "POST", "/templates/hsts/cvss", form, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("save of %s: %d %s", vec, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	b := save("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	if tp, _ := e.srv.Store.Template("hsts"); tp.F.Meta.CVSS != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Fatalf("stored %q", tp.F.Meta.CVSS)
	}
	if !strings.Contains(b, said) {
		t.Fatalf("the panel does not say the vector is rewritten:\n%s", b)
	}
	// the read panel drawn again says nothing
	if b := e.do(t, "dora", "GET", "/templates/hsts/cvss", nil, nil).Body.String(); strings.Contains(b, "stored as") {
		t.Fatal("said a second time")
	}
	if b := save("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H"); strings.Contains(b, "stored as") {
		t.Fatal("a 3.1 vector is commented")
	}
}

func TestSaveFindingAsTemplate(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	st.UpdateSection("acme", fdir, "Description", "The login form builds SQL from input.", "", e.authorOf(wAlice))
	st.UpdateDetails("acme", fdir, map[string]string{"Location": "https://acme.example/login"}, "", e.authorOf(wAlice))
	st.UpdateSeverity("acme", fdir, "high", "", e.authorOf(wAlice))
	if err := st.SetCoAuthors("acme", fdir, "", []string{"dora"}, wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFinders("acme", fdir, "", []string{"bob"}, wAlice); err != nil {
		t.Fatal(err)
	}
	// the finding page offers it to every account
	for _, u := range []string{"alice", "bob"} {
		if b := e.do(t, u, "GET", fshort, nil, nil).Body.String(); !strings.Contains(b, `href="`+fshort+`/template"`) {
			t.Fatalf("%s lacks Save as template:\n%s", u, b)
		}
	}
	if rec := e.do(t, "alice", "GET", fshort+"/template", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("pentester form %d", rec.Code)
	}
	b := e.do(t, "bob", "GET", fshort+"/template", nil, nil).Body.String()
	if !strings.Contains(b, `value="SQL injection"`) || !strings.Contains(b, `name="strip"`) {
		t.Fatalf("form:\n%s", b)
	}
	noInline(t, "save as template", b)
	rec := e.do(t, "bob", "POST", fshort+"/template", url.Values{"title": {"SQL injection"}, "strip": {"details"}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/templates/sql-injection" {
		t.Fatalf("save %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	tp, err := st.Template("sql-injection")
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := tp.F.Section("Description"); !strings.Contains(d, "builds SQL") || tp.F.Meta.Severity != "high" || len(tp.F.Meta.Details) != 0 || tp.F.Meta.ID != "" || tp.F.Meta.Author != "" || strings.Contains(string(tp.F.Bytes()), "co_authors") || strings.Contains(string(tp.F.Bytes()), "found_by") {
		t.Fatalf("template %+v", tp.F.Meta)
	}
	// an existing name is refused
	if rec := e.do(t, "bob", "POST", fshort+"/template", url.Values{"title": {"SQL injection"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate %d", rec.Code)
	}
	// another title with the same slug gets a free one
	rec = e.do(t, "bob", "POST", fshort+"/template", url.Values{"title": {"SQL injection!"}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/templates/sql-injection-2" {
		t.Fatalf("same slug %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	// a retest's copy leaves its result behind
	e.retestOfTest(t, "rt")
	if err := st.SetRetestResult("rt", fdir, "fixed", wDora); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "bob", "POST", "/e/rt/f/001/template", url.Values{"title": {"From a retest"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("a retest's copy %d %s", rec.Code, rec.Body.String())
	}
	if tp, err := st.Template("from-a-retest"); err != nil || strings.Contains(string(tp.F.Bytes()), "retest_result") {
		t.Fatalf("a retest's copy: %v\n%s", err, tp.F.Bytes())
	}
}

// A template made from a finding that came from one names neither that
// template nor its version; the references stay.
func TestSaveTemplatedFindingAsTemplate(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.addTemplate(t, "missing-hsts", "Missing HSTS")
	ref, err := st.CreateFindingFrom("acme", "HSTS on api", "missing-hsts", e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateReferences("acme", ref.Dir, []string{"CWE-319"}, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	if ref, _ = st.Finding("acme", ref.Dir); ref.F.Meta.Extra[store.TemplateCommitKey] == nil {
		t.Fatalf("no version recorded:\n%s", ref.F.Bytes())
	}
	if rec := e.do(t, "bob", "POST", "/e/acme/f/002/template", url.Values{"title": {"HSTS again"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d %s", rec.Code, rec.Body.String())
	}
	tp, err := st.Template("hsts-again")
	if err != nil {
		t.Fatal(err)
	}
	if m := tp.F.Meta; m.Extra[store.TemplateKey] != nil || m.Extra[store.TemplateCommitKey] != nil || len(m.References.Items()) != 1 {
		t.Fatalf("template:\n%s", tp.F.Bytes())
	}
}

// A template takes no override: with the vector kept it has the rating, with
// the vector left out the severity the finding shows, and never the reason,
// which is about that finding.
func TestSaveOverriddenAsTemplate(t *testing.T) {
	e := setup(t)
	e.override(t, "medium", "lab host")
	for _, c := range []struct {
		title, slug, strip, sev, vector string
	}{
		{"With the vector", "with-the-vector", "details", "critical", vec98},
		{"Without the vector", "without-the-vector", "cvss", "medium", ""},
	} {
		if rec := e.do(t, "bob", "POST", fshort+"/template", url.Values{"title": {c.title}, "strip": {c.strip}}, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: save %d %s", c.title, rec.Code, rec.Body.String())
		}
		tp, err := e.srv.Store.Template(c.slug)
		if err != nil {
			t.Fatal(err)
		}
		if m := tp.F.Meta; m.Severity != c.sev || m.CVSS != c.vector || strings.Contains(string(tp.F.Bytes()), "severity_reason") {
			t.Fatalf("%s:\n%s", c.title, tp.F.Bytes())
		}
	}
	e.wantSeverity(t, "the finding", "medium", "lab host")

	rec := e.do(t, "alice", "POST", "/e/acme/findings/new", url.Values{"title": {"SQL injection on api"}, "mode": {"template"}, "template": {"with-the-vector"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("new finding %d %s", rec.Code, rec.Body.String())
	}
	ref, err := e.srv.Store.Finding("acme", "2")
	if err != nil {
		t.Fatal(err)
	}
	if m := ref.F.Meta; m.Title != "SQL injection on api" || m.Severity != "critical" || m.SeverityReason != "" {
		t.Fatalf("the new finding: %+v", m)
	}
}

func TestNewFindingFromTemplate(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "missing-hsts", "Missing HSTS header")
	e.addTemplate(t, "verbose-errors", "Verbose error pages")
	b := e.do(t, "alice", "GET", "/e/acme/findings/new", nil, nil).Body.String()
	// a new finding starts Blank (the first template stays picked for a
	// switch to Template); Create and Cancel sit above the preview
	for _, want := range []string{`name="mode" value="template"><span>Template`, `name="mode" value="blank" checked`, `name="q"`, "<th", "Missing HSTS header", "Verbose error pages", `class="tplpreview`, `class="btn secondary w128"`, `class="btn primary w128"`, `>2 of 2</span>`} {
		if !strings.Contains(b, want) {
			t.Fatalf("missing %q:\n%s", want, b)
		}
	}
	if c, p := strings.Index(b, `class="btn primary w128">Create<`), strings.Index(b, `class="tplpreview`); c < 0 || c > p {
		t.Errorf("Create is not above the preview (%d, %d)", c, p)
	}
	noInline(t, "new finding", b)
	// search narrows the list; the chosen one previews; a named template
	// starts from Template
	b = e.do(t, "alice", "GET", "/e/acme/findings/new?q=hsts&t=missing-hsts", nil, nil).Body.String()
	if strings.Contains(b, "Verbose error pages") || !strings.Contains(b, `value="missing-hsts" checked`) || !strings.Contains(b, "The server does not send Missing HSTS header.") ||
		!strings.Contains(b, `name="mode" value="template" checked`) {
		t.Fatalf("search/preview:\n%s", b)
	}
	if b := e.do(t, "alice", "GET", "/e/acme/findings/new?mode=template", nil, nil).Body.String(); !strings.Contains(b, `name="mode" value="template" checked`) {
		t.Errorf("?mode=template does not start from Template")
	}
	frag := e.do(t, "alice", "GET", "/e/acme/findings/new/templates?q=verbose", nil, map[string]string{"HX-Request": "true"}).Body.String()
	if strings.Contains(frag, "<html") || strings.Contains(frag, "Missing HSTS") || !strings.Contains(frag, "Verbose error pages") {
		t.Fatalf("list fragment:\n%s", frag)
	}
	pv := e.do(t, "alice", "GET", "/e/acme/findings/new/preview?t=verbose-errors", nil, map[string]string{"HX-Request": "true"}).Body.String()
	if strings.Contains(pv, "<html") || !strings.Contains(pv, "Verbose error pages.") {
		t.Fatalf("preview fragment:\n%s", pv)
	}
	rec := e.do(t, "alice", "POST", "/e/acme/findings/new", url.Values{"title": {"HSTS on api"}, "mode": {"template"}, "template": {"missing-hsts"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}
	ref, err := e.srv.Store.Finding("acme", "2")
	if err != nil {
		t.Fatal(err)
	}
	if ref.F.Meta.Extra["template"] != "missing-hsts" || ref.F.Meta.Severity != "low" {
		t.Fatalf("meta %+v", ref.F.Meta)
	}
	// blank ignores a picked template
	e.do(t, "alice", "POST", "/e/acme/findings/new", url.Values{"title": {"Plain"}, "mode": {"blank"}, "template": {"missing-hsts"}}, nil)
	if ref, _ := e.srv.Store.Finding("acme", "3"); ref.F.Meta.Extra["template"] != nil {
		t.Fatalf("blank used the template: %+v", ref.F.Meta)
	}
	if rec := e.do(t, "alice", "POST", "/e/acme/findings/new", url.Values{"title": {"x"}, "mode": {"template"}, "template": {"nope"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown template %d", rec.Code)
	}
}
