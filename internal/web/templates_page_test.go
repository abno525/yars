package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

// A template has the Details panel of a finding: the configured rows, Edit
// (no Comment: a template has no chat), the editor with a base per row, a
// save that is one commit of the template, and a conflict that keeps what
// was typed. A finding made from the template takes its rows unchanged.
func TestTemplateDetails(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	page := e.do(t, "alice", "GET", "/templates/hsts", nil, nil).Body.String()
	panel := between(page, `<section class="panel" id="details" data-kpanel>`, "</section>")
	for _, want := range []string{`<h2 id="s-details">Details</h2>`, `<span class="slot w96"></span>`,
		`<button class="btn ghost sm w96" aria-keyshortcuts="E" data-kskip hx-get="/templates/hsts/details/edit" hx-target="#details" hx-swap="outerHTML">Edit</button>`,
		`<table class="kv details">`, `<th scope="row">Location</th>`, `<th scope="row">Business impact</th>`} {
		if !strings.Contains(panel, want) {
			t.Fatalf("the Details panel lacks %s:\n%s", want, page)
		}
	}
	if strings.Contains(panel, "data-comment") || strings.Contains(panel, "hx-trigger") {
		t.Fatalf("the Details panel has Comment or a live refresh:\n%s", panel)
	}
	if strings.Index(page, `id="details"`) > strings.Index(page, `id="s-description"`) {
		t.Fatal("Details is not above the sections")
	}
	ed := e.do(t, "alice", "GET", "/templates/hsts/details/edit", nil, nil).Body.String()
	if !strings.Contains(ed, `hx-post="/templates/hsts/details"`) || !strings.Contains(ed, `hx-get="/templates/hsts/details" hx-target="#details"`) {
		t.Fatalf("the editor:\n%s", ed)
	}
	form := formOf(ed)
	if form.Get("base:Location") == "" || !form.Has("row:Cause") {
		t.Fatalf("the editor form %v", form)
	}
	// a row changed meanwhile keeps its value; the row typed is saved
	if err := e.srv.Store.UpdateTemplateDetails("hsts", map[string]string{"Cause": "by MCP"}, nil, "", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	form.Set("row:Location", "every HTTPS response")
	rec := e.do(t, "alice", "POST", "/templates/hsts/details", form, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "every HTTPS response") || !strings.Contains(rec.Body.String(), `id="details"`) {
		t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
	}
	if got := e.mainCommit(t); got != "alice|templates: save hsts" {
		t.Fatalf("commit %q", got)
	}
	tp, _ := e.srv.Store.Template("hsts")
	if d := tp.F.Meta.Details; d["Location"] != "every HTTPS response" || d["Cause"] != "by MCP" {
		t.Fatalf("details %v", d)
	}
	// the same row, stale: a conflict that names the template
	form.Set("row:Location", "the login page")
	rec = e.do(t, "alice", "POST", "/templates/hsts/details", form, nil)
	again := formOf(rec.Body.String())
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "The template changed since you read it") || again.Get("row:Location") != "the login page" {
		t.Fatalf("stale row %d:\n%s", rec.Code, rec.Body.String())
	}
	if rec := e.do(t, "alice", "POST", "/templates/hsts/details", again, nil); rec.Code != http.StatusOK {
		t.Fatalf("keep mine %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", "/templates/hsts/details", nil, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "the login page") {
		t.Fatalf("the read panel %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", "/templates/nope/details/edit", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown template %d", rec.Code)
	}
	// a finding made from the template has its rows
	rec = e.do(t, "alice", "POST", "/e/acme/findings/new", url.Values{"title": {"HSTS on api"}, "mode": {"template"}, "template": {"hsts"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}
	ref, err := e.srv.Store.Finding("acme", "2")
	if err != nil {
		t.Fatal(err)
	}
	if d := ref.F.Meta.Details; d["Location"] != "the login page" || d["Cause"] != "by MCP" {
		t.Fatalf("the finding's details %v", d)
	}
}

// tplMeta is the Template panel's grid of a template page.
func tplMeta(t *testing.T, page string) string {
	t.Helper()
	if !strings.Contains(page, `<div class="fgrid tplmeta">`) {
		t.Fatalf("no Template panel:\n%s", page)
	}
	return between(page, `<div class="fgrid tplmeta">`, `<div class="pfoot flush">`)
}

// A template has the CVSS panel and calculator of a finding, in place of
// the raw "CVSS vector" field: Calculate, All reasons, reasons for any
// metric, Clear vector. The saved vector sets the severity, which the
// Template panel then shows instead of offering it; a finding made from the
// template takes the vector and every reason.
func TestTemplateCVSSCalculator(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "alice", "POST", "/templates/new", url.Values{"title": {"Open redirect"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d", rec.Code)
	}
	const at = "/templates/open-redirect"
	page := e.do(t, "alice", "GET", at, nil, nil).Body.String()
	if strings.Contains(page, `name="cvss"`) || strings.Contains(page, "CVSS vector") {
		t.Fatalf("the raw vector field is still there:\n%s", tplMeta(t, page))
	}
	panel := between(page, `<section class="panel cvss" id="cvss" data-kpanel>`, "</section>")
	for _, want := range []string{`<span class="slot w96"></span>`, `<button class="btn ghost sm w96" aria-keyshortcuts="E" data-kskip hx-get="` + at + `/cvss/edit" hx-target="#cvss" hx-swap="outerHTML">Calculate</button>`} {
		if !strings.Contains(panel, want) {
			t.Fatalf("the CVSS panel lacks %s:\n%s", want, page)
		}
	}
	// no Comment, no live refresh, and the severity is the Template panel's
	if strings.Contains(panel, "data-comment") || strings.Contains(panel, "hx-trigger") || strings.Contains(panel, "<select") {
		t.Fatalf("the CVSS panel:\n%s", panel)
	}
	if meta := tplMeta(t, page); !strings.Contains(meta, `<select name="severity">`) {
		t.Fatalf("no severity to pick without a vector:\n%s", meta)
	}
	ed := e.do(t, "alice", "GET", at+"/cvss/edit", nil, nil).Body.String()
	for _, want := range []string{`<form class="flush" hx-post="` + at + `/cvss" hx-target="#cvss" hx-swap="outerHTML" data-draft-via="` + at + `/cvss/calc" data-guard>`,
		`id="cvss-allreasons" class="btn ghost sm w128" aria-pressed="false" hx-post="` + at + `/cvss/calc"`, `hx-get="` + at + `/cvss" hx-target="#cvss"`} {
		if !strings.Contains(ed, want) {
			t.Fatalf("the editor lacks %s:\n%s", want, ed)
		}
	}
	// All reasons: a box for every metric
	form := formOf(ed)
	for k, v := range vecForm(map[string]string{"allreasons": "1"}) {
		form[k] = v
	}
	calc := e.do(t, "alice", "POST", at+"/cvss/calc", form, nil).Body.String()
	if n := strings.Count(reasonBoxes(calc), "<textarea"); n != 8 {
		t.Fatalf("%d reason boxes:\n%s", n, calc)
	}
	form = formOf(calc)
	for k, v := range vecForm(map[string]string{"allreasons": "1"}) {
		form[k] = v
	}
	// AV and PR are at the standard, AC and C are not
	form.Set("reason_AV", "reachable from the internet")
	form.Set("reason_PR", "no login")
	form.Set("reason_AC", "needs a race")
	form.Set("reason_C", "reads the session")
	rec := e.do(t, "alice", "POST", at+"/cvss", form, nil)
	b := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(b, `<table class="table reasons-view">`) || !strings.Contains(b, "reachable from the internet") {
		t.Fatalf("save %d:\n%s", rec.Code, b)
	}
	// the Template panel's severity and score follow, out of band
	if !strings.Contains(b, `id="tpl-sev" hx-swap-oob="true"`) || !strings.Contains(b, `id="tpl-score" hx-swap-oob="true"`) || strings.Contains(b, `id="sevpill"`) {
		t.Fatalf("the save's out-of-band part:\n%s", b)
	}
	if got := e.mainCommit(t); got != "alice|templates: save open-redirect" {
		t.Fatalf("commit %q", got)
	}
	const vec = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
	tp, _ := e.srv.Store.Template("open-redirect")
	want := map[string]string{"AV": "reachable from the internet", "PR": "no login", "AC": "needs a race", "C": "reads the session"}
	if m := tp.F.Meta; m.CVSS != vec || m.Severity != "high" || len(m.CVSSReasons) != 4 || m.CVSSReasons["AV"] != want["AV"] || m.CVSSReasons["PR"] != want["PR"] {
		t.Fatalf("meta %+v", m)
	}
	// with a vector the Template panel shows the severity it sets; a posted
	// one changes nothing
	page = e.do(t, "alice", "GET", at, nil, nil).Body.String()
	if meta := tplMeta(t, page); strings.Contains(meta, "<select") || !strings.Contains(meta, `<span class="flabel">Severity</span><span class="fvalue"><span class="tag sev-high">high</span>`) {
		t.Fatalf("the Template panel with a vector:\n%s", meta)
	}
	if rec := e.do(t, "alice", "POST", at, url.Values{"title": {"Open redirect"}, "severity": {"low"}, "cvss": {""}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("meta save %d", rec.Code)
	}
	if tp, _ := e.srv.Store.Template("open-redirect"); tp.F.Meta.Severity != "high" || tp.F.Meta.CVSS != vec {
		t.Fatalf("the meta save changed the severity or the vector: %+v", tp.F.Meta)
	}
	// a finding made from the template has the vector and every reason
	rec = e.do(t, "alice", "POST", "/e/acme/findings/new", url.Values{"title": {"Redirect on login"}, "mode": {"template"}, "template": {"open-redirect"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}
	ref, err := e.srv.Store.Finding("acme", "2")
	if err != nil {
		t.Fatal(err)
	}
	if m := ref.F.Meta; m.CVSS != vec || m.Severity != "high" || len(m.CVSSReasons) != 4 || m.CVSSReasons["AC"] != want["AC"] || m.CVSSReasons["C"] != want["C"] || m.CVSSReasons["AV"] != want["AV"] {
		t.Fatalf("the finding's CVSS %+v", m)
	}
	// Clear vector takes the reasons and keeps the severity, to pick again
	form = formOf(e.do(t, "alice", "GET", at+"/cvss/edit", nil, nil).Body.String())
	if !strings.Contains(e.do(t, "alice", "GET", at+"/cvss/edit", nil, nil).Body.String(), `name="action" value="clear"`) {
		t.Fatal("no Clear vector")
	}
	for k, v := range vecForm(nil) {
		form[k] = v
	}
	form.Set("action", "clear")
	if rec := e.do(t, "alice", "POST", at+"/cvss", form, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<select name="severity">`) {
		t.Fatalf("clear %d:\n%s", rec.Code, rec.Body.String())
	}
	if tp, _ := e.srv.Store.Template("open-redirect"); tp.F.Meta.CVSS != "" || len(tp.F.Meta.CVSSReasons) != 0 || tp.F.Meta.Severity != "high" {
		t.Fatalf("after the clear %+v", tp.F.Meta)
	}
	if rec := e.do(t, "alice", "POST", at, url.Values{"title": {"Open redirect"}, "severity": {"low"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("meta save %d", rec.Code)
	}
	if tp, _ := e.srv.Store.Template("open-redirect"); tp.F.Meta.Severity != "low" {
		t.Fatalf("no vector, the severity picked: %+v", tp.F.Meta)
	}
	if rec := e.do(t, "alice", "GET", "/templates/nope/cvss/edit", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown template %d", rec.Code)
	}
}

// The template page keeps its fixed widths with a vector and without: the
// Template panel's three cells (Title, Severity, Score) in fixed columns,
// the 96 px panel buttons with an empty slot where a finding has Comment,
// and the 128 px History and Delete.
func TestTemplatePageFixedWidths(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header") // with a vector
	e.do(t, "alice", "POST", "/templates/new", url.Values{"title": {"Open redirect"}}, nil)
	css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String()
	if !strings.Contains(css, ".fgrid.tplmeta { grid-template-columns: minmax(0, 2fr) minmax(0, 1fr) minmax(0, 1fr); }") {
		t.Fatalf(".fgrid.tplmeta: %q", between(css, ".fgrid.tplmeta {", "}"))
	}
	for _, slug := range []string{"hsts", "open-redirect"} {
		page := e.do(t, "alice", "GET", "/templates/"+slug, nil, nil).Body.String()
		meta := tplMeta(t, page)
		title, sev, score := strings.Index(meta, `<label class="field">Title<input name="title"`), strings.Index(meta, `id="tpl-sev"`), strings.Index(meta, `<div class="field" id="tpl-score"><span class="flabel">Score</span>`)
		if title < 0 || sev < title || score < sev || strings.Count(meta, `class="field"`) != 3 {
			t.Errorf("%s: the Template panel's cells:\n%s", slug, meta)
		}
		for _, want := range []string{`<button class="btn save sm w96">Save</button>`, `<a class="btn secondary w128" href="/templates/` + slug + `/history" aria-keyshortcuts="Shift+H">History</a>`,
			`<button class="btn danger w128" data-confirm="Delete template?">Delete</button>`} {
			if !strings.Contains(page, want) {
				t.Errorf("%s lacks %s", slug, want)
			}
		}
		for _, id := range []string{`id="details"`, `id="cvss"`, `id="refs"`, `id="s-description"`} {
			if !strings.Contains(page, id) {
				t.Fatalf("%s: no panel %s", slug, id)
			}
			sec := between(page, id, "</section>")
			if !strings.Contains(sec, `<span class="slot w96"></span>`) || strings.Count(sec, "w96") != 2 || strings.Contains(sec, "data-comment") {
				t.Errorf("%s: the panel %s:\n%s", slug, id, sec)
			}
		}
		noInline(t, slug, page)
	}
}

// navOf is the top bar's nav of a page.
func navOf(t *testing.T, b string) string {
	t.Helper()
	if !strings.Contains(b, `<nav class="nav">`) {
		t.Fatalf("no top bar nav:\n%s", b)
	}
	return between(b, `<nav class="nav">`, "</nav>")
}

// Every account has Templates in the top bar, between Inbox and Admin, in
// both workflows; it has no key of its own (t starts the team board's t b).
// It is lit on the templates list, a template and its history, and nowhere
// else.
func TestTemplatesNavLink(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	const off, on = `<a class="" href="/templates">Templates</a>`, `<a class="on" href="/templates">Templates</a>`
	for _, u := range []string{"alice", "bob", "carol", "dora"} {
		nav := navOf(t, e.do(t, u, "GET", "/e/acme", nil, nil).Body.String())
		in, tp := strings.Index(nav, `id="inbox-nav"`), strings.Index(nav, off)
		if tp < 0 || tp < in {
			t.Fatalf("%s: no Templates after Inbox:\n%s", u, nav)
		}
		if a := strings.Index(nav, `href="/admin"`); u == "dora" && a < tp {
			t.Fatalf("%s: Admin is not after Templates:\n%s", u, nav)
		}
	}
	for _, path := range []string{"/templates", "/templates/hsts", "/templates/hsts/history"} {
		nav := navOf(t, e.do(t, "alice", "GET", path, nil, nil).Body.String())
		if !strings.Contains(nav, on) || strings.Count(nav, `class="on"`) != 1 {
			t.Errorf("%s: Templates is not the one lit item:\n%s", path, nav)
		}
	}
	for _, path := range []string{"/e/acme", fshort, "/inbox", "/settings"} {
		if nav := navOf(t, e.do(t, "alice", "GET", path, nil, nil).Body.String()); strings.Contains(nav, on) {
			t.Errorf("%s lights Templates", path)
		}
	}
	s := setupSimple(t)
	for _, u := range []string{"anna", "ben"} {
		if nav := navOf(t, s.do(t, u, "GET", "/e/acme", nil, nil).Body.String()); !strings.Contains(nav, off) {
			t.Errorf("simple workflow, %s: no Templates:\n%s", u, nav)
		}
	}
}

// Every account writes templates: a pentester makes one with New template,
// changes its title, severity and a section, saves a finding as a template
// from the finding's More menu, and deletes a template.
func TestPentesterWritesTemplates(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	if b := e.do(t, "alice", "GET", "/templates", nil, nil).Body.String(); !strings.Contains(b, `action="/templates/new"`) || strings.Contains(b, `class="slot w152"`) {
		t.Fatalf("no New template for a pentester:\n%s", between(b, `<div class="actions">`, "</div>"))
	}
	rec := e.do(t, "alice", "POST", "/templates/new", url.Values{"title": {"Open redirect"}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/templates/open-redirect" {
		t.Fatalf("create %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	b := e.do(t, "alice", "GET", "/templates/open-redirect", nil, nil).Body.String()
	for _, want := range []string{`action="/templates/open-redirect"`, `action="/templates/open-redirect/delete"`, `hx-get="/templates/open-redirect/s/Description/edit"`} {
		if !strings.Contains(b, want) {
			t.Fatalf("the template page lacks %s for a pentester:\n%s", want, b)
		}
	}
	if rec := e.do(t, "alice", "POST", "/templates/open-redirect", url.Values{"title": {"Open redirect on login"}, "severity": {"medium"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("meta save %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(t, "alice", "GET", "/templates/open-redirect/s/Description/edit", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("section editor %d", rec.Code)
	}
	tp, _ := st.Template("open-redirect")
	body, _ := tp.F.Section("Description")
	if rec := e.do(t, "alice", "POST", "/templates/open-redirect/s/Description", url.Values{"body": {"The login page follows next=."}, "base": {store.BodyHash(body)}}, nil); rec.Code != http.StatusOK {
		t.Fatalf("section save %d %s", rec.Code, rec.Body.String())
	}
	tp, _ = st.Template("open-redirect")
	if d, _ := tp.F.Section("Description"); tp.F.Meta.Title != "Open redirect on login" || tp.F.Meta.Severity != "medium" || !strings.Contains(d, "next=") {
		t.Fatalf("template %+v %q", tp.F.Meta, d)
	}
	// Save as template, from the More menu of a finding
	row := titleActions(t, e.do(t, "alice", "GET", fpath, nil, nil).Body.String())
	if menu := between(row, `<details class="pop more">`, "</details>"); !strings.Contains(menu, `href="/e/acme/f/001/template">Save as template</a>`) {
		t.Fatalf("a pentester's More menu:\n%s", row)
	}
	if rec := e.do(t, "alice", "GET", fshort+"/template", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("Save as template form %d", rec.Code)
	}
	rec = e.do(t, "alice", "POST", fshort+"/template", url.Values{"title": {"SQL injection"}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/templates/sql-injection" {
		t.Fatalf("Save as template %d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if rec := e.do(t, "alice", "POST", "/templates/open-redirect/delete", nil, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete %d", rec.Code)
	}
	if _, err := st.Template("open-redirect"); err == nil {
		t.Fatal("the template is still there")
	}
}
