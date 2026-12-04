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
