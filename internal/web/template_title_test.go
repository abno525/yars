package web

import (
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// titleRule is what a title that breaks the rule is told.
const titleRule = "the title must be one line of 1–200 characters"

// A template's title follows the rule of a finding's, in all three places that
// set it, and the two pages with a panel for it say so there.
func TestTemplateTitleRule(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.addTemplate(t, "hsts", "Missing HSTS")
	for _, bad := range []string{strings.Repeat("a", 201), "a\x00b", "a\x1b[31mb", "a\u2028b", " "} {
		if rec := e.do(t, "alice", "POST", "/templates/new", url.Values{"title": {bad}}, nil); rec.Code != http.StatusBadRequest || !strings.Contains(html.UnescapeString(rec.Body.String()), titleRule) {
			t.Errorf("New template, %.10q: %d %s", bad, rec.Code, rec.Body.String())
		}
		for _, at := range []string{"/templates/hsts", fshort + "/template"} {
			rec := e.do(t, "alice", "POST", at, url.Values{"title": {bad}, "severity": {"high"}}, nil)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `<span class="pstate error" title="`+titleRule+`">`+titleRule+`</span>`) {
				t.Errorf("%s, %.10q: %d %s", at, bad, rec.Code, between(rec.Body.String(), `<span class="pstate error"`, "</span>"))
			}
		}
	}
	if ts, err := st.Templates(); err != nil || len(ts) != 1 || ts[0].F.Meta.Title != "Missing HSTS" {
		t.Fatalf("templates %v, %v", ts, err)
	}
	// characters that turn the direction of a text are left out, as of a finding
	if rec := e.do(t, "alice", "POST", "/templates/new", url.Values{"title": {"a\u202eb"}}, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/templates/ab" {
		t.Fatalf("%d, at %q", rec.Code, rec.Header().Get("Location"))
	}
	if b, err := os.ReadFile(filepath.Join(e.dir, ".yars", "templates", "ab.md")); err != nil || !strings.Contains(string(b), "title: ab\n") {
		t.Fatalf("%v\n%s", err, b)
	}
	tplHas(t, "templates.html", `name="title" placeholder="Title" aria-label="New template title" required maxlength="200"`)
	tplHas(t, "template.html", `name="title" value="{{$t.Title}}" required maxlength="200">`)
	tplHas(t, "template_save.html", `name="title" value="{{.Tpl.Title}}" required maxlength="200">`)
}

// A longer title from before the rule stays, and the rest of its template can
// be changed, on its own panel too.
func TestTemplateKeepsALongTitle(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "bob", "POST", "/templates/new", url.Values{"title": {"HSTS"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d", rec.Code)
	}
	p := filepath.Join(e.dir, ".yars", "templates", "hsts.md")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 300)
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), "title: HSTS\n", "title: "+long+"\n", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	form := editorForm(e.do(t, "alice", "GET", "/templates/hsts/s/Impact/edit", nil, hxReq).Body.String())
	if rec := e.do(t, "alice", "POST", "/templates/hsts/s/Impact", with(form, "body", "Read on the wire."), hxReq); rec.Code != http.StatusOK {
		t.Fatalf("a section: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.do(t, "alice", "POST", "/templates/hsts", url.Values{"title": {long}, "severity": {"low"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("the severity: %d", rec.Code)
	}
	if tpl, err := e.srv.Store.Template("hsts"); err != nil || tpl.F.Meta.Title != long || tpl.F.Meta.Severity != "low" {
		t.Fatalf("%v, title %q, severity %q", err, tpl.F.Meta.Title, tpl.F.Meta.Severity)
	}
}
