package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// asksTemplate is the template missing-hsts with placeholders in Impact.
func (e *env) asksTemplate(t *testing.T) {
	t.Helper()
	e.addTemplate(t, "missing-hsts", "Missing HSTS")
	e.saveTpl(t, "Impact", "{{title}}: {{host}} at {{url}}.")
}

const newURL = "/e/acme/findings/new"

func filledForm(host, link string) url.Values {
	return url.Values{"title": {"HSTS on api"}, "mode": {"template"}, "template": {"missing-hsts"}, "host": {host}, "url": {link}}
}

// The template panel asks for the host and the URL, in either mode; a refusal
// keeps both.
func TestNewFindingPlaceholders(t *testing.T) {
	e := setup(t)
	e.asksTemplate(t)
	row := func(b string) string { return between(b, `<div class="tplfill flush">`, "</div>") }
	for _, mode := range []string{"template", "blank"} {
		b := e.do(t, "alice", "GET", newURL+"?mode="+mode, nil, nil).Body.String()
		wantAll(t, mode, row(b), `<label class="field">Host<input name="host" value="" maxlength="2000"></label>`, `<label class="field">URL<input name="url" value="" maxlength="2000"></label>`)
		if strings.Index(b, `class="tplfill`) < strings.Index(b, `class="tplbar`) || strings.Index(b, `class="tplfill`) > strings.Index(b, `id="tpllist"`) {
			t.Errorf("%s: the row is not between the bar and the list", mode)
		}
		noInline(t, "new finding", b)
	}
	styleSheet(t).want(t, ".newf:has(input[name=mode][value=blank]:checked) .tplfill", "opacity: 0.4", "pointer-events: none")

	for name, c := range map[string]struct{ title, host, link, says string }{
		"a URL without a scheme": {"HSTS on api", "<api>", "api/x", "URL needs a scheme and host"},
		"two lines":              {"HSTS on api", "a\nb", "https://api/x", "one line, at most 2000 characters"},
	} {
		form := filledForm(c.host, c.link)
		rec := e.do(t, "alice", "POST", newURL, form, nil)
		b := rec.Body.String()
		if rec.Code != http.StatusBadRequest || !strings.Contains(b, `<p class="error" title="`+c.says+`">`+c.says+`</p>`) {
			t.Errorf("%s: %d %s", name, rec.Code, between(b, `<div class="errslot">`, "</div>"))
		}
		if name != "two lines" {
			wantAll(t, name, row(b), `value="&lt;api&gt;"`, `value="api/x"`)
			wantAll(t, name, b, `value="template" checked`, `value="missing-hsts" checked`)
		}
	}
	form := filledForm("", "")
	form.Set("title", "## x")
	if rec := e.do(t, "alice", "POST", newURL, form, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `<p class="error" title="Impact: level-2 headings`) {
		t.Errorf("a heading: %d", rec.Code)
	}
	if fs, err := e.srv.Store.ListFindings("acme"); err != nil || len(fs) != 1 {
		t.Fatalf("%d findings %v", len(fs), err)
	}

	if rec := e.do(t, "alice", "POST", newURL, filledForm(" api ", "https://api/x"), nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}
	ref, err := e.srv.Store.Finding("acme", "2")
	if err != nil {
		t.Fatal(err)
	}
	if got := e.sectionOf(t, ref, "Impact"); got != "HSTS on api: api at https://api/x." {
		t.Errorf("Impact %q", got)
	}
	if as := ref.F.Meta.Assets; len(as) != 1 || as[0] != (finding.Asset{Host: "api", URL: "https://api/x"}) {
		t.Errorf("assets %+v", as)
	}
	// Blank takes neither
	form = filledForm("api", "no url")
	form.Set("mode", "blank")
	if rec := e.do(t, "alice", "POST", newURL, form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("blank %d", rec.Code)
	}
	if ref, err := e.srv.Store.Finding("acme", "3"); err != nil || len(ref.F.Meta.Assets) != 0 {
		t.Errorf("blank: %+v %v", ref.F.Meta.Assets, err)
	}
}

// Each placeholder that is left is a row of the Checks strip.
func TestStripNamesUnfilled(t *testing.T) {
	e := setup(t)
	e.rules(t, "- id: no-zebra\n  target: title\n  regex_forbid: 'zebra'\n", nil)
	e.asksTemplate(t)
	ref := e.templatedAs(t, "alice", filledForm("", ""))
	rows := func() string {
		return checksPanel(t, e.do(t, "alice", "GET", "/e/acme/f/002/checks", nil, nil).Body.String())
	}
	for _, name := range []string{"host", "url"} {
		if row := rowWith(t, rows(), "fill {{"+name+"}} in Impact"); !strings.Contains(row, ">Workflow<") {
			t.Errorf("the row of %s:\n%s", name, row)
		}
	}
	if err := e.srv.Store.UpdateSection("acme", ref.Dir, "Impact", "On api at {{url}}.", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	if b := rows(); strings.Contains(b, "fill {{host}}") || !strings.Contains(b, "fill {{url}} in Impact") {
		t.Errorf("after one is filled:\n%s", b)
	}
	e.do(t, "alice", "POST", "/e/acme/f/002/action/submit", url.Values{}, nil)
	if b := e.do(t, "alice", "GET", "/e/acme/f/002", nil, nil).Body.String(); !strings.Contains(b, "cannot submit for verification: ") || !strings.Contains(b, "; fill {{url}} in Impact") || e.statusOf(t, "acme", ref.Dir) != "draft" {
		t.Errorf("submit:\n%s", wfSection(t, b))
	}
}

// Every account of the simple workflow fills them, and a placeholder that is
// left holds Complete.
func TestTemplateFillSimple(t *testing.T) {
	e := setupSimple(t)
	e.asksTemplate(t)
	for i, u := range []string{"anna", "ben"} {
		link := []string{"https://api/x", ""}[i]
		if rec := e.do(t, u, "POST", newURL, filledForm("api", link), nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: create %d %s", u, rec.Code, rec.Body.String())
		}
		path := []string{"/e/acme/f/002", "/e/acme/f/003"}[i]
		dir := strings.TrimPrefix(path, "/e/acme/f/")
		if _, err := e.srv.Store.UpdateCVSSRows("acme", dir, store.CVSSChange{Reasons: map[string]string{"AC": "a race", "UI": "a click"}}, wAnna); err != nil {
			t.Fatal(err)
		}
		e.do(t, u, "POST", path+"/action/complete", url.Values{}, nil)
		b := e.do(t, u, "GET", path, nil, nil).Body.String()
		ref, err := e.srv.Store.Finding("acme", dir)
		if err != nil {
			t.Fatal(err)
		}
		held := strings.Contains(b, "cannot complete: fill {{url}} in Impact")
		if held != (link == "") || held == (ref.F.Meta.Status == "complete") {
			t.Errorf("%s with the URL %q: %s\n%s", u, link, ref.F.Meta.Status, wfSection(t, b))
		}
	}
}

// templatedAs posts New finding with form as user and gives the finding,
// F-002.
func (e *env) templatedAs(t *testing.T, user string, form url.Values) store.FindingRef {
	t.Helper()
	if rec := e.do(t, user, "POST", newURL, form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}
	ref, err := e.srv.Store.Finding("acme", "2")
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

// Compare shows a later version with the finding's values, and Use writes it
// so.
func TestUseFillsPlaceholders(t *testing.T) {
	e := setup(t)
	e.asksTemplate(t)
	ref := e.templatedAs(t, "alice", filledForm("api", ""))
	e.saveTpl(t, "Impact", "{{title}}: {{host}} at {{url}}. Traffic can be read.")
	b := e.compared(t, "alice")
	wantAll(t, "Compare", b, "HSTS on api: api at {{url}}. Traffic can be read.")
	if strings.Contains(b, "{{host}}") || strings.Contains(b, "{{title}}") {
		t.Errorf("not filled:\n%s", b)
	}
	e.used(t, "alice", useForm(t, b, "Impact"))
	if got := e.sectionOf(t, ref, "Impact"); got != "HSTS on api: api at {{url}}. Traffic can be read." {
		t.Errorf("Impact %q", got)
	}
}

// A template made from a finding does not take the values it was filled with.
func TestSaveAsTemplateDropsFields(t *testing.T) {
	e := setup(t)
	e.asksTemplate(t)
	if ref := e.templatedAs(t, "alice", filledForm("api", "")); ref.F.Meta.Extra[store.TemplateFieldsKey] == nil {
		t.Fatalf("no values kept:\n%s", ref.F.Bytes())
	}
	if rec := e.do(t, "bob", "POST", "/e/acme/f/002/template", url.Values{"title": {"HSTS again"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d", rec.Code)
	}
	tp, err := e.srv.Store.Template("hsts-again")
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := tp.F.Meta.Extra[store.TemplateFieldsKey]; ok {
		t.Fatalf("the template has %v", v)
	}
}
