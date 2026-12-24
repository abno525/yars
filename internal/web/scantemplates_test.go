package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

func (e *env) linkTpl(t *testing.T, user, eng, id, slug string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, user, "POST", "/e/"+eng+"/scans/issues/"+id+"/template", url.Values{"template": {slug}}, hxReq)
}

func tplLine(b string) string { return between(b, `<form class="sctpl"`, "</form>") }

// The open issue has the firm's templates and the severity its draft gets; a
// choice answers that line alone and holds for the draft.
func TestScanTemplatePick(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "smb", `SMB <b> & "signing"`)
	e.addTemplate(t, "alpha", "Alpha")
	e.imported(t, nessusFile(scanItem{1, 4, "Beta", 2, ""}, scanItem{2, 3, "Gamma", 1, ""}))
	page := e.scansBody(t, "alice", "?issue=1")
	noInline(t, "the page", page)
	line := tplLine(page)
	wantAll(t, "the line", line, `hx-post="/e/acme/scans/issues/1/template" hx-trigger="yars:choose" hx-target="this" hx-swap="outerHTML"`,
		`<label for="sc-tpl">Template</label>`, `id="sc-tpl" name="template" data-choose>`,
		`<option value="" selected>—</option><option value="alpha">Alpha</option><option value="smb">SMB &lt;b&gt; &amp; &#34;signing&#34;</option>`,
		`<span class="tag sev-critical" title="Severity of the draft">critical</span>`)

	rec := e.linkTpl(t, "bob", "acme", "1", "smb")
	b := rec.Body.String()
	if rec.Code != 200 || !strings.HasPrefix(strings.TrimSpace(b), `<form class="sctpl"`) || !strings.HasSuffix(strings.TrimSpace(b), "</form>") {
		t.Fatalf("%d\n%s", rec.Code, b)
	}
	wantAll(t, "the answer", b, `<option value="smb" selected>`, `<option value="">—</option>`, `<span class="tag sev-low" title="Severity of the draft">low</span>`)
	open := between(e.scansBody(t, "alice", "?issue=1"), `id="scan-open"`, "</section>")
	wantAll(t, "the page after it", open, `<option value="smb" selected>`, `class="tag sev-low" title=`, `<span class="tag sev-critical">critical</span>`)
	if other := tplLine(e.scansBody(t, "alice", "?issue=2")); !strings.Contains(other, `<option value="" selected>`) || !strings.Contains(other, "sev-high") {
		t.Errorf("the other issue:\n%s", other)
	}
	if b := e.pick(t, "alice", "", []string{"1"}, nil).Body.String(); !strings.Contains(b, "1 moved") {
		t.Fatalf("the draft:\n%s", b)
	}
	ref, err := e.srv.Store.Finding("acme", "F-002")
	if err != nil {
		t.Fatal(err)
	}
	if m := ref.F.Meta; m.Title != "Beta" || m.Severity != "low" || len(m.Assets) != 2 || m.Extra[store.TemplateKey] != "smb" {
		t.Errorf("the draft %+v", m)
	}
	// a taken one keeps its template, for the next engagement
	if b := e.linkTpl(t, "alice", "acme", "1", "").Body.String(); !strings.Contains(b, `<option value="" selected>`) || !strings.Contains(b, "sev-critical") {
		t.Errorf("none:\n%s", b)
	}
	// without htmx: back to the issue
	rec = e.do(t, "alice", "POST", scansPath+"/issues/2/template", url.Values{"template": {"alpha"}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != scansPath+"?issue=2" {
		t.Errorf("without htmx: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestScanTemplateRefused(t *testing.T) {
	e := setup(t)
	e.outsider(t)
	e.addTemplate(t, "smb", "SMB")
	e.imported(t, nessusFile(scanItem{1, 4, "Beta", 1, ""}))
	dora, _ := e.srv.Auth.Lookup("dora")
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, e.authorOf(dora)); err != nil {
		t.Fatal(err)
	}
	e.srv.Store.DB().AddMembers("beta", "eve")
	for _, c := range []struct {
		what, user, eng, id, slug string
		code                      int
	}{
		{"an unknown template", "alice", "acme", "1", "nope", 422},
		{"an outsider", "eve", "acme", "1", "smb", 404},
		{"another engagement's issue", "eve", "beta", "1", "smb", 404},
		{"no number", "alice", "acme", "x", "smb", 404},
	} {
		if rec := e.linkTpl(t, c.user, c.eng, c.id, c.slug); rec.Code != c.code || c.code == 422 && strings.TrimSpace(rec.Body.String()) != "unknown template" {
			t.Errorf("%s: %d %.200s", c.what, rec.Code, rec.Body.String())
		}
	}
	if err := e.srv.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	if rec := e.linkTpl(t, "alice", "acme", "1", "smb"); rec.Code != http.StatusForbidden {
		t.Errorf("archived: %d", rec.Code)
	}
	line := tplLine(e.scansBody(t, "alice", "?issue=1"))
	if !strings.Contains(line, `name="template" data-choose disabled>`) || strings.Contains(line, "hx-post") || !strings.Contains(line, `<option value="" selected>`) {
		t.Errorf("the archived line:\n%s", line)
	}
}

// A choice that is refused, or gets no answer, does not stay on the select.
// Only the text is checked here; the request runs in a browser.
func TestScanTemplateRefusedPick(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	inOrder(t, "a refused template", jsFunc(t, js, "function yarsTplBack(evt)", "\n}\n"),
		"f.matches('form.sctpl, form.tbsev')", "evt.detail.successful", "yarsSelectReset(f.querySelector('select'))")
	wantAll(t, "app.js", js, "document.addEventListener('htmx:afterRequest', yarsTplBack);")
}

func TestScanTemplateSimple(t *testing.T) {
	e := setupSimple(t)
	e.addTemplate(t, "smb", "SMB")
	if rec := e.importScan(t, "ben", scansPath, "a.nessus", nessusFile(scanItem{1, 4, "Beta", 1, ""})); rec.Code != http.StatusSeeOther {
		t.Fatalf("import: %d", rec.Code)
	}
	if rec := e.linkTpl(t, "ben", "acme", "1", "smb"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `<option value="smb" selected>`) {
		t.Errorf("%d %s", rec.Code, rec.Body.String())
	}
}
