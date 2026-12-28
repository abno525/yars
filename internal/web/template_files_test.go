package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Save as template leaves the pictures and the links to files out unless their
// box is unticked: no attachment goes with a template, so each finding made
// from it would show them broken. A link's text stays.
func TestSaveAsTemplateWithoutAttachments(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	page := e.do(t, "alice", "GET", fshort+"/template", nil, nil).Body.String()
	if strings.Contains(page, `value="attachments"`) {
		t.Fatalf("a finding without files offers to leave them out:\n%s", page)
	}
	const typed = "Before.\n\n![shot](attachments/shot.png)\n\nSee [the report](attachments/r.pdf) and ![in](attachments/in.png \"the inside\"), or [YARS](https://yars.example/attachments/x.png)."
	if err := st.UpdateSection("acme", fdir, "Impact", typed, "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", fdir, "Description", "[![s](attachments/shot.png)](attachments/shot.png)\n\nText.", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	page = e.do(t, "alice", "GET", fshort+"/template", nil, nil).Body.String()
	wantAll(t, "the page", page, `<input type="checkbox" name="strip" value="attachments" checked><span class="strong">Attachments</span><span class="mono clip" title="shot.png, r.pdf, in.png">shot.png, r.pdf, in.png</span>`)
	section := func(title, name string, strip ...string) string {
		t.Helper()
		rec := e.do(t, "alice", "POST", fshort+"/template", url.Values{"title": {title}, "strip": strip}, nil)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d %s", title, rec.Code, rec.Body.String())
		}
		tpl, err := st.Template(strings.TrimPrefix(rec.Header().Get("Location"), "/templates/"))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := tpl.F.Section(name)
		return strings.TrimSpace(b)
	}
	if got, want := section("Without", "Impact", "attachments"), "Before.\n\nSee the report and, or [YARS](https://yars.example/attachments/x.png)."; got != want {
		t.Errorf("ticked:\n%q, want\n%q", got, want)
	}
	if got := section("Without again", "Description", "attachments"); got != "Text." {
		t.Errorf("a picture that is a link: %q", got)
	}
	if got := section("With", "Impact"); got != typed {
		t.Errorf("unticked:\n%q", got)
	}
}
