package web

import (
	"net/http"
	"net/url"
	"testing"
)

// The Template panel writes what was changed on it: a page that was opened
// before a colleague changed the title or the severity does not put the older
// value back.
func TestTemplatePanelsTogether(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "bob", "POST", "/templates/new", url.Values{"title": {"SQL"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d", rec.Code)
	}
	panel := func() url.Values {
		return editorForm(between(e.do(t, "alice", "GET", "/templates/sql", nil, nil).Body.String(), `action="/templates/sql"`, "</form>"))
	}
	want := func(when, title, sev string) {
		t.Helper()
		if tpl, err := e.srv.Store.Template("sql"); err != nil || tpl.F.Meta.Title != title || tpl.F.Meta.Severity != sev {
			t.Fatalf("%s: %v, %q %q, want %q %q", when, err, tpl.F.Meta.Title, tpl.F.Meta.Severity, title, sev)
		}
	}
	save := func(user string, form url.Values) {
		t.Helper()
		if rec := e.do(t, user, "POST", "/templates/sql", form, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("save %d", rec.Code)
		}
	}
	old := panel()
	save("dora", with(old, "title", "SQL injection"))
	want("the title", "SQL injection", "")
	save("alice", with(old, "severity", "high"))
	want("the severity, on the older page", "SQL injection", "high")
	save("dora", with(old, "title", "SQL injection in a login"))
	want("the title, on the older page", "SQL injection in a login", "high")
	save("alice", panel())
	want("nothing changed", "SQL injection in a login", "high")

	// after a refusal the panel still knows what it was opened on
	form := with(panel(), "title", " ", "severity", "low")
	rec := e.do(t, "alice", "POST", "/templates/sql", form, nil)
	again := editorForm(between(rec.Body.String(), `action="/templates/sql"`, "</form>"))
	if rec.Code != http.StatusBadRequest || again.Get("title_was") != "SQL injection in a login" || again.Get("severity") != "low" || again.Get("severity_was") != "high" {
		t.Fatalf("refused %d: %v", rec.Code, again)
	}
	save("alice", with(again, "title", again.Get("title_was")))
	want("sent again", "SQL injection in a login", "low")
}
