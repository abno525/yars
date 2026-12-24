package web

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// testersField is the last cell of the General panel as user sees it, the one
// beside Overall risk.
func (e *env) testersField(t *testing.T, user string) string {
	t.Helper()
	rec := e.do(t, user, "GET", settingsPath, nil, nil)
	if rec.Code != 200 {
		t.Fatal(settingsPath, user, rec.Code)
	}
	noInline(t, settingsPath, rec.Body.String())
	return testersFieldOf(t, rec.Body.String())
}

func testersFieldOf(t *testing.T, page string) string {
	t.Helper()
	cells := generalCells(t, page)
	return strings.TrimSpace(cells[len(cells)-1])
}

// testersBox is the field of a director: was the line the form was made with,
// auto what prints without one: a placeholder is cut at the field's edge, so
// the title of an empty field has all of it.
func testersBox(was, now, auto string) string {
	title := ""
	if now == "" {
		title = ` title="` + auto + `"`
	}
	return `<label class="field">Testers<input type="hidden" name="testers_was" value="` + was + `"><input name="testers" value="` + now + `" placeholder="` + auto + `"` + title + ` maxlength="200" autocomplete="off"></label>`
}

func testersValue(v string) string {
	return `<div class="field"><span class="flabel">Testers</span><span class="fvalue" title="` + v + `"><span class="clip">` + v + `</span></span></div>`
}

// An engagement's General panel has the line its report's cover prints: a
// director types one, in whose place stands the one worked out from the team;
// the others read it. A page opened before somebody changed it does not put the
// older one back.
func TestSettingsTesters(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	shows := func(what, user, want string) {
		t.Helper()
		if got := e.testersField(t, user); got != want {
			t.Errorf("%s, %s:\n%s\nwant\n%s", what, user, got, want)
		}
	}
	none := e.engagementYAML(t)
	shows("no line", "dora", testersBox("", "", "alice, pen2"))
	shows("no line", "alice", testersValue("alice, pen2"))
	e.saveSettings(t, "dora", http.StatusSeeOther, "testers", " Alice Example, Bea ", "testers_was", "")
	if got := e.engagementYAML(t); got != none+"testers: Alice Example, Bea\n" {
		t.Errorf("a line typed:\n%s", got)
	}
	if got := e.lastCommit(t); got != "dora|engagement acme: settings" {
		t.Errorf("the commit: %s", got)
	}
	shows("a line", "dora", testersBox("Alice Example, Bea", "Alice Example, Bea", "alice, pen2"))
	for _, user := range []string{"alice", "bob"} {
		shows("a line", user, testersValue("Alice Example, Bea"))
	}
	e.saveSettings(t, "dora", http.StatusSeeOther, "name", "One") // a form without the field
	e.saveSettings(t, "dora", http.StatusSeeOther, "name", "Two", "testers", "", "testers_was", "")
	e.saveSettings(t, "dora", http.StatusSeeOther, "name", "Three", "testers", "Old", "testers_was", "Old")
	if got := e.engagementYAML(t); !strings.Contains(got, "name: Three\n") || !strings.Contains(got, "testers: Alice Example, Bea\n") {
		t.Errorf("forms without the field, or older than the line:\n%s", got)
	}
	e.saveSettings(t, "alice", http.StatusForbidden, "testers", "alice", "testers_was", "Alice Example, Bea")
	e.saveSettings(t, "dora", http.StatusSeeOther, "testers", "", "testers_was", "Alice Example, Bea")
	if got := e.engagementYAML(t); got != none {
		t.Errorf("the line cleared:\n%s", got)
	}

	// what cannot print stays until a line is typed
	const mapping = "testers:\n  lead: alice\n"
	if err := os.WriteFile(filepath.Join(e.dir, "engagements", "acme", "engagement.yaml"), []byte(none+mapping), 0o600); err != nil {
		t.Fatal(err)
	}
	shows("a mapping", "dora", testersBox("", "", "alice, pen2"))
	shows("a mapping", "alice", testersValue("alice, pen2"))
	e.saveSettings(t, "dora", http.StatusSeeOther, "name", "Four", "testers", "", "testers_was", "")
	if got := e.engagementYAML(t); !strings.Contains(got, "name: Four\n") || !strings.HasSuffix(got, mapping) {
		t.Errorf("a mapping after a save of the name:\n%s", got)
	}
	e.saveSettings(t, "dora", http.StatusSeeOther, "testers", "Bea", "testers_was", "")
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	shows("archived", "dora", testersValue("Bea"))
}

// A pentester who wrote on a finding and left the team is named as one who
// wrote it alone, also in the reports.
func TestTestersCoAuthor(t *testing.T) {
	e := setupSerial(t)
	e.pen2(t)
	st := e.srv.Store
	if err := st.SetCoAuthors("acme", fdir, "", []string{"pen2"}, wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveMember("acme", "pen2", wDora); err != nil {
		t.Fatal(err)
	}
	// a word that a file of 1.0 had there is nobody
	ref, err := st.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	e.putMeta(t, ref, "co_authors", []string{"pen2", "none"})
	if got, want := e.testersField(t, "bob"), testersValue("alice, pen2"); got != want {
		t.Errorf("Settings:\n%s\nwant\n%s", got, want)
	}
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	for name, doc := range e.withdrawnDocs(t) {
		if strings.Contains(doc, `data-k="Testers"`) && !strings.Contains(doc, `data-k="Testers">alice, pen2<`) {
			t.Errorf("%s:\n%s", name, between(doc, `<p class="rp-meta">`, "</p>"))
		}
	}
}

// With nobody to name the field shows what the cover prints.
func TestSettingsTestersNobody(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "empty", Name: "Empty"}, e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	if got := testersFieldOf(t, e.do(t, "dora", "GET", "/e/empty/settings", nil, nil).Body.String()); got != testersBox("", "", "—") {
		t.Errorf("nobody:\n%s", got)
	}
}

// A refused save keeps what was typed, and what the form was made with: the
// next one still saves the line, and undoes nobody's.
func TestSettingsTestersRefused(t *testing.T) {
	e := setup(t)
	e.saveSettings(t, "dora", http.StatusSeeOther, "testers", "Now", "testers_was", "")
	before := e.engagementYAML(t)
	long := strings.Repeat("x", 201)
	const why = "testers must be one line of at most 200 characters, without hidden characters (or a list of names)"
	if b := e.saveSettings(t, "dora", http.StatusBadRequest, "testers", long, "testers_was", "Now"); !strings.Contains(b, `<span class="pstate error" title="`+why+`">`+why+`</span>`) || testersFieldOf(t, b) != testersBox("Now", long, "alice") {
		t.Errorf("a long line:\n%s", between(b, "<h2>General</h2>", `<div class="pfoot`))
	}
	b := e.saveSettings(t, "dora", http.StatusBadRequest, "name", "", "testers", "Typed", "testers_was", "Now", "risk", "low", "risk_was", "")
	if testersFieldOf(t, b) != testersBox("Now", "Typed", "alice") || !strings.Contains(b, `<option value="low" selected>`) {
		t.Errorf("another field is refused:\n%s", testersFieldOf(t, b))
	}
	// the form is older than the line, and its field was not changed
	if got := testersFieldOf(t, e.saveSettings(t, "dora", http.StatusBadRequest, "name", "", "testers", "", "testers_was", "")); got != testersBox("", "", "alice") {
		t.Errorf("another field of an older form is refused:\n%s", got)
	}
	if got := testersFieldOf(t, e.saveSettings(t, "dora", http.StatusBadRequest, "brand", "nope", "brand_was", "", "testers", "Typed", "testers_was", "Now")); got != testersBox("Now", "Typed", "alice") {
		t.Errorf("the brand is refused:\n%s", got)
	}
	if got := testersFieldOf(t, e.saveSettings(t, "dora", http.StatusBadRequest, "name", "")); got != testersBox("Now", "Now", "alice") {
		t.Errorf("a form without the field is refused:\n%s", got)
	}
	if got := e.engagementYAML(t); got != before {
		t.Errorf("a refused save wrote:\n%s", got)
	}
}

// In the simple workflow the line is everyone on the team, and everyone types
// another.
func TestSimpleTesters(t *testing.T) {
	e := setupSimple(t)
	if got := e.testersField(t, "ben"); got != testersBox("", "", "anna, ben") {
		t.Errorf("ben:\n%s", got)
	}
	e.saveSettings(t, "ben", http.StatusSeeOther, "testers", "Ben Smith", "testers_was", "")
	if got := e.testersField(t, "anna"); got != testersBox("Ben Smith", "Ben Smith", "anna, ben") {
		t.Errorf("anna:\n%s", got)
	}
}

// Every report names the engagement's testers on its cover: also one who has no
// finding in it, or the typed line.
func TestExportTesters(t *testing.T) {
	e := setupSerial(t)
	e.pen2(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	covers := func(what, want string) {
		t.Helper()
		docs := e.withdrawnDocs(t)
		for _, name := range []string{"pdf", "docx", "Full ZIP", "preview", "pandoc destination"} {
			if !strings.Contains(docs[name], `data-k="Testers">`+want+`<`) {
				t.Errorf("%s, %s:\n%s", what, name, between(docs[name], `<p class="rp-meta">`, "</p>"))
			}
		}
	}
	covers("from the team", "alice, pen2")
	e.saveSettings(t, "dora", http.StatusSeeOther, "testers", "Alice & Bea", "testers_was", "")
	covers("typed", "Alice &amp; Bea")
}

// No commit shows a change of the team: a report that would name other people
// than the file is not issued. A typed line does not go by the team.
func TestIssueTestersChanged(t *testing.T) {
	join := func(t *testing.T, e *env) func() {
		e.addUser(t, config.User{Username: "pen2", Role: "pentester"})
		return func() {
			if err := e.srv.Store.AddMembers("acme", []string{"pen2"}, wDora); err != nil {
				t.Error(err)
			}
		}
	}
	start := func(t *testing.T) *env {
		e := setupSerial(t)
		e.toComplete(t)
		e.exporters(t, gatedPandoc)
		return e
	}
	t.Run("from the team", func(t *testing.T) {
		e := start(t)
		_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, join(t, e))
		e.notIssued(t, "acme", err, store.ErrIssueReport.Error(), true)
	})
	t.Run("typed", func(t *testing.T) {
		e := start(t)
		e.saveSettings(t, "dora", http.StatusSeeOther, "testers", "Alice Example", "testers_was", "")
		res, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, join(t, e))
		if err != nil || len(e.issuedOf(t, "acme")) != 1 || !strings.Contains(string(res.Data), `data-k="Testers">Alice Example<`) {
			t.Errorf("%v\n%s", err, res.Data)
		}
	})
}

// A team that cannot be read: a download names the authors, with a line in the
// log, and no report is issued.
func TestTestersUnreadableTeam(t *testing.T) {
	e := setupSerial(t)
	e.pen2(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	if _, err := e.srv.Store.DB().Exec("ALTER TABLE engagement_members RENAME TO gone_members"); err != nil {
		t.Fatal(err)
	}
	eng, err := e.srv.Store.Engagement("acme")
	if err != nil {
		t.Fatal(err)
	}
	if in := e.srv.exportInput(eng, nil, nil); in.Testers != "" {
		t.Errorf("the testers: %q", in.Testers)
	}
	if l := e.log.Text(); !strings.Contains(l, "export: the testers are not read") || !strings.Contains(l, "acme") {
		t.Errorf("the log:\n%s", l)
	}
	_, err = e.issue(t.Context(), "acme", "0.1", store.IssueDraft, fdir)
	e.notIssued(t, "acme", err, "the team cannot be read", false)
}
