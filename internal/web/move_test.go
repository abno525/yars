package web

import (
	"image/color"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

const movePath = fshort + "/move"

// newEng makes the engagement id, named "The <id>", with this team.
func (e *env) newEng(t *testing.T, id string, team ...string) {
	t.Helper()
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: id, Name: "The " + id}, e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.DB().AddMembers(id, team...); err != nil {
		t.Fatal(err)
	}
}

// onMove is the Move page dora gets, without the layout.
func (e *env) onMove(t *testing.T) string {
	t.Helper()
	rec := e.do(t, "dora", "GET", movePath, nil, nil)
	if rec.Code != 200 {
		t.Fatalf("the Move page: %d %s", rec.Code, rec.Body.String())
	}
	noInline(t, "the Move page", rec.Body.String())
	checkEmptyRows(t, movePath, rec.Body.String())
	return between(rec.Body.String(), "<main", "</main>")
}

// pressMove sends the page's form as user.
func (e *env) pressMove(t *testing.T, user, to string, team bool) *httptest.ResponseRecorder {
	t.Helper()
	f := url.Values{"to": {to}}
	if team {
		f.Set("team", "1")
	}
	return e.do(t, user, "POST", movePath, f, nil)
}

// targetRow is the row of engagement id in the page b ("" when it has none).
func targetRow(b, id string) string {
	for _, r := range regexp.MustCompile(`(?s)<tr[^>]*>.*?</tr>`).FindAllString(b, -1) {
		if strings.Contains(r, `value="`+id+`"`) {
			return r
		}
	}
	return ""
}

// movePanel is the panel of that name in b.
func movePanel(b, name string) string {
	return between(b, "<h2>"+name+"</h2>", "</section>")
}

// waitingMove presses Move to beta while acme takes no commit: the move waits
// for its end. remove takes the hindrance away.
func (e *env) waitingMove(t *testing.T, team bool) (remove func()) {
	t.Helper()
	hook := filepath.Join(e.dir, "engagements", "acme", ".git", "hooks", "pre-commit")
	if err := os.MkdirAll(filepath.Dir(hook), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := e.pressMove(t, "dora", "beta", team)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "the move of F-001 is not finished; press Move again") {
		t.Fatalf("a move that cannot end: %d %s", rec.Code, between(rec.Body.String(), "<main", "</main>"))
	}
	return func() {
		if err := os.Remove(hook); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMovePage(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.pen2(t)
	// issued with the finding, which was reverted since
	e.toComplete(t)
	e.keepIssue(t, wDora, "0.1", store.IssueDraft)
	if err := st.Transition("acme", fdir, workflow.Reopen, "the host is another customer's", wDora); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCoAuthors("acme", fdir, "", []string{"pen2"}, wAlice); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddAttachment("acme", fdir, "shot.png", testPNG(t, color.White), wAlice); err != nil {
		t.Fatal(err)
	}
	for _, m := range []chat.Message{{Text: "one"}, {Text: "two"}} {
		if _, err := st.PostChat("acme", fdir, m, wBob); err != nil {
			t.Fatal(err)
		}
	}
	d := st.DB()
	if _, err := d.StartRun("acme", "F-001", "h", "bob", ""); err != nil {
		t.Fatal(err)
	}
	if err := d.TxFor("acme", func(tx *db.Tx) error {
		// a check's thread nobody answered does not move
		if err := tx.AddMessage("acme", "F-001", chat.Message{ID: "c1", User: "alice", Kind: chat.KindCheck, Text: "a rule"}); err != nil {
			return err
		}
		return tx.Dismiss(db.Dismissal{Eng: "acme", Fid: "F-001", Rule: "a", QuoteHash: "q", Level: "error", By: "bob"})
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetExportRemote(db.ExportRemote{Destination: "jira", Eng: "acme", Finding: "F-001", Target: "T", RemoteID: "PEN-1", URL: "https://jira.example/browse/PEN-1"}); err != nil {
		t.Fatal(err)
	}
	e.newEng(t, "beta", "alice")
	e.newEng(t, "closed")
	e.newEng(t, "noai", "alice", "pen2")
	if err := st.Archive("closed", wDora); err != nil {
		t.Fatal(err)
	}
	if err := st.SetEngagementAI("noai", false, wDora); err != nil {
		t.Fatal(err)
	}

	b := e.onMove(t)
	wantAll(t, "the page", b, `action="/e/acme/f/001/move"`, ">Move F-001 to</h1>", `<a class="btn secondary w128" href="/e/acme/f/001">Cancel</a>`,
		`<button class="btn primary w128">Move</button>`, `<div class="errslot"></div>`)
	if targetRow(b, "acme") != "" || targetRow(b, "closed") != "" {
		t.Errorf("its own engagement or an archived one is a target:\n%s", b)
	}
	beta, noai := targetRow(b, "beta"), targetRow(b, "noai")
	wantAll(t, "beta", beta, "The beta", ">pen2</td>", ">On</td>", `name="to"`)
	wantAll(t, "noai", noai, "The noai", ">—</td>", ">Off</td>")
	if strings.Contains(beta+noai, "disabled") || strings.Contains(beta+noai, "checked") {
		t.Errorf("a radio is disabled or picked:\n%s\n%s", beta, noai)
	}
	wantAll(t, "Moves", movePanel(b, "Moves"), `<tr><td>Attachments</td><td class="num">1</td></tr>`, `<tr><td>Comments</td><td class="num">2</td></tr>`,
		`<span class="tag status-draft">draft</span>`, `title="alice, pen2">alice, pen2</td>`)
	wantAll(t, "Not moved", movePanel(b, "Not moved"), ">F-001</span>", `<tr><th scope="row">Reviewers</th><td>1</td></tr>`, `<tr><th scope="row">Sign-offs</th><td>0</td></tr>`,
		`<tr><th scope="row">Check runs</th><td>1</td></tr>`, `<tr><th scope="row">Dismissals</th><td>1</td></tr>`, `<tr><th scope="row">Git history</th><td>Text, files</td></tr>`,
		`<a href="/e/acme/export#issued">0.1</a>`, `<th scope="row">jira</th>`, `<a href="https://jira.example/browse/PEN-1" target="_blank" rel="noopener">PEN-1</a>`)
	wantAll(t, "Team", movePanel(b, "Team"), `name="team" value="1" checked`, "Add to the team")

	// AI off here: an engagement with AI cannot take it
	if err := st.SetEngagementAI("acme", false, wDora); err != nil {
		t.Fatal(err)
	}
	b = e.onMove(t)
	if !strings.Contains(targetRow(b, "beta"), "disabled") || strings.Contains(targetRow(b, "noai"), "disabled") {
		t.Errorf("AI off here:\n%s\n%s", targetRow(b, "beta"), targetRow(b, "noai"))
	}
}

// With no other engagement the table has its empty row, and a finding that was
// never issued or sent has no rows of that.
func TestMovePageEmpty(t *testing.T) {
	e := setup(t)
	b := e.onMove(t)
	wantAll(t, "the page", b, `<tr class="emptyrow"><td colspan="5">—</td></tr>`, `<span class="muted">None</span>`, `<tr><td>Comments</td><td class="num">0</td></tr>`)
	if strings.Contains(b, `target="_blank"`) {
		t.Errorf("a link of an export:\n%s", movePanel(b, "Not moved"))
	}
}

func TestMovePost(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.newEng(t, "beta")
	for range 6 {
		if _, err := st.CreateFinding("beta", "Other", e.authorOf(wDora)); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(what, to string, team bool, want string) string {
		t.Helper()
		rec := e.pressMove(t, "dora", to, team)
		b := between(rec.Body.String(), "<main", "</main>")
		if rec.Code != 400 || !strings.Contains(b, `<div class="errslot"><p class="error" title="`+want+`">`) {
			t.Fatalf("%s: %d\n%s", what, rec.Code, b)
		}
		return b
	}
	refused("nothing picked", "", true, "Pick the engagement to move to")
	refused("its own", "acme", true, "pick another engagement")
	refused("none", "gamma", true, "pick another engagement")
	// the choice is kept, the box too
	b := refused("not on the team", "beta", false, "alice is not on the team of beta")
	if !strings.Contains(targetRow(b, "beta"), " checked") || !strings.Contains(targetRow(b, "beta"), `class="picked"`) || strings.Contains(movePanel(b, "Team"), "checked") {
		t.Errorf("the choice is not kept:\n%s", b)
	}
	b = refused("nothing picked", "", true, "Pick the engagement to move to")
	if !strings.Contains(movePanel(b, "Team"), "checked") {
		t.Errorf("the box is not kept:\n%s", movePanel(b, "Team"))
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/f/009/move", url.Values{"to": {"beta"}}, nil); rec.Code != 404 {
		t.Errorf("no such finding: %d", rec.Code)
	}

	rec := e.pressMove(t, "dora", "beta", true)
	if rec.Code != 303 || rec.Header().Get("Location") != "/e/beta/f/007" {
		t.Fatalf("%d %q %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	// alice joined the team, and is on the page of the new finding
	b = e.do(t, "alice", "GET", "/e/beta/f/007", nil, nil).Body.String()
	wantAll(t, "the new page", b, "SQL injection", "moved it here")
	if _, err := st.Finding("acme", fdir); err == nil {
		t.Error("the finding is still in acme")
	}
}

// What keeps the finding where it is is said on the page, and the button is
// disabled.
func TestMovePageBlocked(t *testing.T) {
	e := setup(t)
	e.newEng(t, "beta")
	e.toComplete(t)
	b := e.onMove(t)
	wantAll(t, "complete", b, `<p class="error" title="F-001 is complete; revert it first">`, `<button class="btn primary w128" disabled>Move</button>`)
	if rec := e.pressMove(t, "dora", "beta", true); rec.Code != 400 || !strings.Contains(rec.Body.String(), "F-001 is complete; revert it first") {
		t.Errorf("posted all the same: %d", rec.Code)
	}
}

// A move that waits for its end: its engagement is picked, no other can be, and
// the same button ends it.
func TestMovePageWaiting(t *testing.T) {
	e := setupSerial(t)
	e.newEng(t, "beta")
	e.newEng(t, "gamma")
	remove := e.waitingMove(t, true)
	b := e.onMove(t)
	wantAll(t, "the page", b, "the move of F-001 is not finished; press Move again", `<button class="btn primary w128">Move</button>`)
	if r := targetRow(b, "beta"); !strings.Contains(r, " checked") || strings.Contains(r, "disabled") {
		t.Errorf("beta:\n%s", r)
	}
	if r := targetRow(b, "gamma"); !strings.Contains(r, "disabled") {
		t.Errorf("gamma:\n%s", r)
	}
	// the box is fixed, and sent as it was
	wantAll(t, "Team", movePanel(b, "Team"), "checked disabled", `<input type="hidden" name="team" value="1">`)
	remove()
	if rec := e.pressMove(t, "dora", "beta", true); rec.Code != 303 || rec.Header().Get("Location") != "/e/beta/f/001" {
		t.Fatalf("pressed again: %d %s", rec.Code, rec.Body.String())
	}
}

// Deleted in the new engagement while the move waited: the page is of a
// finding that is nowhere, so the answer is the reason alone.
func TestMoveDeletedThere(t *testing.T) {
	e := setupSerial(t)
	e.newEng(t, "beta")
	remove := e.waitingMove(t, true)
	repo, err := e.srv.Store.EngRepo("beta")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(e.dir, "engagements", "beta", "findings", fdir)); err != nil {
		t.Fatal(err)
	}
	if err := repo.Commit([]string{"findings/" + fdir + "/finding.md"}, "gone", e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	remove()
	if rec := e.pressMove(t, "dora", "beta", true); rec.Code != 409 || !strings.Contains(rec.Body.String(), "F-001 was moved to beta and deleted there since") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

func TestMoveNeedsDirector(t *testing.T) {
	e := setup(t)
	e.newEng(t, "beta")
	e.addUser(t, config.User{Username: "root", Role: "pentester", IsAdmin: true})
	for _, u := range []string{"alice", "bob", "root"} {
		if b := e.do(t, u, "GET", fshort, nil, nil).Body.String(); strings.Contains(b, `/move"`) {
			t.Errorf("%s has Move to in the menu", u)
		}
		if rec := e.do(t, u, "GET", movePath, nil, nil); rec.Code != 403 || !strings.Contains(rec.Body.String(), "only a director can move a finding") {
			t.Errorf("%s's page: %d", u, rec.Code)
		}
		if rec := e.pressMove(t, u, "beta", true); rec.Code != 403 {
			t.Errorf("%s moved it: %d", u, rec.Code)
		}
	}
	if _, err := e.srv.Store.Finding("acme", fdir); err != nil {
		t.Fatal(err)
	}
	// the team gate comes first
	e.outsider(t)
	if rec := e.do(t, "eve", "GET", movePath, nil, nil); rec.Code != 404 {
		t.Errorf("somebody on no team: %d", rec.Code)
	}
}

// The menu has Move to only for a finding that can be moved as it is.
func TestMoveMenu(t *testing.T) {
	const entry = `href="/e/acme/f/001/move">Move to</a>`
	for name, c := range map[string]struct {
		make func(t *testing.T, e *env)
		path string
		want bool
	}{
		"a draft":         {func(*testing.T, *env) {}, fshort, true},
		"in verification": {func(t *testing.T, e *env) { e.toVerification(t) }, fshort, true},
		"complete":        {func(t *testing.T, e *env) { e.toComplete(t) }, fshort, false},
		"withdrawn": {func(t *testing.T, e *env) {
			if err := e.srv.Store.Withdraw("acme", fdir, store.WithdrawAs{Type: "other"}, "not one", wDora, nil); err != nil {
				t.Fatal(err)
			}
		}, fshort, false},
		"archived": {func(t *testing.T, e *env) {
			if err := e.srv.Store.Archive("acme", wDora); err != nil {
				t.Fatal(err)
			}
		}, fshort, false},
		"a retest's copy": {func(t *testing.T, e *env) { e.retestOfTest(t, "rt") }, "/e/rt/f/001", false},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			c.make(t, e)
			rec := e.do(t, "dora", "GET", c.path, nil, nil)
			if b := rec.Body.String(); rec.Code != 200 || strings.Contains(b, entry) != c.want || !c.want && strings.Contains(b, `/move"`) {
				t.Errorf("%d, Move to: %v, want %v", rec.Code, strings.Contains(b, entry), c.want)
			}
		})
	}
}

// The simple workflow has no teams, reviewers or sign-offs: anybody moves a
// finding, and the page has no word of them.
func TestMoveSimple(t *testing.T) {
	e := setupSimple(t)
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, e.authorOf(wAnna)); err != nil {
		t.Fatal(err)
	}
	b := between(e.do(t, "ben", "GET", movePath, nil, nil).Body.String(), "<main", "</main>")
	wantAll(t, "the page", b, `value="beta"`, "Check runs")
	for _, no := range []string{"Add to the team", "Not on the team", "Reviewers", "Sign-offs"} {
		if strings.Contains(b, no) {
			t.Errorf("the page says %q", no)
		}
	}
	checkEmptyRows(t, movePath, b)
	if rec := e.pressMove(t, "ben", "beta", false); rec.Code != 303 || rec.Header().Get("Location") != "/e/beta/f/001" {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

// Activity lists the moves under Findings.
func TestMoveInActivity(t *testing.T) {
	e := setup(t)
	e.newEng(t, "beta")
	if rec := e.pressMove(t, "dora", "beta", true); rec.Code != 303 {
		t.Fatal(rec.Code)
	}
	b := e.do(t, "dora", "GET", "/admin/activity?action=finding", nil, nil).Body.String()
	wantAll(t, "Activity", b, `<option value="finding" selected>Findings</option>`, "acme/F-001", "beta/F-001")
}
