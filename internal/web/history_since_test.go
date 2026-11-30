package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

const (
	sinceLink = `<a class="btn secondary w176" href="` + fshort + `/history?since=signoff">Since my sign-off</a>`
	sinceSlot = `<span class="slot w176"></span>`
	sinceURL  = fshort + "/history?since=signoff"
)

// A reviewer sees everything that changed since their own sign-off as one
// diff: the base is the content they signed, not the commit before the last
// one, and an edit made before the sign-off is not part of it.
func TestHistorySinceMySignOff(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	alice := e.authorOf(wAlice)
	if err := st.UpdateTitle("acme", fdir, "Blind SQL injection", alice); err != nil {
		t.Fatal(err)
	}
	e.toVerification(t)
	// nobody signed off yet: the slot is empty, for the reviewer too
	for _, u := range []string{"alice", "bob"} {
		if b := e.do(t, u, "GET", fshort+"/history", nil, nil).Body.String(); !strings.Contains(b, sinceSlot) || strings.Contains(b, "since=signoff") {
			t.Fatalf("%s before any sign-off:\n%s", u, between(b, `class="titlerow"`, `class="errslot"`))
		}
	}
	if err := st.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	// signed, and nothing changed since: still no control
	if b := e.do(t, "bob", "GET", fshort+"/history", nil, nil).Body.String(); !strings.Contains(b, sinceSlot) || strings.Contains(b, "since=signoff") {
		t.Fatalf("bob with nothing changed:\n%s", between(b, `class="titlerow"`, `class="errslot"`))
	}
	if err := st.UpdateSection("acme", fdir, "Impact", "First change.", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", fdir, "Impact", "First change.\nSecond change.", "", alice); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "bob", "GET", fshort+"/history", nil, nil).Body.String()
	if !strings.Contains(b, sinceLink+`<a class="btn secondary w128" href="`+fshort+`">Back</a>`) || strings.Contains(b, sinceSlot) {
		t.Fatalf("bob has no control:\n%s", between(b, `class="titlerow"`, `class="errslot"`))
	}
	// the page of the last commit alone shows the second edit only
	if strings.Count(b, `class="ln add"`) != 1 {
		t.Fatalf("the newest commit's diff:\n%s", between(b, `class="panel hdiff"`, `</section>`))
	}
	rec := e.do(t, "bob", "GET", sinceURL, nil, nil)
	d := between(rec.Body.String(), `class="panel hdiff"`, `</section>`)
	if rec.Code != 200 || strings.Count(d, `class="ln add"`) != 2 || !strings.Contains(d, "First change.") || !strings.Contains(d, "Second change.") {
		t.Fatalf("since the sign-off (%d):\n%s", rec.Code, d)
	}
	// the title was changed before the sign-off: the front matter is no part
	if strings.Contains(d, `<span class="ltext">title:`) || strings.Contains(d, "/history/restore") {
		t.Fatalf("the diff holds an edit from before the sign-off, or Restore:\n%s", d)
	}
	if !strings.Contains(d, `<h2>bob</h2><span class="mono clip">since sign-off</span>`) {
		t.Fatalf("the diff's head:\n%s", d)
	}
	noInline(t, "history since", rec.Body.String())
	// no event of the list is the selected one, and the view keeps its modes
	if strings.Contains(rec.Body.String(), `class="ev on"`) {
		t.Fatal("an event is marked in the since view")
	}
	full := e.do(t, "bob", "GET", sinceURL+"&view=full", nil, nil).Body.String()
	if strings.Contains(full, `class="ln del"`) || !strings.Contains(full, "Second change.") || !strings.Contains(full, `href="`+sinceURL+`&amp;view=full"`) {
		t.Fatalf("full text since:\n%s", between(full, `class="panel hdiff"`, `</section>`))
	}
	// the author never signed off: no control, and the address is the plain
	// History page (the newest commit's one added line)
	ab := e.do(t, "alice", "GET", sinceURL, nil, nil)
	if ab.Code != 200 || !strings.Contains(ab.Body.String(), sinceSlot) || strings.Count(ab.Body.String(), `class="ln add"`) != 1 || strings.Contains(ab.Body.String(), "since sign-off") {
		t.Fatalf("alice at the since address (%d):\n%s", ab.Code, between(ab.Body.String(), `class="panel hdiff"`, `</section>`))
	}
}

// The control outlives the sign-off: after a return, an edit and a new
// submit the stored sign-off is empty, and the reviewer still gets the diff
// against what they signed. The reviewer who only returned it gets none.
func TestHistorySinceSurvivesAReturn(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	alice := e.authorOf(wAlice)
	if err := st.SetReviewers("acme", fdir, []string{"bob", "carol"}, wAlice); err != nil {
		t.Fatal(err)
	}
	st.UpdateSeverity("acme", fdir, "high", "", alice)
	if err := st.Transition("acme", fdir, workflow.Submit, "", wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	wCarol := config.User{Username: "carol", Role: "reviewer"}
	if err := st.Transition("acme", fdir, workflow.Return, "add the request", wCarol); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", fdir, "Impact", "Added after the return.", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := st.Transition("acme", fdir, workflow.Submit, "", wAlice); err != nil {
		t.Fatal(err)
	}
	if b := e.do(t, "bob", "GET", fshort+"/history", nil, nil).Body.String(); !strings.Contains(b, sinceLink) {
		t.Fatalf("bob lost the control with the sign-off:\n%s", between(b, `class="titlerow"`, `class="errslot"`))
	}
	if d := e.do(t, "bob", "GET", sinceURL, nil, nil).Body.String(); !strings.Contains(d, "Added after the return.") || !strings.Contains(d, `class="ln add"`) {
		t.Fatalf("bob's diff:\n%s", between(d, `class="panel hdiff"`, `</section>`))
	}
	cb := e.do(t, "carol", "GET", sinceURL, nil, nil).Body.String()
	if !strings.Contains(cb, sinceSlot) || strings.Contains(cb, sinceLink) || strings.Contains(cb, "since sign-off") {
		t.Fatalf("carol only returned it:\n%s", between(cb, `class="titlerow"`, `class="errslot"`))
	}
	// carol signs this version off, alice edits again: each has their own base
	if err := st.Transition("acme", fdir, workflow.Clear, "", wCarol); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", fdir, "Impact", "Added after the return.\nAnd once more.", "", alice); err != nil {
		t.Fatal(err)
	}
	cd := between(e.do(t, "carol", "GET", sinceURL, nil, nil).Body.String(), `class="panel hdiff"`, `</section>`)
	bd := between(e.do(t, "bob", "GET", sinceURL, nil, nil).Body.String(), `class="panel hdiff"`, `</section>`)
	if strings.Count(cd, `class="ln add"`) != 1 || !strings.Contains(cd, "And once more.") {
		t.Fatalf("carol's diff:\n%s", cd)
	}
	if strings.Count(bd, `class="ln add"`) != 2 || !strings.Contains(bd, "Added after the return.") {
		t.Fatalf("bob's diff:\n%s", bd)
	}
}

// The inbox row that says "edited after your review" leads to that diff: the
// words are a link to the since address for the reviewer who signed off
// before. Before, the row said so and nothing offered the diff. The reviewer
// who only returned it, and one who sees it for the first time, have the
// plain words.
func TestInboxLinksTheDiffSinceSignOff(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	alice := e.authorOf(wAlice)
	if err := st.SetReviewers("acme", fdir, []string{"bob", "carol"}, wAlice); err != nil {
		t.Fatal(err)
	}
	st.UpdateSeverity("acme", fdir, "high", "", alice)
	if err := st.Transition("acme", fdir, workflow.Submit, "", wAlice); err != nil {
		t.Fatal(err)
	}
	cell := func(user string) string {
		t.Helper()
		rec := e.do(t, user, "GET", "/inbox", nil, nil)
		if rec.Code != 200 {
			t.Fatalf("%s's inbox: %d", user, rec.Code)
		}
		return between(between(rec.Body.String(), `class="q q-review"`, `</section>`), `<td class="c-what"`, `</td>`)
	}
	link := `<a href="` + sinceURL + `">edited after your review</a>`
	// submitted, nobody reviewed it yet: no link
	if c := cell("bob"); !strings.Contains(c, "submitted") || strings.Contains(c, "<a ") {
		t.Fatalf("bob before any review:\n%s", c)
	}
	if err := st.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	wCarol := config.User{Username: "carol", Role: "reviewer"}
	if err := st.Transition("acme", fdir, workflow.Return, "add the request", wCarol); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", fdir, "Impact", "Added after the return.", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := st.Transition("acme", fdir, workflow.Submit, "", wAlice); err != nil {
		t.Fatal(err)
	}
	c := cell("bob")
	if !strings.Contains(c, `<strong>alice</strong> · `+link) || !strings.Contains(c, `title="alice · edited after your review"`) {
		t.Fatalf("bob's row has no link to the diff:\n%s", c)
	}
	// the link is the diff
	if d := e.do(t, "bob", "GET", sinceURL, nil, nil).Body.String(); !strings.Contains(d, "since sign-off") || !strings.Contains(d, "Added after the return.") {
		t.Fatalf("the link's page:\n%s", between(d, `class="panel hdiff"`, `</section>`))
	}
	// carol only returned it: the words, no link
	if c := cell("carol"); !strings.Contains(c, "edited after your review") || strings.Contains(c, "<a ") {
		t.Fatalf("carol's row:\n%s", c)
	}
}

// The since address is the engagement's: an account off the team gets the
// 404 of any page there, and no value of the request picks another base.
func TestHistorySinceOffTeam(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "rev2", Role: "reviewer"})
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta Corp"}, gitrepo.Author{Name: "dora", Email: "d@x"}); err != nil {
		t.Fatal(err)
	}
	e.toVerification(t)
	if err := e.srv.Store.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "Changed since.", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "rev2", "GET", sinceURL, nil, nil)
	other := e.do(t, "rev2", "GET", "/e/acme/f/999/history", nil, nil)
	if rec.Code != http.StatusNotFound || rec.Body.String() != other.Body.String() || strings.Contains(rec.Body.String(), "Changed since.") {
		t.Fatalf("off the team: %d\n%s", rec.Code, rec.Body.String())
	}
	// carol is on the team and never signed off: bob's name in the request
	// gives her nothing
	for _, q := range []string{"&user=bob", "&u=bob", "&by=bob"} {
		if b := e.do(t, "carol", "GET", sinceURL+q, nil, nil).Body.String(); strings.Contains(b, sinceLink) || strings.Contains(b, "since sign-off") {
			t.Fatalf("carol with %s sees bob's diff", q)
		}
	}
}

// A sign-off whose version the history does not hold (a hash kept from
// before an upgrade, a rewritten history) has nothing to compare with: the
// count slot shows a dash, since "−0 +0" would read as nothing changed.
func TestHistorySinceSignedVersionMissing(t *testing.T) {
	e := setup(t)
	e.toVerification(t)
	if err := e.srv.Store.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "Changed since.", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.DB().TxFor("acme", func(tx *db.Tx) error {
		_, err := tx.Exec("UPDATE reviewers SET signed_hash = ? WHERE eng = ? AND fid = ? AND username = ?", "0123456789abcdef", "acme", ref.F.Meta.ID, "bob")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "bob", "GET", sinceURL, nil, nil)
	b := rec.Body.String()
	head := between(b, `class="panel hdiff"`, `</section>`)
	if rec.Code != 200 || !strings.Contains(b, sinceLink) || !strings.Contains(head, `<span class="mono clip">since sign-off</span><span class="mono">—</span>`) || strings.Contains(head, "−0") {
		t.Fatalf("since a version the history lacks (%d):\n%s", rec.Code, head)
	}
}

// The simple workflow has no sign-off: no control, even where a database
// holds a reviewer row from before.
func TestHistorySinceSimpleWorkflow(t *testing.T) {
	e := setupSimple(t)
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.DB().TxFor("acme", func(tx *db.Tx) error {
		return tx.PutState("acme", ref.F.Meta.ID, db.State{Status: "draft", Reviewers: []db.Reviewer{{Name: "anna", SignedHash: ref.Full}}})
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "Changed since.", "", e.authorOf(wAnna)); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "anna", "GET", sinceURL, nil, nil).Body.String()
	if !strings.Contains(b, sinceSlot) || strings.Contains(b, sinceLink) || strings.Contains(b, "since sign-off") {
		t.Fatalf("the simple workflow:\n%s", between(b, `class="titlerow"`, `class="errslot"`))
	}
}
