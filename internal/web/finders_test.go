package web

import (
	"html"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

func foundForm(b string) string { return between(b, `action="`+fshort+`/finders"`, "</form>") }
func handForm(b string) string  { return between(b, `action="`+fshort+`/handover"`, "</form>") }

func (e *env) metaOf(t *testing.T, fid string) finding.Meta {
	t.Helper()
	ref, err := e.srv.Store.Finding("acme", fid)
	if err != nil {
		t.Fatal(err)
	}
	return ref.F.Meta
}

// Beside the co-authors: who found it, any enabled account, and who writes it
// from now on, somebody on the team who does not review it. For the author and
// directors.
func TestFindersForm(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.addUser(t, config.User{Username: "eve", Role: "pentester"}) // not on the team
	e.addUser(t, config.User{Username: "off", Role: "pentester"})
	st := e.srv.Store
	if err := st.DB().SetDisabled("off", true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetReviewers("acme", fdir, []string{"bob"}, wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFinders("acme", fdir, "", []string{"eve"}, wAlice); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"alice", "dora"} {
		wf := wfSection(t, e.do(t, u, "GET", fshort, nil, nil).Body.String())
		f := foundForm(wf)
		wantAll(t, u+": found by", f, `<h3>Found by</h3>`, `name="base" value="`+store.FindersHash(e.metaOf(t, fdir))+`"`,
			`name="finder" value="eve" checked`, `name="finder" value="alice"`, `name="finder" value="bob"`, `name="finder" value="pen2"`)
		if strings.Contains(f, `value="off"`) {
			t.Errorf("%s: a disabled account is offered", u)
		}
		h := handForm(wf)
		wantAll(t, u+": hand over", h, `<h3>Hand over</h3>`, `name="from" value="alice"`, `<option value="pen2">pen2</option>`, `name="stay" value="1"`)
		for _, not := range []string{"alice", "bob", "eve", "off"} {
			if strings.Contains(h, `<option value="`+not+`"`) {
				t.Errorf("%s: handed over to %s", u, not)
			}
		}
	}
	if wf := wfSection(t, e.do(t, "pen2", "GET", fshort, nil, nil).Body.String()); foundForm(wf) != "" || handForm(wf) != "" {
		t.Errorf("a colleague's:\n%s", wf)
	}
}

func TestFindersPost(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	base := store.FindersHash(e.metaOf(t, fdir))
	post := fshort + "/finders"
	if rec := e.do(t, "alice", "POST", post, url.Values{"finder": {"pen2"}, "base": {base}}, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != fshort {
		t.Fatalf("code %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if got := e.metaOf(t, fdir).FoundBy; !slices.Equal(got, []string{"pen2"}) {
		t.Fatalf("found by %q", got)
	}
	for _, c := range []struct {
		user string
		form url.Values
		says string
	}{
		{"alice", url.Values{"finder": {"dora"}, "base": {base}}, "who found it changed since you opened the page; choose again"},
		{"pen2", url.Values{"finder": {"dora"}}, "only the author, a director or a lead can change who found it"},
		{"alice", url.Values{"finder": {"mallory"}}, "mallory is not an enabled account"},
	} {
		if b := e.denied(t, c.user, post, c.form); !strings.Contains(html.UnescapeString(b), `<p class="error banner">`+c.says) {
			t.Errorf("%s, %v: no refusal on the page", c.user, c.form)
		}
	}
	if rec := e.do(t, "alice", "POST", post, url.Values{}, nil); rec.Code != http.StatusSeeOther || len(e.metaOf(t, fdir).FoundBy) != 0 {
		t.Fatalf("emptied: %d", rec.Code)
	}
}

// The head says who writes it and who found it, once that is somebody else.
func TestHandOverPost(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	post := fshort + "/handover"
	if b := e.do(t, "bob", "GET", fshort, nil, nil).Body.String(); strings.Contains(b, "found by") {
		t.Error("the author alone found it: said on the page")
	}
	if b := e.denied(t, "alice", post, url.Values{"to": {""}, "from": {"alice"}}); !strings.Contains(b, "choose who writes the finding") {
		t.Error("nobody chosen: no refusal")
	}
	if rec := e.do(t, "alice", "POST", post, url.Values{"to": {"pen2"}, "from": {"alice"}, "stay": {"1"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("code %d", rec.Code)
	}
	if m := e.metaOf(t, fdir); m.Author != "pen2" || !slices.Equal(m.CoAuthors, []string{"alice"}) || !slices.Equal(m.FoundBy, []string{"alice"}) {
		t.Fatalf("author %q, co-authors %q, found by %q", m.Author, m.CoAuthors, m.FoundBy)
	}
	if b := e.denied(t, "dora", post, url.Values{"to": {"alice"}, "from": {"alice"}}); !strings.Contains(b, "the author changed since you opened the page") {
		t.Error("an old page: no refusal")
	}
	b := e.do(t, "bob", "GET", fshort, nil, nil).Body.String()
	wantAll(t, "the head", b, `<span class="name">by pen2</span><span>+1</span>`, `title="alice"><span class="name">· found by alice</span></span>`)
	if err := e.srv.Store.SetFinders("acme", fdir, "", []string{"alice", "dora"}, wDora); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "two finders", e.do(t, "bob", "GET", fshort, nil, nil).Body.String(), `title="alice, dora"><span class="name">· found by alice</span><span>+1</span></span>`)
}

// The simple bar has them too.
func TestFindersSimple(t *testing.T) {
	e := setupSimple(t)
	wf := wfBar(t, e.do(t, "ben", "GET", fshort, nil, nil).Body.String())
	wantAll(t, "found by", foundForm(wf), `name="finder" value="ben"`)
	wantAll(t, "hand over", handForm(wf), `<option value="ben">ben</option>`)
	if rec := e.do(t, "ben", "POST", fshort+"/handover", url.Values{"to": {"ben"}, "from": {"anna"}}, nil); rec.Code != http.StatusSeeOther || e.metaOf(t, fdir).Author != "ben" {
		t.Fatalf("code %d, author %q", rec.Code, e.metaOf(t, fdir).Author)
	}
}

// New finding asks who found it: empty is who makes it. A refused form keeps it.
func TestNewFindingFoundBy(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	const page = "/e/acme/findings/new"
	b := e.do(t, "alice", "GET", page, nil, nil).Body.String()
	sel := between(b, `<select name="found_by"`, "</select>")
	wantAll(t, "the field", sel, `<option value="">—</option>`, `<option value="pen2">pen2</option>`, `<option value="bob">bob</option>`)
	if strings.Contains(sel, `value="alice"`) {
		t.Error("oneself is offered")
	}
	b = e.do(t, "alice", "POST", page, url.Values{"title": {""}, "mode": {"blank"}, "found_by": {"pen2"}}, nil).Body.String()
	wantAll(t, "after a refusal", b, `<option value="pen2" selected>pen2</option>`)
	rec := e.do(t, "alice", "POST", page, url.Values{"title": {"Zed"}, "mode": {"blank"}, "found_by": {"mallory"}}, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "mallory is not an enabled account") {
		t.Errorf("no account: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", page, url.Values{"title": {"Zed"}, "mode": {"blank"}, "found_by": {"pen2"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("code %d", rec.Code)
	}
	if m := e.metaOf(t, "F-002-zed"); m.Author != "alice" || !slices.Equal(m.FoundBy, []string{"pen2"}) {
		t.Errorf("author %q, found by %q", m.Author, m.FoundBy)
	}
}

// Make finding asks who writes it once somebody else can; alone there is
// nothing to choose, and one press makes it.
func TestMakeFindingWriterField(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	st := e.srv.Store
	n, err := st.CreateNote("acme", "Open bucket", "s3.acme.test", "info", "Public.", wAlice)
	if err != nil {
		t.Fatal(err)
	}
	board := "/e/acme/board?n=" + store.NoteID(n.Num)
	b := e.do(t, "alice", "GET", board, nil, nil).Body.String()
	wantAll(t, "the form", b, `<summary class="btn primary sm w136" aria-keyshortcuts="M">Make finding</summary>`,
		`<option value="alice">alice</option>`, `<option value="pen2">pen2</option>`)
	post := "/e/acme/board/n/" + store.NoteID(n.Num) + "/finding"
	hx := map[string]string{"HX-Request": "true"}
	if rec := e.do(t, "alice", "POST", post, url.Values{"writer": {"mallory"}}, hx); rec.Code != http.StatusBadRequest || !strings.Contains(html.UnescapeString(rec.Body.String()), "mallory is not an enabled account on this engagement's team") {
		t.Errorf("off the team: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", post, url.Values{"writer": {"pen2"}}, hx); rec.Code != http.StatusOK {
		t.Fatalf("code %d", rec.Code)
	}
	if m := e.metaOf(t, "F-002-open-bucket"); m.Author != "pen2" || !slices.Equal(m.FoundBy, []string{"alice"}) {
		t.Errorf("author %q, found by %q", m.Author, m.FoundBy)
	}

	alone := setupSimple(t)
	if err := alone.srv.Store.DB().SetDisabled("ben", true); err != nil {
		t.Fatal(err)
	}
	n, err = alone.srv.Store.CreateNote("acme", "Open bucket", "s3.acme.test", "info", "Public.", wAnna)
	if err != nil {
		t.Fatal(err)
	}
	b = alone.do(t, "anna", "GET", "/e/acme/board?n="+store.NoteID(n.Num), nil, nil).Body.String()
	wantAll(t, "alone", b, `<button class="btn primary sm w136" aria-keyshortcuts="M">Make finding</button>`)
}

// The list filters by who found it, and keeps the filter in its links; a
// finding that names nobody was found by its author.
func TestFindingsByFinder(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	st := e.srv.Store
	if _, err := st.CreateFinding("acme", "Second", e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	if err := st.SetFinders("acme", fdir, "", []string{"pen2"}, wAlice); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "bob", "GET", "/e/acme", nil, nil).Body.String()
	sel := between(b, `<select name="found_by"`, "</select>")
	wantAll(t, "the filter", sel, `<option value="">Found by</option>`, `<option value="dora">dora</option>`, `<option value="pen2">pen2</option>`)
	if strings.Contains(sel, `value="alice"`) {
		t.Error("alice found nothing")
	}
	b = e.do(t, "bob", "GET", "/e/acme?found_by=pen2", nil, nil).Body.String()
	wantAll(t, "pen2's", b, `data-fid="`+fdir+`"`, `<option value="pen2" selected>pen2</option>`, `href="/e/acme?found_by=pen2&amp;status=draft"`)
	if strings.Contains(b, `data-fid="F-002-second"`) {
		t.Error("dora's is in the list")
	}
}

// A retest names who tested it: the finders of the findings copied into it
// tested its source.
func TestTestersRetestFinders(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.addUser(t, config.User{Username: "eve", Role: "pentester"}) // not on the team
	st := e.srv.Store
	if err := st.SetFinders("acme", fdir, "", []string{"eve"}, wAlice); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "the source", e.testersField(t, "alice"), "alice, eve, pen2")
	e.toComplete(t)
	if err := st.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{fdir}, "alice", wDora); err != nil {
		t.Fatal(err)
	}
	eng, err := st.Engagement("rt")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := e.srv.testersOf(eng); err != nil || strings.Contains(got, "eve") {
		t.Errorf("the retest: %q %v", got, err)
	}
}
