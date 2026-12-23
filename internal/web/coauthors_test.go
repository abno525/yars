package web

import (
	"html"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// coForm is the co-authors' form in the bar b, "" without one.
func coForm(b string) string { return between(b, `action="`+fshort+`/coauthors"`, "</form>") }

func (e *env) coAuthors(t *testing.T) []string {
	t.Helper()
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	return ref.F.Meta.CoAuthors
}

// The + beside the reviewers opens both lists for the author and directors, a
// co-author has the reviewers' alone, a reviewer neither.
func TestCoAuthorsForm(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.addUser(t, config.User{Username: "eve", Role: "pentester"}) // not on the team
	e.addUser(t, config.User{Username: "off", Role: "pentester"})
	st := e.srv.Store
	if err := st.DB().AddMembers("acme", "off"); err != nil {
		t.Fatal(err)
	}
	if err := st.DB().SetDisabled("off", true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetReviewers("acme", fdir, []string{"bob"}, wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCoAuthors("acme", fdir, "", []string{"pen2"}, wAlice); err != nil {
		t.Fatal(err)
	}
	box := func(n string, on bool) string {
		c := ""
		if on {
			c = " checked"
		}
		return `<label><input type="checkbox" name="coauthor" value="` + n + `"` + c + `><span class="name" title="` + n + `">` + n + `</span></label>`
	}
	ref, _ := st.Finding("acme", fdir)
	for _, u := range []string{"alice", "dora"} {
		wf := wfSection(t, e.do(t, u, "GET", fshort, nil, nil).Body.String())
		f := coForm(wf)
		for _, want := range []string{`<h3>Co-authors</h3>`, `<input type="hidden" name="base" value="` + store.CoAuthorsHash(ref.F.Meta) + `">`,
			box("pen2", true), box("carol", false), box("dora", false),
			`<button class="btn save sm w96" aria-keyshortcuts="Control+S Control+Enter">Save</button>`} {
			if !strings.Contains(f, want) {
				t.Errorf("%s: no %s in:\n%s", u, want, f)
			}
		}
		for _, not := range []string{`value="alice"`, `value="bob"`, `value="eve"`, `value="off"`} {
			if strings.Contains(f, not) {
				t.Errorf("%s: %s is offered", u, not)
			}
		}
		if !strings.Contains(wf, "<h3>Reviewers</h3>") || strings.Count(wf, `<div class="picker">`) != 1 || strings.Contains(wf, `name="reviewer" value="pen2"`) {
			t.Errorf("%s: the reviewers' form:\n%s", u, wf)
		}
	}
	// a director who writes is no reviewer
	if err := st.SetCoAuthors("acme", fdir, "", []string{"pen2", "dora"}, wAlice); err != nil {
		t.Fatal(err)
	}
	co := wfSection(t, e.do(t, "pen2", "GET", fshort, nil, nil).Body.String())
	if coForm(co) != "" || strings.Contains(co, "<h3>Co-authors</h3>") || !strings.Contains(co, "<h3>Reviewers</h3>") || !strings.Contains(co, `name="reviewer" value="bob" checked`) || strings.Contains(co, `name="reviewer" value="dora"`) {
		t.Errorf("a co-author's:\n%s", co)
	}
	if wf := wfSection(t, e.do(t, "bob", "GET", fshort, nil, nil).Body.String()); strings.Contains(wf, "picker") {
		t.Errorf("a reviewer's:\n%s", wf)
	}
	// who is on the list has a ticked row, whoever it is: a Save drops nobody
	// whose row was not shown
	bad := `<b>x`
	e.putMeta(t, ref, "co_authors", []string{"pen2", "left", bad, "bob"})
	if err := st.DB().RemoveMember("acme", "pen2"); err != nil {
		t.Fatal(err)
	}
	f := coForm(e.do(t, "alice", "GET", fshort, nil, nil).Body.String())
	for _, n := range []string{"pen2", "left", "bob", html.EscapeString(bad)} {
		if strings.Count(f, box(n, true)) != 1 {
			t.Errorf("no ticked %s in:\n%s", n, f)
		}
	}
	if strings.Contains(f, bad) {
		t.Error("a name is not escaped")
	}
	// not on an archived engagement
	if err := st.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if coForm(e.do(t, "dora", "GET", fshort, nil, nil).Body.String()) != "" {
		t.Error("a form on an archived engagement")
	}
}

func TestCoAuthorsPost(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	st := e.srv.Store
	ref, _ := st.Finding("acme", fdir)
	base := store.CoAuthorsHash(ref.F.Meta)
	post := fshort + "/coauthors"
	if rec := e.do(t, "alice", "POST", post, url.Values{"coauthor": {"pen2"}, "base": {base}}, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != fshort {
		t.Fatalf("code %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if got := e.coAuthors(t); !slices.Equal(got, []string{"pen2"}) || e.lastCommit(t) != "alice|F-001: co-authors" {
		t.Fatalf("%q, commit %q", got, e.lastCommit(t))
	}
	for _, c := range []struct {
		user string
		form url.Values
		says string
	}{
		{"alice", url.Values{"coauthor": {"dora"}, "base": {base}}, "the co-authors changed since you opened the page; choose again"},
		{"pen2", url.Values{"coauthor": {"pen2", "dora"}}, "only the author or a director can change the co-authors"},
		{"bob", url.Values{"coauthor": {"bob"}}, "only the author or a director can change the co-authors"},
		{"alice", url.Values{"coauthor": {"mallory"}}, "mallory is not an enabled account on this engagement's team"},
		{"alice", url.Values{"coauthor": {"alice"}}, "co_authors names the author"},
	} {
		if b := e.denied(t, c.user, post, c.form); !strings.Contains(html.UnescapeString(b), `<p class="error banner">`+c.says) {
			t.Errorf("%s, %v: no refusal on the page", c.user, c.form)
		}
	}
	if got := e.coAuthors(t); !slices.Equal(got, []string{"pen2"}) {
		t.Fatalf("after the refusals: %q", got)
	}
	// from another site, and from somebody who does not see the engagement
	if rec := e.do(t, "alice", "POST", post, url.Values{}, map[string]string{"Origin": "https://evil.example"}); rec.Code != http.StatusForbidden {
		t.Errorf("a foreign origin: %d", rec.Code)
	}
	e.addUser(t, config.User{Username: "eve", Role: "pentester"})
	if rec := e.do(t, "eve", "POST", post, url.Values{"coauthor": {"eve"}}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("another team: %d", rec.Code)
	}
	// no tick empties the list
	if rec := e.do(t, "alice", "POST", post, url.Values{}, nil); rec.Code != http.StatusSeeOther || len(e.coAuthors(t)) != 0 {
		t.Fatalf("emptied: %d, %q", rec.Code, e.coAuthors(t))
	}
}

// The simple bar has the + beside the author's chip, and its place once the
// list cannot change.
func TestCoAuthorsSimple(t *testing.T) {
	e := setupSimple(t)
	const slot = `<span class="slot plus"></span>`
	wf := wfBar(t, e.do(t, "ben", "GET", fshort, nil, nil).Body.String())
	if f := coForm(wf); !strings.Contains(wf, `<details class="pop coauth">`) || strings.Contains(wf, slot) || !strings.Contains(f, `name="coauthor" value="ben"`) || strings.Contains(f, `value="anna"`) {
		t.Fatalf("draft:\n%s", wf)
	}
	if rec := e.do(t, "ben", "POST", fshort+"/coauthors", url.Values{"coauthor": {"ben"}}, nil); rec.Code != http.StatusSeeOther || !slices.Equal(e.coAuthors(t), []string{"ben"}) {
		t.Fatalf("code %d, %q", rec.Code, e.coAuthors(t))
	}
	e.toCompleteSimple(t)
	if wf := wfBar(t, e.do(t, "anna", "GET", fshort, nil, nil).Body.String()); coForm(wf) != "" || !strings.Contains(wf, slot) {
		t.Fatalf("complete:\n%s", wf)
	}
	// alone, nobody to choose
	d := e.srv.Store.DB()
	if err := e.srv.Store.Transition("acme", fdir, workflow.Reopen, "again", wAnna); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.SetCoAuthors("acme", fdir, "", nil, wAnna); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDisabled("ben", true); err != nil {
		t.Fatal(err)
	}
	if f := coForm(e.do(t, "anna", "GET", fshort, nil, nil).Body.String()); !strings.Contains(f, `<span class="muted">—</span>`) {
		t.Fatalf("nobody:\n%s", f)
	}
}

// The head and the Author column name the author and count the co-authors: a
// long name is cut, the count is not.
func TestByline(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	cell := func() string { return frow(e.do(t, "bob", "GET", "/e/acme", nil, nil).Body.String(), fdir) }
	head := func() string { return e.do(t, "bob", "GET", fshort, nil, nil).Body.String() }
	if h, c := head(), cell(); !strings.Contains(h, `<span class="muted by" title="alice">by alice</span>`) || !strings.Contains(c, `<td class="clip">alice</td>`) {
		t.Fatalf("without a co-author:\n%s", c)
	}
	for _, c := range []struct {
		co     []string
		title  string
		number string
	}{{[]string{"pen2"}, "alice, pen2", "+1"}, {[]string{"dora", "pen2"}, "alice, dora, pen2", "+2"}} {
		if err := e.srv.Store.SetCoAuthors("acme", fdir, "", c.co, wAlice); err != nil {
			t.Fatal(err)
		}
		if h, want := head(), `<span class="muted by names" title="`+c.title+`"><span class="name">by alice</span><span>`+c.number+`</span></span>`; !strings.Contains(html.UnescapeString(h), want) {
			t.Errorf("no %s in the head", want)
		}
		if r, want := cell(), `<td class="clip" title="`+c.title+`"><span class="names"><span class="name">alice</span><span>`+c.number+`</span></span></td>`; !strings.Contains(html.UnescapeString(r), want) {
			t.Errorf("no %s in:\n%s", want, r)
		}
	}
	css := stylesheet(t)
	for _, want := range []string{".names { display: flex; gap: 4px; min-width: 0; }", ".names > .name { min-width: 0; overflow: hidden; text-overflow: ellipsis; }", ".names > .name + span { flex: none; }"} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}

// A merge makes the finding's authors co-authors of the target: they are among
// what moves.
func TestMergePageAuthors(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	for _, want := range []string{"1", "2"} {
		b := e.do(t, "dora", "GET", fshort+"/merge", nil, nil).Body.String()
		if moves := between(b, "<h2>Moves</h2>", "</section>"); !strings.Contains(moves, `<tr><td>Attachments</td><td class="num">0</td></tr><tr><td>Authors</td><td class="num">`+want+`</td></tr>`) {
			t.Errorf("want %s:\n%s", want, moves)
		}
		if err := e.srv.Store.SetCoAuthors("acme", fdir, "", []string{"pen2"}, wAlice); err != nil {
			t.Fatal(err)
		}
	}
}

// A co-author's page is an author's: their own finding in verification, Take
// back beside no sign-off, and Returned to me in the inbox.
func TestCoAuthorsPage(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	st := e.srv.Store
	if err := st.SetCoAuthors("acme", fdir, "", []string{"pen2"}, wAlice); err != nil {
		t.Fatal(err)
	}
	e.toVerification(t)
	wf := wfSection(t, e.do(t, "pen2", "GET", fshort, nil, nil).Body.String())
	if !strings.Contains(wf, "Own finding") || !strings.Contains(wf, `data-action="take_back"`) || strings.Contains(wf, `data-action="clear"`) {
		t.Errorf("in verification:\n%s", wf)
	}
	if err := st.Transition("acme", fdir, workflow.Return, "more detail", wBob); err != nil {
		t.Fatal(err)
	}
	for _, u := range []config.User{wAlice, {Username: "pen2", Role: "pentester"}} {
		if q := e.srv.queueOf(u, workflow.InboxReturned); len(q) != 1 {
			t.Errorf("%s: Returned to me has %d", u.Username, len(q))
		}
	}
}
