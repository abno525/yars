package web

import (
	"image/color"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

func TestNewRetestLayout(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	b := e.do(t, "dora", "GET", "/e/acme/retest/new", nil, nil).Body.String()
	for _, want := range []string{"<h2>Retest</h2>", "<h2>Findings to retest</h2>", "<th", ">Original status<", `id="pick-F-001-sql-injection" checked`} {
		if !strings.Contains(b, want) {
			t.Fatalf("missing %q:\n%s", want, b)
		}
	}
	// Cancel then Create retest in the title row, as New engagement, Merge
	// and Purge have them. Under the list they stood lower with every
	// finding (56 px a row, no cap); New finding's bottom row sits under a
	// preview of fixed height, so it never moves, and these do not either.
	head := between(b, `<div class="titlerow">`, `<div class="errslot">`)
	if !strings.Contains(head, `<div class="actions"><a class="btn secondary w128" href="/e/acme" data-list="acme">Cancel</a><button class="btn primary w128">Create retest</button></div>`) {
		t.Fatalf("title row:\n%s", head)
	}
	if strings.Count(b, ">Create retest<") != 1 || strings.Count(b, ">Cancel</a>") != 1 {
		t.Fatalf("buttons drawn twice:\n%s", b)
	}
	noInline(t, "new retest", b)
}

// New retest offers the targets and contacts of the first test: ticked where
// there are any, off where there are none, and as chosen after a refusal.
func TestNewRetestCopy(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	st := e.srv.Store
	boxes := func(b string) string { return between(b, `<div class="takewith">`, "</div>") }
	const form = "/e/acme/retest/new"
	b := boxes(e.do(t, "dora", "GET", form, nil, nil).Body.String())
	wantAll(t, "nothing to copy", b, `name="copy" value="targets" disabled>Targets`, `name="copy" value="contacts" disabled>Contacts`)
	if err := st.UpdateTargets("acme", store.TargetsIn, []store.ScopeTarget{{Target: "app.example"}}, "", wDora); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateContacts("acme", []db.Contact{{Name: "Zoe"}}, store.ContactList.Hash(nil), wDora); err != nil {
		t.Fatal(err)
	}
	b = boxes(e.do(t, "dora", "GET", form, nil, nil).Body.String())
	wantAll(t, "both there", b, `value="targets" checked>`, `value="contacts" checked>`)
	post := url.Values{"id": {"rt"}, "name": {""}, "finding": {fdir}, "copy": {"targets"}}
	rec := e.do(t, "dora", "POST", form, post, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("without a name: %d", rec.Code)
	}
	wantAll(t, "after a refusal", boxes(rec.Body.String()), `value="targets" checked>`, `value="contacts">`)
	post.Set("name", "RT")
	if rec := e.do(t, "dora", "POST", form, post, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if sc, err := st.Scope("rt"); err != nil || len(sc.Targets) != 1 || sc.Targets[0].Target != "app.example" {
		t.Errorf("targets %+v %v", sc, err)
	}
	if got, err := st.Contacts("rt", wDora); err != nil || len(got) != 0 {
		t.Errorf("contacts %+v %v", got, err)
	}
}

// The new retest's ID is free: <eng>-retest, else -2, -3 … after it, as a
// new template's name is (CreateTemplate), so the form goes through as it opens.
func TestNewRetestFreeID(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	for i, want := range []string{"acme-retest", "acme-retest-2", "acme-retest-3"} {
		b := e.do(t, "dora", "GET", "/e/acme/retest/new", nil, nil).Body.String()
		if !strings.Contains(b, `name="id" value="`+want+`"`) {
			t.Fatalf("%d: want ID %s:\n%s", i, want, between(b, `name="id"`, ">"))
		}
		e.whileComplete(t, func() {
			if err := st.CreateRetest(store.Engagement{ID: want, Name: "RT"}, "acme", []string{fdir}, "", wDora); err != nil {
				t.Fatal(err)
			}
		})
	}
	// the ID of a deleted one is not free
	e.deleteEng(t, "acme-retest")
	if b := e.do(t, "dora", "GET", "/e/acme/retest/new", nil, nil).Body.String(); !strings.Contains(b, `name="id" value="acme-retest-4"`) {
		t.Fatalf("acme-retest is deleted: %s", between(b, `name="id"`, ">"))
	}
}

// The ID that New retest opens with goes through for a long ID too: the source's
// is cut to make room. One typed too long is refused in the form's place for
// it, with what was typed.
func TestNewRetestLongID(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	long := strings.Repeat("a", 56) + "-b" // 58 characters: with -retest one too many
	e.newEng(t, long, "alice")
	f, err := st.CreateFinding(long, "SQLi", e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	form := "/e/" + long + "/retest/new"
	for _, want := range []string{strings.Repeat("a", 56) + "-retest", strings.Repeat("a", 55) + "-retest-2"} {
		id := drawnID(e.do(t, "dora", "GET", form, nil, nil).Body.String())
		if id != want {
			t.Fatalf("the form opens with %q, want %q", id, want)
		}
		if err := st.CreateEngagement(store.Engagement{ID: id, Name: "Taken"}, wDora.GitAuthor()); err != nil {
			t.Fatal(err)
		}
	}
	typed := strings.Repeat("a", 65)
	rec := e.do(t, "dora", "POST", form, url.Values{"id": {typed}, "name": {"RT"}, "finding": {f.Dir}}, nil)
	b := rec.Body.String()
	if slot := between(b, `<div class="errslot">`, "</div>"); rec.Code != http.StatusBadRequest || !strings.Contains(slot, ">engagement ID: at most 64 characters<") || drawnID(b) != typed {
		t.Fatalf("typed too long: %d %s", rec.Code, slot)
	}
}

// drawnID is the ID in the form of New retest.
func drawnID(b string) string {
	return editorForm(between(b, `<form class="newretest"`, "</form>")).Get("id")
}

// D4: on a retest the Original starts collapsed; its head keeps Open.
func TestRetestOriginalCollapsed(t *testing.T) {
	e := setup(t)
	e.retestOfTest(t, "rt")
	b := e.do(t, "alice", "GET", "/e/rt/f/"+fdir, nil, nil).Body.String()
	orig := between(b, `<section class="panel compact orig">`, "</section>")
	if !strings.Contains(orig, `<details class="flush">`) || !strings.Contains(between(orig, "<summary>", "</summary>"), "<h2>Original</h2>") ||
		!strings.Contains(between(orig, `<div class="headacts flush">`, "</div>"), `href="/e/acme/f/001">Open</a>`) {
		t.Fatalf("Original:\n%s", orig)
	}
	// the user's choice is kept for this finding in this tab: setting the
	// result reloads the page and must not fold it away
	if js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String(); !strings.Contains(js, "yars-orig:") || !strings.Contains(js, "#retest .orig > details") {
		t.Fatal("app.js does not remember the Original")
	}
}

// A retester who is not on the original's team sees the text that was copied
// into the retest: the copy's first version, read from the retest's own
// repository. Never the original as it is now, no link to it, no status of
// it; pictures come from the copy.
func TestRetestOriginalForOffTeamRetester(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	st.UpdateSection("acme", fdir, "Steps to Reproduce", "Send `user=admin'--`.\n\n![shot](attachments/shot.png)", "", e.authorOf(wAlice))
	if _, err := st.AddAttachment("acme", fdir, "shot.png", testPNG(t, color.Black), e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	st.UpdateDetails("acme", fdir, map[string]string{"Location": "POST /login"}, "", e.authorOf(wAlice))
	e.retestOfTest(t, "rt")
	// the original changes after the copy, and alice leaves its team
	st.UpdateSection("acme", fdir, "Impact", "Later secret.", "", e.authorOf(wAlice))
	if err := st.AddMembers("rt", []string{"alice"}, wDora); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveMember("acme", "alice", wDora); err != nil {
		t.Fatal(err)
	}
	orig := func() string {
		t.Helper()
		b := e.do(t, "alice", "GET", "/e/rt/f/"+fdir, nil, nil).Body.String()
		i := strings.Index(b, `<section class="panel compact orig"`)
		if i < 0 {
			t.Fatalf("no Original panel:\n%s", b)
		}
		return b[i : i+strings.Index(b[i:], "</details>")]
	}
	p := orig()
	for _, want := range []string{"<h2>Original</h2>", "POST /login", "<code>user=admin", `src="/e/rt/f/001/attachments/shot.png?v=`, `<span class="slot w96"></span>`} {
		if !strings.Contains(p, want) {
			t.Fatalf("the Original panel lacks %q:\n%s", want, p)
		}
	}
	for _, no := range []string{"Later secret.", `href="/e/acme/f/001"`, `/e/acme/f/001/attachments`, `class="tag status-`, `<p class="muted">—</p>`} {
		if strings.Contains(p, no) {
			t.Fatalf("the Original panel holds %q:\n%s", no, p)
		}
	}
	// the retester edits the copy: the Original still shows what was copied
	if err := st.UpdateSection("rt", fdir, "Steps to Reproduce", "Retested: the payload is refused now.", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	if p := orig(); !strings.Contains(p, "<code>user=admin") || strings.Contains(p, "Retested: the payload is refused now.") {
		t.Fatalf("the Original follows the copy's edits:\n%s", p)
	}
	// back on the team: the original as it is, with Open
	st.AddMembers("acme", []string{"alice"}, wDora)
	if p := orig(); !strings.Contains(p, `href="/e/acme/f/001">Open</a>`) || !strings.Contains(p, "Later secret.") || !strings.Contains(p, `src="/e/acme/f/001/attachments/shot.png?v=`) {
		t.Fatalf("on the team again:\n%s", p)
	}
}

// The Original of a second retest says how the first one ended, for who can open
// the first; an original that is no retest has no result to show.
func TestRetestOriginalShowsItsResult(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	e.completeRetest(t)
	st := e.srv.Store
	if err := st.CreateRetest(store.Engagement{ID: "rt2", Name: "RT2"}, "rt", []string{fdir}, "", wDora); err != nil {
		t.Fatal(err)
	}
	rate := func(user, eng string) string {
		t.Helper()
		b := e.do(t, user, "GET", "/e/"+eng+"/f/"+fdir, nil, nil).Body.String()
		return between(between(b, `<section class="panel compact orig">`, "</section>"), `<div class="origrate">`, "</div>")
	}
	const ended = `<span class="tag result-not_fixed">Not fixed</span>`
	if r := rate("dora", "rt2"); !strings.HasSuffix(r, ended) {
		t.Errorf("the second retest: %q", r)
	}
	if r := rate("dora", "rt"); r == "" || strings.Contains(r, "result-") {
		t.Errorf("the first retest: %q", r)
	}
	if err := st.AddMembers("rt2", []string{"alice"}, wDora); err != nil && !strings.Contains(err.Error(), "already") {
		t.Fatal(err)
	}
	if err := st.RemoveMember("rt", "alice", wDora); err != nil {
		t.Fatal(err)
	}
	if r := rate("alice", "rt2"); r == "" || strings.Contains(r, "result-") {
		t.Errorf("off the first retest's team: %q", r)
	}
}

// The head of a retest's pages names and links the original engagement for who
// can open it. Somebody else reads the ID alone, as the retest's own
// engagement.yaml has it and as after the original was deleted.
func TestRetestHeadNamesTheOriginal(t *testing.T) {
	e := setup(t)
	e.retestOfTest(t, "rt")
	st := e.srv.Store
	if err := st.AddMembers("rt", []string{"alice"}, wDora); err != nil && !strings.Contains(err.Error(), "already") {
		t.Fatal(err)
	}
	head := func(user, path string) string {
		t.Helper()
		return between(e.do(t, user, "GET", path, nil, nil).Body.String(), `<p class="sub">`, "</p>")
	}
	pages := []string{"/e/rt", "/e/rt/board", "/e/rt/overview"}
	const linked = `Retest of <a href="/e/acme">ACME Web</a>`
	for _, p := range pages {
		if h := head("alice", p); !strings.HasSuffix(h, linked) {
			t.Errorf("%s on both teams: %q", p, h)
		}
	}
	if err := st.RemoveMember("acme", "alice", wDora); err != nil {
		t.Fatal(err)
	}
	for _, p := range pages {
		if h := head("alice", p); !strings.HasSuffix(h, "Retest of acme") {
			t.Errorf("%s off the original's team: %q", p, h)
		}
		if h := head("dora", p); !strings.HasSuffix(h, linked) {
			t.Errorf("%s as a director: %q", p, h)
		}
	}
}

func TestRetestSideBySide(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	st.UpdateSection("acme", fdir, "Steps to Reproduce", "Send `user=admin'--`.\n\n![shot](attachments/shot.png)", "", e.authorOf(wAlice))
	if _, err := st.AddAttachment("acme", fdir, "shot.png", testPNG(t, color.Black), e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	st.UpdateDetails("acme", fdir, map[string]string{"Location": "POST /login"}, "", e.authorOf(wAlice))
	e.retestOfTest(t, "rt")
	b := e.do(t, "alice", "GET", "/e/rt/f/"+fdir, nil, nil).Body.String()
	for _, want := range []string{`class="retestgrid"`, "<h2>Original</h2>", `class="btn secondary sm w96" href="/e/acme/f/001"`, "POST /login", "<code>user=admin", `src="/e/acme/f/001/attachments/shot.png?v=`, `class="seg fill n5 result-seg"`, ">Fixed<", ">Partially fixed<", ">Not fixed<", ">Risk accepted<", ">Not retested<", "Needs result"} {
		if !strings.Contains(b, want) {
			t.Fatalf("missing %q:\n%s", want, b)
		}
	}
	noInline(t, "retest finding", b)
	// someone off the original's team doesn't see its current content
	st.UpdateSection("acme", fdir, "Impact", "Later secret.", "", e.authorOf(wAlice))
	if err := st.AddMembers("rt", []string{"alice"}, wDora); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveMember("acme", "alice", wDora); err != nil {
		t.Fatal(err)
	}
	if b := e.do(t, "alice", "GET", "/e/rt/f/"+fdir, nil, nil).Body.String(); strings.Contains(b, "Later secret.") || !strings.Contains(b, "<h2>Original</h2>") {
		t.Fatalf("original leaked or panel gone:\n%s", b)
	}
	st.AddMembers("acme", []string{"alice"}, wDora)
	st.SetRetestResult("rt", fdir, "fixed", wDora)
	if b := e.do(t, "alice", "GET", "/e/rt/f/"+fdir, nil, nil).Body.String(); strings.Contains(b, ">Needs result<") || !strings.Contains(b, `value="fixed" checked`) {
		t.Fatalf("after result:\n%s", b)
	}
}
