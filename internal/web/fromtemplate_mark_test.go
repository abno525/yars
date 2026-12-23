package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// marked is a chip in the colour of a template that was updated.
func marked(chip string) string {
	return strings.Replace(chip, `class="idchip"`, `class="idchip warn"`, 1)
}

// dismissForm is Compare's Dismiss for the version commit.
func dismissForm(commit string) string {
	return `<div class="actions"><form method="post" action="` + cmpURL + `/dismiss"><input type="hidden" name="commit" value="` + commit + `"><button class="btn secondary w128">Dismiss</button></form><a `
}

const (
	noDismiss = `<div class="actions"><span class="slot w128"></span><a `
	noSeen    = `<span class="pstate"></span>`
)

// headSlot is the template slot in the head of the finding at url, as user
// sees it.
func (e *env) headSlot(t *testing.T, user, url string) string {
	t.Helper()
	return tplSlot(t, e.do(t, user, "GET", url, nil, nil).Body.String())
}

// dismissed presses Dismiss as user, which goes back to the finding.
func (e *env) dismissed(t *testing.T, user, commit string) {
	t.Helper()
	rec := e.do(t, user, "POST", cmpURL+"/dismiss", url.Values{"commit": {commit}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/f/002" {
		t.Fatalf("Dismiss as %s: %d %q\n%s", user, rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
}

// The chip has the colour on an open finding whose template changed something
// the finding took, and nowhere else. Its text and its slot are the same.
func TestTemplateMark(t *testing.T) {
	e := setup(t)
	ref := e.templated(t, wAlice)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	plain := chip("v1 → v2")
	for _, c := range []struct {
		st   db.State
		want string
	}{
		{db.State{Status: "draft"}, marked(plain)},
		{db.State{Status: "verification", Reviewers: []db.Reviewer{{Name: "bob"}}}, marked(plain)},
		{db.State{Status: "complete", ApprovedHash: ref.Full}, plain},
		{db.State{Status: "reported", ApprovedHash: ref.Full}, plain},
		{db.State{Status: "withdrawn", WithdrawnBy: "alice", WithdrawnReason: "x"}, plain},
	} {
		e.putState(t, "F-002", c.st)
		if got := e.headSlot(t, "dora", "/e/acme/f/002"); got != c.want {
			t.Errorf("%s:\n%s, want\n%s", c.st.Status, got, c.want)
		}
		if b := e.compared(t, "dora"); strings.Contains(b, dismissForm(tplHead(t, e))) != (c.want != plain) || strings.Contains(b, noDismiss) != (c.want == plain) {
			t.Errorf("Compare, %s: %s", c.st.Status, between(b, `<div class="titlerow">`, `<div class="errslot">`))
		}
	}

	e.putState(t, "F-002", db.State{Status: "complete", ApprovedHash: ref.Full})
	if err := e.srv.Store.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{ref.Dir}, "", wDora); err != nil {
		t.Fatal(err)
	}
	if got, want := e.headSlot(t, "dora", "/e/rt/f/002"), strings.Replace(plain, "/e/acme/", "/e/rt/", 1); got != want {
		t.Errorf("a retest's copy:\n%s, want\n%s", got, want)
	}

	e.putState(t, "F-002", db.State{Status: "draft"})
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if got := e.headSlot(t, "dora", "/e/acme/f/002"); got != plain {
		t.Errorf("archived: %s", got)
	}
	if b := e.compared(t, "dora"); !strings.Contains(b, noDismiss) {
		t.Error("archived: Compare has Dismiss")
	}
}

// A newer version that changed nothing the finding took has no colour.
func TestTemplateMarkOnlyWhatIsTaken(t *testing.T) {
	e := setup(t)
	e.templated(t, wAlice)
	e.pushTpl(t, func(s string) string { return strings.Replace(s, "title: Missing HSTS", "title: No HSTS", 1) })
	if got, want := e.headSlot(t, "alice", "/e/acme/f/002"), strings.Replace(chip("v1 → v2"), "Missing HSTS", "No HSTS", 1); got != want {
		t.Errorf("%s, want\n%s", got, want)
	}
	if b := e.compared(t, "alice"); !strings.Contains(b, noDismiss) || !strings.Contains(b, noSeen) {
		t.Error("Compare has Dismiss, or no slot for what was dismissed")
	}
}

func TestTemplateMarkStyle(t *testing.T) {
	wantAll(t, "style.css", stylesheet(t), ".tplslot .idchip.warn { background: var(--warn-tag); color: var(--on-pale); border-color: transparent; }")
}

// Dismiss is for the author and directors. It takes the colour off for
// everybody, and Compare says which version, who and when.
func TestDismissButton(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.templated(t, wAlice)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	second := tplHead(t, e)
	for _, u := range []string{"alice", "bob", "pen2", "dora"} {
		b, may := e.compared(t, u), u == "alice" || u == "dora"
		if strings.Contains(b, dismissForm(second)) != may || strings.Contains(b, noDismiss) == may || !strings.Contains(b, noSeen) {
			t.Errorf("as %s: %s", u, between(b, `<div class="titlerow">`, `<div class="lines flush">`))
		}
		if got := e.headSlot(t, u, "/e/acme/f/002"); got != marked(chip("v1 → v2")) {
			t.Errorf("the chip as %s: %s", u, got)
		}
	}
	n := e.commits(t)
	e.dismissed(t, "alice", second)
	if got := e.commits(t); got != n {
		t.Errorf("%d commits made", got-n)
	}
	seen, err := e.srv.Store.DB().TemplateSeen("acme", "F-002")
	if err != nil {
		t.Fatal(err)
	}
	// the slot cuts a long text at its end: the name, which the title has
	row := func(n, by string) string {
		return `<span class="pstate" title="Dismissed ` + n + ` · ` + by + `">Dismissed ` + n + ` · ` + string(timeElAt(seen.At, shapeDay)) + ` · ` + by + `</span>`
	}
	for _, u := range []string{"alice", "bob", "dora"} {
		b := e.compared(t, u)
		if !strings.Contains(b, noDismiss) || !strings.Contains(b, row("v2", "alice")) {
			t.Errorf("after it as %s: %s", u, between(b, `<div class="titlerow">`, `<div class="lines flush">`))
		}
		if got := e.headSlot(t, u, "/e/acme/f/002"); got != chip("v1 → v2") {
			t.Errorf("the chip after it as %s: %s", u, got)
		}
	}
	noInline(t, "Compare", e.compared(t, "alice"))

	// the next change brings it back; the version dismissed still stands there
	e.saveTpl(t, "Impact", "Traffic can be changed.")
	if b := e.compared(t, "alice"); !strings.Contains(b, dismissForm(tplHead(t, e))) || !strings.Contains(b, row("v2", "alice")) {
		t.Errorf("a third version: %s", between(b, `<div class="titlerow">`, `<div class="lines flush">`))
	}
	if got := e.headSlot(t, "alice", "/e/acme/f/002"); got != marked(chip("v1 → v3")) {
		t.Errorf("the chip at a third version: %s", got)
	}
}

// Use alone leaves the colour: the rest of the change may still matter.
func TestUseKeepsMark(t *testing.T) {
	e := setup(t)
	e.templated(t, wAlice)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	e.used(t, "alice", useForm(t, e.compared(t, "alice"), "Impact"))
	if got := e.headSlot(t, "alice", "/e/acme/f/002"); got != marked(chip("v1 → v2")) {
		t.Errorf("the chip: %s", got)
	}
	if b := e.compared(t, "alice"); !strings.Contains(b, dismissForm(tplHead(t, e))) {
		t.Error("no Dismiss")
	}
}

// An open head follows a Dismiss, which changes no finding file.
func TestHeadFollowsDismiss(t *testing.T) {
	e := setup(t)
	e.templated(t, wAlice)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	live := func(b string) string {
		t.Helper()
		return strings.ReplaceAll(regexp.MustCompile(`hx-get="([^"]+)"`).FindStringSubmatch(openTag(t, b, "fhead"))[1], "&amp;", "&")
	}
	head := live(e.do(t, "bob", "GET", "/e/acme/f/002", nil, nil).Body.String())
	if rec := e.do(t, "bob", "GET", head, nil, hxReq); rec.Code != http.StatusNoContent {
		t.Fatalf("nothing changed: %d", rec.Code)
	}
	e.dismissed(t, "dora", tplHead(t, e))
	rec := e.do(t, "bob", "GET", head, nil, hxReq)
	if rec.Code != http.StatusOK || tplSlot(t, rec.Body.String()) != chip("v1 → v2") {
		t.Fatalf("after Dismiss: %d\n%s", rec.Code, rec.Body.String())
	}
	if rec := e.do(t, "bob", "GET", live(rec.Body.String()), nil, hxReq); rec.Code != http.StatusNoContent {
		t.Errorf("the new head's own address: %d", rec.Code)
	}
}

func TestDismissAccess(t *testing.T) {
	e := setup(t)
	e.outsider(t)
	ref := e.templated(t, wAlice)
	first := tplHead(t, e)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	second := tplHead(t, e)
	refused := func(when, user, path, commit string, code int, msg string) {
		t.Helper()
		rec := e.do(t, user, "POST", path, url.Values{"commit": {commit}}, nil)
		if rec.Code != code || !strings.Contains(rec.Body.String(), msg) {
			t.Errorf("%s: %d\n%s", when, rec.Code, rec.Body.String())
		}
		var n int
		if err := e.srv.Store.DB().QueryRow("SELECT count(*) FROM template_seen").Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: %d rows, %v", when, n, err)
		}
	}
	const who = "only the author or a director can dismiss a template version"
	post := cmpURL + "/dismiss"
	other := e.do(t, "eve", "POST", "/e/acme/f/002/history/restore", url.Values{}, nil)
	if other.Code != http.StatusNotFound {
		t.Fatalf("an account of another team: %d", other.Code)
	}
	refused("an account of another team", "eve", post, second, other.Code, other.Body.String())
	refused("a reviewer", "bob", post, second, http.StatusForbidden, who)
	refused("an unknown commit", "alice", post, strings.Repeat("a", 40), http.StatusNotFound, "")
	refused("no commit", "alice", post, "", http.StatusNotFound, "")
	refused("the recorded commit", "alice", post, first, http.StatusNotFound, "")
	refused("a finding without a template", "alice", fshort+"/from-template/dismiss", second, http.StatusNotFound, "")
	e.putState(t, "F-002", db.State{Status: "complete", ApprovedHash: ref.Full})
	refused("complete", "dora", post, second, http.StatusForbidden, "a draft or a finding in verification")
	e.putState(t, "F-002", db.State{Status: "draft"})
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	refused("archived", "dora", post, second, http.StatusForbidden, "archived")
}

// In the simple workflow everybody sees the colour and may dismiss it, on a
// colleague's draft too.
func TestTemplateMarkSimple(t *testing.T) {
	e := setupSimple(t)
	ref := e.templated(t, wAnna)
	e.saveTpl(t, "Impact", "Traffic can be read.")
	if got := e.headSlot(t, "ben", "/e/acme/f/002"); got != marked(chip("v1 → v2")) {
		t.Fatalf("the chip: %s", got)
	}
	if b := e.compared(t, "ben"); !strings.Contains(b, dismissForm(tplHead(t, e))) {
		t.Fatal("no Dismiss")
	}
	e.dismissed(t, "ben", tplHead(t, e))
	if got := e.headSlot(t, "anna", "/e/acme/f/002"); got != chip("v1 → v2") {
		t.Errorf("the chip after it: %s", got)
	}
	e.saveTpl(t, "Impact", "Traffic can be changed.")
	e.putState(t, "F-002", db.State{Status: "complete", ApprovedHash: ref.Full})
	if got := e.headSlot(t, "anna", "/e/acme/f/002"); got != chip("v1 → v3") {
		t.Errorf("complete: %s", got)
	}
}
