package web

import (
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// titleEdit is the finding's title editor, as a double-click and Rename ask
// for it.
const titleEdit = fshort + "/title/edit"

var h1Re = regexp.MustCompile(`<h1 [^>]*>`)

// headH1 is the opening tag of the title in a page or head b.
func headH1(t *testing.T, b string) string {
	t.Helper()
	h := h1Re.FindString(between(b, `id="fhead"`, "</h1>"))
	if h == "" {
		t.Fatalf("no title:\n%s", b)
	}
	return h
}

// commits counts the commits of the test engagement's repository.
func (e *env) commits(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("git", "-C", filepath.Join(e.dir, "engagements", "acme"), "rev-list", "--count", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A double-click on the title opens the title editor in the head's place:
// the h1 asks for it, on the page and in the live head. On a locked finding
// (a complete one for a pentester, an archived engagement for anyone) the h1
// asks for nothing.
func TestTitleDoubleClickOpensEditor(t *testing.T) {
	e := setup(t)
	dbl := `hx-get="` + titleEdit + `" hx-trigger="dblclick" hx-target="#fhead" hx-swap="outerHTML"`
	for _, p := range []string{fshort, fshort + "/head"} {
		if h := headH1(t, e.do(t, "alice", "GET", p, nil, nil).Body.String()); !strings.HasPrefix(h, `<h1 title="SQL injection"`) || !strings.Contains(h, dbl) {
			t.Errorf("%s: %s", p, h)
		}
	}
	e.toComplete(t)
	if h := headH1(t, e.do(t, "alice", "GET", fshort, nil, nil).Body.String()); strings.Contains(h, "hx-") || strings.Contains(h, "dblclick") {
		t.Errorf("a complete finding, a pentester: %s", h)
	}
	if h := headH1(t, e.do(t, "dora", "GET", fshort, nil, nil).Body.String()); !strings.Contains(h, dbl) {
		t.Errorf("a complete finding, a director: %s", h)
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{fshort, fshort + "/head"} {
		if h := headH1(t, e.do(t, "dora", "GET", p, nil, nil).Body.String()); strings.Contains(h, "hx-") {
			t.Errorf("an archived engagement, %s: %s", p, h)
		}
	}
}

// More › Rename opens the same editor. It is the menu's first entry; on a
// locked finding it stays there, disabled.
func TestRenameInMoreMenu(t *testing.T) {
	e := setup(t)
	menu := func(user string) string {
		t.Helper()
		return between(titleActions(t, e.do(t, user, "GET", fpath, nil, nil).Body.String()), `<div class="poplist">`, "</div>")
	}
	on := `<div class="poplist"><button type="button" id="rename" hx-get="` + titleEdit + `" hx-target="#fhead" hx-swap="outerHTML">Rename</button>`
	off := `<div class="poplist"><button type="button" id="rename" disabled>Rename</button>`
	for _, u := range []string{"alice", "bob", "dora"} {
		if m := menu(u); !strings.HasPrefix(m, on) {
			t.Errorf("%s's More menu:\n%s", u, m)
		}
	}
	e.toComplete(t)
	if m := menu("alice"); !strings.HasPrefix(m, off) || strings.Contains(m, "/title") || !strings.Contains(m, ">Save as template</a>") {
		t.Errorf("a complete finding, a pentester:\n%s", m)
	}
	if m := menu("dora"); !strings.HasPrefix(m, on) {
		t.Errorf("a complete finding, a director:\n%s", m)
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if m := menu("dora"); !strings.HasPrefix(m, off) {
		t.Errorf("an archived engagement:\n%s", m)
	}
	css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String()
	for _, want := range []string{".pop.more .poplist button { width: 100%;", ".pop.more .poplist button:disabled { color: var(--off-fg); cursor: default; }"} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}

// The editor: one text box with the title, its base, Restore, Cancel and
// Save on the title's line; the crumbs and the meta line as the head has
// them, and a message slot on the meta line. It is a guarded form with no
// live trigger: a refresh never replaces it. Cancel asks for the live head.
func TestTitleEditorGet(t *testing.T) {
	e := setup(t)
	rec := e.do(t, "alice", "GET", titleEdit, nil, hxReq)
	b := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("editor %d: %s", rec.Code, b)
	}
	ref, _ := e.srv.Store.Finding("acme", fdir)
	tag := tagOf(b, "fhead")
	if tag != `<form class="titlecol editing" id="fhead" hx-post="/e/acme/f/001/title" hx-target="#fhead" hx-swap="outerHTML" data-guard>` {
		t.Errorf("editor's tag: %s", tag)
	}
	for _, bad := range []string{"hx-trigger", "sse:", "data-sse", "<h1"} {
		if strings.Contains(b, bad) {
			t.Errorf("the editor has %s:\n%s", bad, b)
		}
	}
	line := between(b, `<div class="titleedit">`, "</div>")
	for _, want := range []string{
		`<input type="hidden" name="base" value="` + store.TitleHash(ref.F.Meta) + `">`,
		`<input type="text" name="title" value="SQL injection" aria-label="Title" maxlength="200" autocomplete="off" required autofocus>`,
		`<button type="button" class="btn secondary sm w96 invisible" data-draft-restore>Restore</button>`,
		`<button type="button" class="btn secondary sm w96" hx-get="/e/acme/f/001/head" hx-target="#fhead" hx-swap="outerHTML" data-guard-cancel>Cancel</button>`,
		`<button class="btn save sm w96" aria-keyshortcuts="Control+S">Save</button>`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("the title line lacks %s:\n%s", want, line)
		}
	}
	for _, want := range []string{`<nav class="crumbs"><a href="/e/acme" data-list="acme">ACME Web</a>`, `<span class="idchip">F-001</span>`,
		`<span class="leadslot"></span><span class="pstate" data-pstate title=""></span></div>`, `id="sevpill"`, `by alice`} {
		if !strings.Contains(b, want) {
			t.Errorf("the editor lacks %s:\n%s", want, b)
		}
	}
	noInline(t, "title editor", b)
	// Cancel's head is the live one again
	if h := e.do(t, "alice", "GET", fshort+"/head", nil, hxReq).Body.String(); !strings.Contains(openTag(t, h, "fhead"), "sse:workflow") {
		t.Errorf("the head after Cancel:\n%s", h)
	}
	// the line is the h1's height, so nothing under it moves
	css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String()
	for _, want := range []string{".titleedit { height: 33.6px;", "font: 700 28px/1.2 var(--sans);"} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}

// Save writes the title in one commit, as MCP's set_field title does (the
// same commit, the same finding.updated event), and answers the live head
// with it. The folder keeps its name: the page's address is the number.
func TestTitleSaveOneCommit(t *testing.T) {
	e := setup(t)
	var mu sync.Mutex
	var evs []store.Event
	e.srv.Store.OnEvent(func(ev store.Event) {
		mu.Lock()
		evs = append(evs, ev)
		mu.Unlock()
	})
	ref, _ := e.srv.Store.Finding("acme", fdir)
	before := e.commits(t)
	rec := e.do(t, "alice", "POST", fshort+"/title", url.Values{"title": {"  Blind SQL injection in login  "}, "base": {store.TitleHash(ref.F.Meta)}}, hxReq)
	b := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(headH1(t, b), `<h1 title="Blind SQL injection in login"`) || !strings.Contains(openTag(t, b, "fhead"), "sse:workflow") {
		t.Fatalf("save %d:\n%s", rec.Code, b)
	}
	got, err := e.srv.Store.Finding("acme", fdir)
	if err != nil || got.F.Meta.Title != "Blind SQL injection in login" || got.Dir != fdir {
		t.Fatalf("stored: %+v %v", got.F.Meta.Title, err)
	}
	if after := e.commits(t); after != before+1 || e.lastCommit(t) != "alice|F-001: edit title" {
		t.Fatalf("commits %d -> %d, last %q", before, after, e.lastCommit(t))
	}
	// the same title again, and a stale base: no commit, no event
	e.do(t, "alice", "POST", fshort+"/title", url.Values{"title": {"Blind SQL injection in login"}}, hxReq)
	e.do(t, "alice", "POST", fshort+"/title", url.Values{"title": {"x"}, "base": {"bad"}}, hxReq)
	if n := e.commits(t); n != before+1 {
		t.Fatalf("%d commits, want %d", n, before+1)
	}
	mu.Lock()
	upd := slices.IndexFunc(evs, func(ev store.Event) bool {
		return ev.Kind == store.EventUpdated && ev.Actor == "alice" && ev.Fid == "F-001" && slices.Equal(ev.Changed, []string{"Title"})
	})
	n := len(evs)
	mu.Unlock()
	if upd < 0 || n != 1 {
		t.Fatalf("events: %+v", evs)
	}
	if p := e.do(t, "alice", "GET", fshort, nil, nil); p.Code != 200 || !strings.Contains(p.Body.String(), "Blind SQL injection in login") {
		t.Fatalf("the page after the rename: %d", p.Code)
	}
}

// A title changed since the editor opened is a conflict: 409, the editor
// with the typed title (unsaved), the message with the title now, and the
// base of the title now, so a second Save writes it. Nothing is written by
// the first.
func TestTitleConflict(t *testing.T) {
	e := setup(t)
	ref, _ := e.srv.Store.Finding("acme", fdir)
	base := store.TitleHash(ref.F.Meta)
	if err := e.srv.Store.UpdateTitle("acme", fdir, "Theirs", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "alice", "POST", fshort+"/title", url.Values{"title": {"Mine"}, "base": {base}}, hxReq)
	b := rec.Body.String()
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict %d:\n%s", rec.Code, b)
	}
	now, _ := e.srv.Store.Finding("acme", fdir)
	for _, want := range []string{`name="title" value="Mine"`, ` data-dirty`, `<span class="pstate error" data-pstate title="` + conflictText + ` · Theirs">` + conflictText + ` · Theirs</span>`,
		`name="base" value="` + store.TitleHash(now.F.Meta) + `"`, `class="titlecol editing"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the conflict lacks %s:\n%s", want, b)
		}
	}
	if now.F.Meta.Title != "Theirs" {
		t.Fatalf("a conflict wrote %q", now.F.Meta.Title)
	}
	if rec := e.do(t, "alice", "POST", fshort+"/title", url.Values{"title": {"Mine"}, "base": {store.TitleHash(now.F.Meta)}}, hxReq); rec.Code != 200 {
		t.Fatalf("the second Save: %d", rec.Code)
	}
}

// The title is checked as MCP checks it: one line of 1–200 characters once
// trimmed. A refused one answers 400 with the editor, the typed text and
// the store's words; the posted base stays. Nothing is written.
func TestTitleInvalid(t *testing.T) {
	e := setup(t)
	ref, _ := e.srv.Store.Finding("acme", fdir)
	base := store.TitleHash(ref.F.Meta)
	before := e.commits(t)
	for _, bad := range []string{"", "   ", "two\nlines", strings.Repeat("a", 201)} {
		rec := e.do(t, "alice", "POST", fshort+"/title", url.Values{"title": {bad}, "base": {base}}, hxReq)
		b := rec.Body.String()
		if rec.Code != http.StatusBadRequest || !strings.Contains(b, `class="titlecol editing"`) || !strings.Contains(b, ">the title must be one line of 1–200 characters</span>") ||
			!strings.Contains(b, `name="base" value="`+base+`"`) {
			t.Errorf("%q: %d\n%s", bad, rec.Code, b)
		}
	}
	if got, _ := e.srv.Store.Finding("acme", fdir); got.F.Meta.Title != "SQL injection" || e.commits(t) != before {
		t.Fatalf("a refused title was written: %q", got.F.Meta.Title)
	}
}

// A locked finding refuses the editor and the save with 403, as the other
// editors: a complete one for a pentester, an archived engagement for anyone.
func TestTitleLocked403(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	form := url.Values{"title": {"New"}}
	if rec := e.do(t, "alice", "GET", titleEdit, nil, hxReq); rec.Code != http.StatusForbidden {
		t.Errorf("editor, complete, a pentester: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", fshort+"/title", form, hxReq); rec.Code != http.StatusForbidden {
		t.Errorf("save, complete, a pentester: %d", rec.Code)
	}
	if rec := e.do(t, "dora", "GET", titleEdit, nil, hxReq); rec.Code != 200 {
		t.Errorf("editor, complete, a director: %d", rec.Code)
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"alice", "dora"} {
		if rec := e.do(t, u, "GET", titleEdit, nil, hxReq); rec.Code != http.StatusForbidden {
			t.Errorf("editor, archived, %s: %d", u, rec.Code)
		}
		if rec := e.do(t, u, "POST", fshort+"/title", form, hxReq); rec.Code != http.StatusForbidden {
			t.Errorf("save, archived, %s: %d", u, rec.Code)
		}
	}
	if got, _ := e.srv.Store.Finding("acme", fdir); got.F.Meta.Title != "SQL injection" {
		t.Fatalf("a locked finding took %q", got.F.Meta.Title)
	}
}

// The keys of the editor are the ones the shortcut list names: Ctrl+S
// presses its one Save, Esc its Cancel (keys.js finds the open title editor
// as it finds a panel's), Enter is the form's own submit. The list still
// names every key.
func TestTitleEditorKeys(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", titleEdit, nil, hxReq).Body.String()
	if got := keyed(b, "Control+S"); len(got) != 1 || !strings.HasSuffix(got[0], ">Save") {
		t.Errorf("Control+S on %q", got)
	}
	if n := strings.Count(b, "<button"); n != 3 || strings.Count(b, `type="button"`) != 2 {
		t.Errorf("%d buttons; Save must be the one submit button:\n%s", n, b)
	}
	js := e.do(t, "alice", "GET", "/static/keys.js", nil, nil).Body.String()
	if !strings.Contains(js, "a.closest('[data-kpanel].editing') || a.closest('#fhead.editing')") {
		t.Error("Esc does not reach the title editor's Cancel")
	}
	// focus on More or the page: Esc still finds the open title editor
	if !strings.Contains(js, "if (!ed) ed = document.querySelector('#fhead.editing');") {
		t.Error("Esc with focus outside the title editor leaves it open")
	}
	// Save and Cancel give focus to More, which holds Rename (a 400 or a 409
	// to the editor's box again), not to the page
	if !strings.Contains(js, "el.matches('#fhead.editing, #fhead.editing [data-guard-cancel]')) {\n    evt.detail.xhr.yarsFocus = 'fhead';") ||
		!strings.Contains(js, "var m = want === 'fhead' ? document.querySelector('.actions.fhead details.more > summary') : null;") {
		t.Error("the title editor's Save and Cancel leave focus on the page")
	}
	// a click on Rename closes More, so the first Esc cancels the editor
	app := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	if !strings.Contains(app, "if (inPop && evt.target.closest('.pop.more .poplist button')) inPop = null;") {
		t.Error("More stays open after Rename")
	}
	d := between(e.do(t, "alice", "GET", fshort, nil, nil).Body.String(), `id="keys"`, "</dialog>")
	for _, k := range []string{"Esc", "Ctrl+S", "e", "Enter"} {
		if !strings.Contains(d, "<kbd>"+k+"</kbd>") {
			t.Errorf("the list lacks %s", k)
		}
	}
}

// More › Rename while the title editor is open (text typed in it, nothing
// saved) asks for no new editor: one holding the stored title would take
// the typed text's place with no question, and a draft not yet written
// would be lost. The open editor's box takes the focus instead. app.js
// knows Rename by its id (the live head draws it again:
// TestRenameFollowsTheLock).
func TestRenameWhileEditingKeepsTheText(t *testing.T) {
	e := setup(t)
	menu := between(titleActions(t, e.do(t, "alice", "GET", fpath, nil, nil).Body.String()), `<div class="poplist">`, "</div>")
	if !strings.HasPrefix(menu, `<div class="poplist"><button type="button" id="rename" hx-get="`+titleEdit+`" hx-target="#fhead" hx-swap="outerHTML">Rename</button>`) {
		t.Fatalf("Rename has no id:\n%s", menu)
	}
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	fn := jsFunc(t, js, "document.addEventListener('htmx:confirm', function (evt) {", "\n});")
	want := "if (el && el.id === 'rename') {\n" +
		"    var tb = document.querySelector('#fhead.editing input[name=title]');\n" +
		"    if (tb) { evt.preventDefault(); tb.focus(); return; }\n" +
		"  }"
	if i := strings.Index(fn, want); i < 0 || i > strings.Index(fn, "issueRequest") {
		t.Fatalf("Rename swaps a new editor over the open one:\n%s", fn)
	}
}

// Rename follows a lock as the double-click does: the head's answer (a live
// refresh, Cancel, a save) sends it along out of band, enabled or disabled,
// so a finding locked or unlocked while its page is open shows the Rename a
// reload would. The page draws it in More without the out-of-band mark.
func TestRenameFollowsTheLock(t *testing.T) {
	e := setup(t)
	on := `<button type="button" id="rename" hx-get="` + titleEdit + `" hx-target="#fhead" hx-swap="outerHTML" hx-swap-oob="true">Rename</button>`
	off := `<button type="button" id="rename" disabled hx-swap-oob="true">Rename</button>`
	head := func(user string) string {
		t.Helper()
		return e.do(t, user, "GET", fshort+"/head", nil, hxReq).Body.String()
	}
	if p := e.do(t, "alice", "GET", fpath, nil, nil).Body.String(); strings.Count(p, `id="rename"`) != 1 || strings.Contains(between(p, `id="rename"`, "</button>"), "hx-swap-oob") {
		t.Errorf("the page's Rename:\n%s", between(p, `<div class="poplist">`, "</div>"))
	}
	if h := head("alice"); !strings.Contains(h, on) || strings.Count(h, `id="rename"`) != 1 {
		t.Errorf("the head of a draft:\n%s", h)
	}
	// the title editor carries none: it is drawn in the head's place only
	if b := e.do(t, "alice", "GET", titleEdit, nil, hxReq).Body.String(); strings.Contains(b, `id="rename"`) {
		t.Errorf("the editor carries Rename:\n%s", b)
	}
	// approved while alice's page is open: her head turns Rename off
	e.toComplete(t)
	if h := head("alice"); !strings.Contains(h, off) || strings.Contains(h, "/title/edit") {
		t.Errorf("the head of a complete finding, a pentester:\n%s", h)
	}
	if h := head("dora"); !strings.Contains(h, on) {
		t.Errorf("the head of a complete finding, a director:\n%s", h)
	}
	// reverted by a director: on again without a reload
	if err := e.srv.Store.Transition("acme", fdir, workflow.Reopen, "wrong host", wDora); err != nil {
		t.Fatal(err)
	}
	if h := head("alice"); !strings.Contains(h, on) {
		t.Errorf("the head of a reverted finding:\n%s", h)
	}
	// a save's answer is the head: Rename comes with it
	ref, _ := e.srv.Store.Finding("acme", fdir)
	if b := e.do(t, "alice", "POST", fshort+"/title", url.Values{"title": {"New"}, "base": {store.TitleHash(ref.F.Meta)}}, hxReq).Body.String(); !strings.Contains(b, on) {
		t.Errorf("the head after a save:\n%s", b)
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if h := head("dora"); !strings.Contains(h, off) {
		t.Errorf("the head of an archived engagement:\n%s", h)
	}
}

// A conflict says what the title is now: the message slot holds it after
// the conflict text (its tooltip the whole line, if the slot cuts it), so
// the second Save, which writes over it, is not made blind.
func TestTitleConflictShowsTheTitleNow(t *testing.T) {
	e := setup(t)
	base := editorBase(t, e.do(t, "alice", "GET", titleEdit, nil, hxReq).Body.String())
	// bob renames it over MCP while alice's editor is open
	if err := e.srv.Store.UpdateTitle("acme", fdir, "Stored XSS in profile", e.authorOf(wBob)); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "alice", "POST", fshort+"/title", url.Values{"title": {"Reflected XSS in search"}, "base": {base}}, hxReq)
	b := rec.Body.String()
	msg := conflictText + " · Stored XSS in profile"
	if rec.Code != http.StatusConflict || !strings.Contains(b, `<span class="pstate error" data-pstate title="`+msg+`">`+msg+`</span>`) ||
		!strings.Contains(b, `name="title" value="Reflected XSS in search"`) {
		t.Fatalf("conflict %d:\n%s", rec.Code, b)
	}
}
