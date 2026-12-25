package web

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

var boardSince = regexp.MustCompile(`since=(\d+)`)

// The table draws the view's row count: Load more is the same view with a
// page more, and that count holds through a reply, a refresh and a reload.
// Another account's board is its own view.
func TestTeamBoardLoadsMoreRows(t *testing.T) {
	e := setup(t)
	e.srv.leadPage, e.srv.leadMax = 3, 7
	for i := 1; i <= 9; i++ {
		e.lead(t, "alice", fmt.Sprintf("lead %02d", i), "", "open")
	}
	rows := func(b string) int { return strings.Count(b, `data-rowclick`) }
	b := e.do(t, "bob", "GET", "/e/acme/board", nil, nil).Body.String()
	more := `<tr class="more"><td colspan="6" class="muted"><a class="btn ghost sm w152" href="/e/acme/board?rows=6" hx-get="/e/acme/board?rows=6" hx-target="#board" hx-swap="outerHTML" hx-push-url="true">Load 3 more</a></td></tr>`
	if rows(b) != 3 || !strings.Contains(b, more) || strings.Contains(b, "newest<") {
		t.Fatalf("the first page (%d rows):\n%s", rows(b), between(b, `<tbody>`, `</tbody>`))
	}
	b = e.do(t, "bob", "GET", "/e/acme/board?rows=6&n=L-009", nil, hxReq).Body.String()
	// the next size is in the control, the lead stays open, every row keeps the count
	if rows(b) != 6 || !strings.Contains(b, `href="/e/acme/board?n=L-009&amp;rows=7"`) || !strings.Contains(b, `>Load 1 more</a>`) ||
		!strings.Contains(b, `href="/e/acme/board?n=L-004&amp;rows=6"`) || !strings.Contains(b, `rows=6&amp;since=`) {
		t.Fatalf("six rows (%d):\n%s", rows(b), b)
	}
	if !strings.Contains(b, `<input type="hidden" name="keep_q" value=""><input type="hidden" name="keep_rows" value="6">`) {
		t.Fatalf("the forms do not carry the row count:\n%s", between(b, `class="tbacts"`, `class="tbstate`))
	}
	// a reply sent from that view answers with the same rows and pushes its address
	rec := e.do(t, "bob", "POST", "/e/acme/board/n/L-009/post", url.Values{"text": {"a reply"}, "keep_rows": {"6"}}, hxReq)
	if rec.Code != 200 || rows(rec.Body.String()) != 6 || rec.Header().Get("HX-Push-Url") != "/e/acme/board?n=L-009&rows=6" {
		t.Fatalf("after a reply: %d, %d rows, pushed %q", rec.Code, rows(rec.Body.String()), rec.Header().Get("HX-Push-Url"))
	}
	// a live refresh of that view after someone else's post: the same rows
	since := boardSince.FindStringSubmatch(rec.Body.String())
	e.lead(t, "carol", "lead 10", "", "open")
	rec = e.do(t, "bob", "GET", "/e/acme/board?n=L-009&rows=6&since="+since[1], nil, hxReq)
	if rec.Code != 200 || rows(rec.Body.String()) != 6 || !strings.Contains(rec.Body.String(), "lead 10") {
		t.Fatalf("a refresh: %d, %d rows", rec.Code, rows(rec.Body.String()))
	}
	// at the most the table draws there is no control, the count is said
	b = e.do(t, "bob", "GET", "/e/acme/board?rows=7", nil, nil).Body.String()
	if rows(b) != 7 || strings.Contains(b, "Load ") || !strings.Contains(b, `<tr class="more"><td colspan="6" class="muted">7 newest</td></tr>`) {
		t.Fatalf("at the cap (%d rows):\n%s", rows(b), between(b, `<tr class="more"`, `</tbody>`))
	}
	// no number, a negative one, one under the page or over the cap: the first page
	for _, bad := range []string{"x", "-5", "0", "2", "8", "999999999999999999999"} {
		if b := e.do(t, "bob", "GET", "/e/acme/board?rows="+bad, nil, nil).Body.String(); rows(b) != 3 || !strings.Contains(b, `?rows=6"`) {
			t.Errorf("rows=%s: %d rows", bad, rows(b))
		}
	}
	// carol's own page is the first page
	if b := e.do(t, "carol", "GET", "/e/acme/board", nil, nil).Body.String(); rows(b) != 3 {
		t.Fatalf("another account's board: %d rows", rows(b))
	}
	// a filter starts again at the first page
	if b := e.do(t, "bob", "GET", "/e/acme/board?rows=6", nil, nil).Body.String(); !strings.Contains(b, `href="/e/acme/board?state=open"`) {
		t.Fatal("a filter link carries the row count")
	}
}

// A long thread shows its newest entries and Show older, which draws them
// all, the first message first; the choice is part of the view.
func TestTeamBoardShowsOlderEntries(t *testing.T) {
	e := setup(t)
	e.srv.leadEntries = 4
	n := e.lead(t, "alice", "Long thread", "", "open")
	for i := 1; i <= 8; i++ {
		if err := e.srv.Store.PostNote("acme", n.Num, fmt.Sprintf("entry %02d", i), wBob); err != nil {
			t.Fatal(err)
		}
	}
	b := e.do(t, "carol", "GET", "/e/acme/board?n=L-001", nil, nil).Body.String()
	older := `<div class="tbolder"><button type="button" class="btn ghost sm w152" hx-get="/e/acme/board?all=1&amp;n=L-001" hx-target="#board" hx-swap="outerHTML" hx-push-url="true">Show older (5)</button></div>`
	if !strings.Contains(b, older) || strings.Contains(b, "entry 05") || !strings.Contains(b, "entry 06") || !strings.Contains(b, "First look at") {
		t.Fatalf("the tail:\n%s", between(b, `class="tbmsgs"`, `class="tbcomposer"`))
	}
	b = e.do(t, "carol", "GET", "/e/acme/board?all=1&n=L-001", nil, hxReq).Body.String()
	msgs := between(b, `class="tbmsgs"`, `class="tbcomposer"`)
	first, one, eight := strings.Index(msgs, "First look at"), strings.Index(msgs, "entry 01"), strings.Index(msgs, "entry 08")
	if strings.Contains(msgs, "tbolder") || first < 0 || one < first || eight < one {
		t.Fatalf("every entry (%d %d %d):\n%s", first, one, eight, msgs)
	}
	if !strings.Contains(b, `all=1&amp;n=L-001&amp;since=`) || !strings.Contains(b, `<input type="hidden" name="keep_all" value="1">`) {
		t.Fatal("the refresh address or the forms lose the choice")
	}
	rec := e.do(t, "carol", "POST", "/e/acme/board/n/L-001/post", url.Values{"text": {"entry 09"}, "keep_all": {"1"}}, hxReq)
	if m := between(rec.Body.String(), `class="tbmsgs"`, `class="tbcomposer"`); rec.Code != 200 || !strings.Contains(m, "entry 01") || !strings.Contains(m, "entry 09") || rec.Header().Get("HX-Push-Url") != "/e/acme/board?all=1&n=L-001" {
		t.Fatalf("after a reply: %d, pushed %q", rec.Code, rec.Header().Get("HX-Push-Url"))
	}
	// another lead's row does not carry it
	e.lead(t, "alice", "Other", "", "open")
	if b := e.do(t, "carol", "GET", "/e/acme/board?all=1&n=L-001", nil, nil).Body.String(); !strings.Contains(b, `href="/e/acme/board?n=L-002"`) {
		t.Fatal("a row's link carries all=1")
	}
}

// A lead's title and host are edited by anyone on the team; the edit is an
// entry of the timeline, so every other open board draws it.
func TestTeamBoardEditLead(t *testing.T) {
	e := setup(t)
	e.outsider(t)
	n := e.lead(t, "alice", "Verbose stack trace", "api.acme.test", "open")
	b := e.do(t, "carol", "GET", "/e/acme/board?n=L-001", nil, nil).Body.String()
	edit := `<h2 title="Verbose stack trace">Verbose stack trace</h2><a class="btn ghost sm w80" href="/e/acme/board?edit=1&amp;n=L-001" hx-get="/e/acme/board?edit=1&amp;n=L-001" hx-target="#board" hx-swap="outerHTML" hx-push-url="true">Edit</a>`
	if !strings.Contains(b, edit) {
		t.Fatalf("no Edit in the title line:\n%s", between(b, `class="tbhead"`, `class="tbmeta"`))
	}
	// the action row under it is what it was
	if !strings.Contains(b, `class="btn sm w136" disabled>Make finding</button>`) || !strings.Contains(b, `<summary class="btn ghost sm w96" aria-keyshortcuts="D">Dismiss</summary>`) {
		t.Fatalf("the action row:\n%s", between(b, `class="tbacts"`, `class="tbstate`))
	}
	since := boardSince.FindStringSubmatch(b)
	form := e.do(t, "bob", "GET", "/e/acme/board?edit=1&n=L-001", nil, hxReq).Body.String()
	base := store.NoteBase(n)
	for _, want := range []string{
		`<form class="tbnew" data-guard hx-post="/e/acme/board/n/L-001/edit" hx-target="#board" hx-swap="outerHTML">`,
		`<input type="hidden" name="base" value="` + base + `">`,
		`<input name="title" value="Verbose stack trace" maxlength="200" autocomplete="off" required>`,
		`<input name="host" value="api.acme.test" maxlength="2000" autocomplete="off" class="monoin">`,
		`<button type="button" class="btn secondary sm w96 invisible" data-draft-restore>Restore</button>`,
		`href="/e/acme/board?n=L-001" hx-get="/e/acme/board?n=L-001" hx-target="#board" hx-swap="outerHTML" hx-push-url="true" data-guard-cancel>Cancel</a>`,
		`<button class="btn save sm w96">Save</button>`,
		`edit=1&amp;n=L-001&amp;since=`,
	} {
		if !strings.Contains(form, want) {
			t.Fatalf("the edit form lacks %s:\n%s", want, between(form, `aria-label="Edit lead"`, `</section>`))
		}
	}
	post := func(user string, f url.Values) (int, string) {
		t.Helper()
		rec := e.do(t, user, "POST", "/e/acme/board/n/L-001/edit", f, hxReq)
		return rec.Code, rec.Body.String()
	}
	// a title of two lines: the form again, with what was typed
	code, body := post("bob", url.Values{"base": {base}, "title": {"two\nlines"}, "host": {"new.acme.test"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `<span class="ferr" id="err-title">Title: one line</span>`) || !strings.Contains(body, `value="new.acme.test" maxlength="2000" autocomplete="off" class="monoin" data-dirty>`) || !strings.Contains(body, `name="base" value="`+base+`"`) {
		t.Fatalf("two lines: %d\n%s", code, between(body, `aria-label="Edit lead"`, `</section>`))
	}
	code, body = post("bob", url.Values{"base": {base}, "title": {"Stack trace in errors"}, "host": {"api.acme.test"}})
	if code != 200 || !strings.Contains(body, `<h2 title="Stack trace in errors">`) || !strings.Contains(body, `<div class="tbstrip"><strong>Edited</strong><span class="tbsx" title="title">title</span>`) {
		t.Fatalf("edit: %d\n%s", code, body)
	}
	// carol's open board refreshes: the new title, not 204
	rec := e.do(t, "carol", "GET", "/e/acme/board?n=L-001&since="+since[1], nil, hxReq)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Stack trace in errors") {
		t.Fatalf("another board after the edit: %d", rec.Code)
	}
	// and her Inbox names the change
	if in := e.do(t, "alice", "GET", "/inbox", nil, nil).Body.String(); !strings.Contains(in, "Edited · title") {
		t.Fatal("the inbox row of an edited lead")
	}
	// a form drawn before that edit is stale
	code, body = post("carol", url.Values{"base": {base}, "title": {"Mine"}, "host": {""}})
	if code != http.StatusConflict || !strings.Contains(body, `role="status" title="Changed meanwhile">Changed meanwhile</div>`) {
		t.Fatalf("a stale edit: %d", code)
	}
	if got, _ := e.srv.Store.Note("acme", 1, wDora); got.Title != "Stack trace in errors" || got.Host != "api.acme.test" {
		t.Fatalf("the lead after the refusals: %+v", got)
	}
	// off the team: the 404 of any address there
	if code, _ := post("eve", url.Values{"title": {"x"}}); code != http.StatusNotFound {
		t.Fatalf("off the team: %d", code)
	}
	if rec := e.do(t, "eve", "GET", "/e/acme/board?edit=1&n=L-001", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("the form off the team: %d", rec.Code)
	}
	// a lead that is a finding: Edit is grey, the form is not drawn, a post is 409
	if err := e.srv.Store.SetNoteState("acme", 1, "open", "confirmed", wBob); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.Store.MakeFinding("acme", 1, wAlice); err != nil {
		t.Fatal(err)
	}
	b = e.do(t, "carol", "GET", "/e/acme/board?edit=1&n=L-001", nil, nil).Body.String()
	if !strings.Contains(b, `<button type="button" class="btn sm w80" disabled>Edit</button>`) || strings.Contains(b, `aria-label="Edit lead"`) {
		t.Fatalf("a lead that is a finding:\n%s", between(b, `class="tbhead"`, `class="tbmeta"`))
	}
	if code, body := post("carol", url.Values{"title": {"After"}}); code != http.StatusConflict || !strings.Contains(body, "Read only: a finding now") {
		t.Fatalf("edit of a finding's lead: %d", code)
	}
	// archived
	e.lead(t, "alice", "Second", "", "open")
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "alice", "POST", "/e/acme/board/n/L-002/edit", url.Values{"title": {"After"}}, hxReq); rec.Code != http.StatusForbidden {
		t.Fatalf("edit on an archived engagement: %d", rec.Code)
	}
}

// Make finding goes the way New finding goes: the same answers for an
// archived engagement and for an account off the team. A title the create
// refuses leaves the lead as it was, to be made again. The finding it makes
// links back to its lead, and the lead to it.
func TestMakeFindingAsNewFinding(t *testing.T) {
	e := setup(t)
	e.outsider(t)
	n := e.lead(t, "alice", "JWT alg none", "api.acme.test", "info")
	// a title that is nothing once its direction marks are cleaned
	bidi, err := e.srv.Store.CreateNote("acme", "\u202e\u202d", "", "info", "First.", wAlice)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(user string, num int) *http.Response {
		t.Helper()
		return e.do(t, user, "POST", "/e/acme/board/n/"+store.NoteID(num)+"/finding", url.Values{}, hxReq).Result()
	}
	nf := func(user string) int {
		t.Helper()
		return e.do(t, user, "POST", "/e/acme/findings/new", url.Values{"title": {"By the form"}}, nil).Code
	}
	if a, b := mk("eve", n.Num).StatusCode, nf("eve"); a != http.StatusNotFound || a != b {
		t.Fatalf("off the team: Make finding %d, New finding %d", a, b)
	}
	before, _ := e.srv.Store.ListFindings("acme")
	if res := mk("bob", bidi.Num); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("a title the create refuses: %d", res.StatusCode)
	}
	after, _ := e.srv.Store.ListFindings("acme")
	got, _ := e.srv.Store.Note("acme", bidi.Num, wDora)
	if len(after) != len(before) || got.Finding != "" || got.Pending || got.State != "info" {
		t.Fatalf("the lead after the refusal: %+v, %d findings (were %d)", got, len(after), len(before))
	}
	if b := e.do(t, "bob", "GET", "/e/acme/board?n="+store.NoteID(bidi.Num), nil, nil).Body.String(); !strings.Contains(b, `<summary class="btn primary sm w136" aria-keyshortcuts="M">Make finding</summary>`) {
		t.Fatal("Make finding is not offered again")
	}
	// a finding without a lead: the slot, empty
	if b := e.do(t, "alice", "GET", fshort, nil, nil).Body.String(); !strings.Contains(b, `<span class="leadslot"></span>`) {
		t.Fatalf("a finding without a lead:\n%s", between(b, `id="fhead"`, `</div>`))
	}
	res := mk("bob", n.Num)
	if res.StatusCode != 200 {
		t.Fatalf("make finding: %d", res.StatusCode)
	}
	got, _ = e.srv.Store.Note("acme", n.Num, wDora)
	if got.Finding == "" {
		t.Fatal("the lead does not link to its finding")
	}
	short := strings.TrimPrefix(got.Finding, "F-")
	page := e.do(t, "alice", "GET", "/e/acme/f/"+short, nil, nil).Body.String()
	if !strings.Contains(page, `<span class="leadslot"><a class="idchip" href="/e/acme/board?n=L-001">L-001</a></span>`) {
		t.Fatalf("the finding does not link back:\n%s", between(page, `class="meta"`, `</div>`))
	}
	// the lead keeps its thread, and names the finding
	if b := e.do(t, "alice", "GET", "/e/acme/board?n=L-001", nil, nil).Body.String(); !strings.Contains(b, "First look at") || !strings.Contains(b, `href="/e/acme/f/`+short+`"`) {
		t.Fatal("the lead after Make finding")
	}
	// archived: both are refused the same way
	e.lead(t, "alice", "Third", "", "info")
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if a, b := mk("bob", 3).StatusCode, nf("bob"); a != http.StatusForbidden || a != b {
		t.Fatalf("archived: Make finding %d, New finding %d", a, b)
	}
}
