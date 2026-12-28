package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// The inbox's action column holds its longest label: Mark reported is 83px
// of 13px Plex Sans 600 (measured at 1440 x 900), so its sm button (12px
// padding and a 1px border each side) needs 109px; a w104 button let it run
// into the padding to the border. Every row's action has the one width (no
// queue's column differs), and the column is that width plus its 8px and
// 20px padding.
func TestInboxActionFitsMarkReported(t *testing.T) {
	e := setup(t)
	e.toVerification(t)
	st := e.srv.Store
	if err := st.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	if err := st.Transition("acme", fdir, workflow.Approve, "", wDora); err != nil {
		t.Fatal(err)
	}
	st.DB().AddNotification(db.Notification{User: "dora", Event: "mentioned", Eng: "acme", Fid: "F-001", Title: "SQL injection", Actor: "bob", Text: "@dora a look?"})
	b := e.do(t, "dora", "GET", "/inbox", nil, nil).Body.String()
	acts := regexp.MustCompile(`<td class="c-go"><(?:a|button) class="btn (?:save|secondary) sm (w\d+)"[^>]*>([^<]+)<`).FindAllStringSubmatch(b, -1)
	labels := map[string]bool{}
	for _, a := range acts {
		labels[a[2]] = true
		if a[1] != acts[0][1] {
			t.Errorf("%s is %s, %s is %s", a[2], a[1], acts[0][2], acts[0][1])
		}
	}
	if !labels["Mark reported"] || !labels["Open"] {
		t.Fatalf("actions %v:\n%s", labels, b)
	}
	css := styleSheet(t)
	w := css.px(t, "."+acts[0][1], "width")
	if w < 83+2*12+2*1 {
		t.Errorf("Mark reported (83px) in a %gpx sm button", w)
	}
	if col := css.px(t, ".table.inboxt .c-go", "width"); col != w+8+20 {
		t.Errorf("action column %gpx for a %gpx button", col, w)
	}
}

// A token's Last used is a date and minute, as Activity's Time and
// Sessions' Last seen: 16 characters of 13px Plex Mono (125px), 157px with
// the cell's 16px padding. Its column is as wide as theirs (c-time) on
// Admin › Tokens and in Settings; a date column (128px) cut it to "…".
func TestTokenLastUsedFits(t *testing.T) {
	e := setup(t)
	_, info, err := auth.NewTokens(e.srv.Store.DB()).Create("dora", "dora", db.TokenSpec{Name: "laptop", Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.DB().TokenUsed(info.ID); err != nil {
		t.Fatal(err)
	}
	css := styleSheet(t)
	for _, path := range []string{"/admin/tokens", "/settings"} {
		b := e.do(t, "dora", "GET", path, nil, nil).Body.String()
		if !regexp.MustCompile(`<td class="mono"><time datetime="[0-9T:-]+Z" data-t="full">\d{4}-\d\d-\d\d \d\d:\d\d</time></td>`).MatchString(b) {
			t.Errorf("%s: no last used time", path)
		}
		m := regexp.MustCompile(`<th class="([a-z0-9-]+)">Last used</th>`).FindStringSubmatch(b)
		if m == nil {
			t.Fatalf("%s: no Last used column", path)
		}
		if w := css.px(t, ".table th."+m[1], "width"); w < 157 {
			t.Errorf("%s: Last used (157px) in a %gpx column (%s)", path, w, m[1])
		}
	}
}

// auditTable is the Activity table's width at 1440 x 900: the page less its
// stable scrollbar gutter (15px), main's 32px sides and the panel's border.
const auditTable = 1440 - 15 - 2*32 - 2

// Activity's Object and Detail share what the fixed columns leave: Object
// holds an attachment's path ("acme-retest/F-003/session-token.png" and
// longer: 360px is 46 characters of 15px Plex Sans), Detail a prune's
// counts ("audit 0 · check runs 0 · sessions 0 · rule results 1", about as
// long). Object was 200px and cut the path while Detail stood mostly empty.
func TestActivityObjectRoom(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String()
	css := styleSheet(t)
	head := between(b, `<table class="table stable audittable">`, "</thead>")
	ths := regexp.MustCompile(`<th(?: class="([a-z0-9-]+)")?>([^<]+)</th>`).FindAllStringSubmatch(head, -1)
	if len(ths) != 5 {
		t.Fatalf("columns %v", ths)
	}
	fixed, auto := 0.0, 0.0
	widths := map[string]float64{}
	for _, th := range ths {
		if th[1] == "" {
			auto++
			continue
		}
		sel := ".table.audittable th." + th[1]
		if _, own := css.decl(sel, "width"); !own {
			sel = ".table th." + th[1]
		}
		w := css.px(t, sel, "width")
		widths[th[2]] = w
		fixed += w
	}
	rest := 0.0
	if auto > 0 {
		rest = (auditTable - fixed) / auto
	}
	for _, col := range []string{"Object", "Detail"} {
		w, ok := widths[col]
		if !ok {
			w = rest
		}
		if w < 360 {
			t.Errorf("%s is %gpx of %dpx (fixed %v)", col, w, auditTable, widths)
		}
	}
}

// An Activity row with no object or no detail (a sign-in has neither)
// shows the muted "—" in each empty cell, as every empty value does.
func TestActivityEmptyCellsDash(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String()
	want := `<td class="mono clip">login</td><td class="clip" title=""><span class="muted">—</span></td><td class="clip" title=""><span class="muted">—</span></td>`
	if !strings.Contains(b, want) {
		t.Fatalf("a sign-in row lacks %s:\n%s", want, between(b, `<tbody>`, `</tbody>`))
	}
}

// Activity's footer holds Previous and Next in their places on every page:
// one that leads nowhere is there, disabled, so the footer is never an
// empty strip (all on one page: both disabled).
func TestActivityPagerFilled(t *testing.T) {
	e := setup(t)
	foot := func(path string) string {
		return between(e.do(t, "dora", "GET", path, nil, nil).Body.String(), `<div class="pfoot flush">`, "</div>")
	}
	prevOff := `<button type="button" class="btn secondary sm w112" disabled>Previous</button>`
	nextOff := `<button type="button" class="btn secondary sm w112" disabled>Next</button>`
	if f := foot("/admin/activity"); !strings.Contains(f, prevOff) || !strings.Contains(f, nextOff) || strings.Contains(f, "slot") {
		t.Errorf("one page:\n%s", f)
	}
	d := e.srv.Store.DB()
	for range auditPage + 10 {
		d.Audit("dora", "user.role", "bob", "reviewer")
	}
	if f := foot("/admin/activity"); !strings.Contains(f, prevOff) || !strings.Contains(f, `<a class="btn secondary sm w112" href="/admin/activity?offset=50">Next</a>`) {
		t.Errorf("first page:\n%s", f)
	}
	if f := foot("/admin/activity?offset=50"); !strings.Contains(f, `<a class="btn secondary sm w112" href="/admin/activity">Previous</a>`) || !strings.Contains(f, nextOff) {
		t.Errorf("last page:\n%s", f)
	}
}

// An address past the last page of Activity counts no rows, of all there are.
func TestActivityRangePastTheEnd(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	if _, err := d.Exec("DELETE FROM audit"); err != nil {
		t.Fatal(err)
	}
	says := func(query, want string) {
		t.Helper()
		b := e.do(t, "dora", "GET", "/admin/activity"+query, nil, nil).Body.String()
		if got := between(b, `<span class="mono rangeslot">`, "</span>"); !strings.HasSuffix(got, ">"+want) {
			t.Errorf("%q says %s, want %s", query, got, want)
		}
	}
	says("", "0 of 0")
	for range 3 {
		if err := d.Audit("dora", "user.role", "bob", "reviewer"); err != nil {
			t.Fatal(err)
		}
	}
	says("", "1–3 of 3")
	says("?offset=2", "3–3 of 3")
	says("?offset=5000", "0 of 3")
}

// Activity's details read as the rest of the app's copy: a list of people
// is separated by a comma and a space ("dora, alice, bob", not
// "dora,alice,bob"), and one earlier version is "1 earlier version".
func TestActivityDetailCopy(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "dora", "POST", "/engagements/new", url.Values{"id": {"beta"}, "name": {"Beta"}, "member": {"alice", "bob"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("new engagement %d:\n%s", rec.Code, rec.Body)
	}
	redacted(t, e)
	if rec := e.do(t, "dora", "POST", fpath+"/attachments/shot.png/purge", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("purge %d:\n%s", rec.Code, rec.Body)
	}
	b := e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String()
	for _, want := range []string{
		`<td class="mono clip">eng.create</td><td class="clip" title="beta">beta</td><td class="clip" title="dora, alice, bob">dora, alice, bob</td>`,
		`<td class="mono clip">eng.member.add</td><td class="clip" title="beta">beta</td><td class="clip" title="dora, alice, bob">dora, alice, bob</td>`,
		`<td class="mono clip">attachment.purge</td><td class="clip" title="acme/F-001/shot.png">acme/F-001/shot.png</td><td class="clip" title="1 earlier version">1 earlier version</td>`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("Activity lacks %s:\n%s", want, between(b, `<tbody>`, `</tbody>`))
		}
	}
}

// Admin › Users: Unlock has its place before Reset pass in every row (the
// Action header's place). A user who is not locked out gets it disabled,
// not an empty slot that left the header over a gap; it posts nothing and
// takes no key.
func TestAdminUsersUnlockSlotFilled(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/users", nil, nil).Body.String()
	table := between(b, `<table class="table stable usertable"`, "</table>")
	off := `<div class="actions"><button type="button" class="btn secondary sm w112" disabled>Unlock</button><form method="post" action="/admin/users/`
	if n := strings.Count(table, off); n != 4 || strings.Contains(table, "slot") {
		t.Fatalf("%d rows with a disabled Unlock:\n%s", n, table)
	}
}

// New token's choices read as written, in sentence case ("Read only",
// "Selected actions", "30 days", "1 year"): a segmented control capitalizes
// each word unless it is nocap, and nocap now covers radio segments as well
// as link ones.
func TestTokenNewSentenceCase(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", "/settings/tokens/new", nil, nil).Body.String()
	for _, group := range []string{"Access", "Expires"} {
		if !regexp.MustCompile(`<div class="seg [^"]*\bnocap\b[^"]*" role="radiogroup" aria-label="` + group + `">`).MatchString(b) {
			t.Errorf("%s is capitalized:\n%s", group, between(b, `aria-label="`+group+`"`, "</div>"))
		}
	}
	for _, label := range []string{"<span>Read only</span>", "<span>Selected actions</span>", "<span>30 days</span>", "<span>1 year</span>"} {
		if !strings.Contains(b, label) {
			t.Errorf("no %s", label)
		}
	}
	css := styleSheet(t)
	css.want(t, ".seg.nocap > a", "text-transform: none")
	css.want(t, ".seg.nocap > label > span", "text-transform: none")
	// Admin › AI's Provider reads "OpenAI-compatible", as its label is
	if b := e.do(t, "dora", "GET", "/admin/ai", nil, nil).Body.String(); !strings.Contains(b, `<div class="seg n3 wide nocap" role="radiogroup" aria-label="Provider">`) {
		t.Errorf("Provider is capitalized:\n%s", between(b, `aria-label="Provider"`, "</div>"))
	}
}

// An inbox row's who · what has its dot only between the two: a notice
// without text (Approved) shows who did it, not "dora · ".
func TestInboxWhoWithoutWhat(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	d.AddNotification(db.Notification{User: "alice", Event: "approved", Eng: "acme", Fid: "F-001", Title: "SQL injection", Actor: "dora"})
	d.AddNotification(db.Notification{User: "alice", Event: "mentioned", Eng: "acme", Fid: "F-001", Title: "SQL injection", Actor: "bob", Text: "a look?"})
	sec := notesSection(t, e.do(t, "alice", "GET", "/inbox", nil, nil).Body.String())
	for _, want := range []string{`<td class="c-what" title="dora"><strong>dora</strong></td>`,
		`<td class="c-what" title="bob · a look?"><strong>bob</strong> · a look?</td>`} {
		if !strings.Contains(sec, want) {
			t.Errorf("section lacks %s:\n%s", want, sec)
		}
	}
}
