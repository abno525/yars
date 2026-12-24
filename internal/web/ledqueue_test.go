package web

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// signedOff brings acme's finding to verification with bob's sign-off.
func (e *env) signedOff(t *testing.T) {
	t.Helper()
	e.toVerification(t)
	if err := e.srv.Store.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
}

// inboxOf is user's Inbox at path.
func (e *env) inboxOf(t *testing.T, user, path string) string {
	t.Helper()
	rec := e.do(t, user, "GET", path, nil, nil)
	if rec.Code != 200 {
		t.Fatalf("%s as %s: %d", path, user, rec.Code)
	}
	return rec.Body.String()
}

// inQueue tells whether queue name of the page b has the finding key.
func inQueue(b, name, key string) bool {
	return strings.Contains(queue(b, name), `data-key="`+key+`"`)
}

const acmeKey = "acme/" + fdir

var ledLink = regexp.MustCompile(`<a [^>]*id="inbox-led"[^>]*>([^<]*)</a>`)

// ledText is the text of the filter's link ("" = no link).
func ledText(b string) string {
	if m := ledLink.FindStringSubmatch(b); m != nil {
		return m[1]
	}
	return ""
}

// What a lead can approve or mark reported waits for the lead, not for every
// director. Another engagement's findings stay, and a director is refused
// nothing.
func TestLedLeavesDirectorQueue(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.newEng(t, "beta", "alice", "bob", "pen2")
	e.signedOff(t)
	other := "beta/" + e.toSignedOff(t, "beta", "Zebra")
	if b := e.inboxOf(t, "dora", "/inbox"); !inQueue(b, "approve", acmeKey) || !inQueue(b, "approve", other) {
		t.Fatalf("without a lead:\n%s", queue(b, "approve"))
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	e.teamRole(t, "beta", "pen2", store.MemberReviewer)
	if b := e.inboxOf(t, "dora", "/inbox"); inQueue(b, "approve", acmeKey) || !inQueue(b, "approve", other) {
		t.Fatalf("with a lead:\n%s", queue(b, "approve"))
	}
	if b := e.inboxOf(t, "pen2", "/inbox"); !inQueue(b, "approve", acmeKey) {
		t.Fatal("the lead does not have it")
	}
	// the next finding after an Approve comes from the queue the Inbox shows
	third := e.toSignedOff(t, "beta", "Yak")
	if to := e.act(t, "dora", "beta", strings.TrimPrefix(other, "beta/"), "approve"); to != findingURL("beta", third) {
		t.Errorf("the next finding: %q", to)
	}
	if to := e.act(t, "dora", "acme", fdir, "approve"); to != fshort || e.status(t) != "complete" {
		t.Errorf("a director approves a led finding: %q, %s", to, e.status(t))
	}
	if b := e.inboxOf(t, "dora", "/inbox"); inQueue(b, "report", acmeKey) || !inQueue(b, "report", other) {
		t.Errorf("Ready to mark reported:\n%s", queue(b, "report"))
	}
	if b := e.inboxOf(t, "pen2", "/inbox"); !inQueue(b, "report", acmeKey) {
		t.Error("the lead does not have the complete finding")
	}
	// a director who leads there has their own
	if err := e.srv.Store.AddMembers("acme", []string{"dora"}, wDora); err != nil {
		t.Fatal(err)
	}
	e.teamRole(t, "acme", "dora", store.MemberLead)
	if b := e.inboxOf(t, "dora", "/inbox"); !inQueue(b, "report", acmeKey) {
		t.Error("a director who leads there lost it")
	}
}

// Led by others shows what left the queues, and only that. It is in the head
// for directors, with 0 too.
func TestLedFilterShowsThem(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.newEng(t, "beta", "alice", "bob")
	e.signedOff(t)
	other := "beta/" + e.toSignedOff(t, "beta", "Zebra")
	if b := e.inboxOf(t, "dora", "/inbox"); ledText(b) != "Led by others · 0" || !strings.Contains(b, `<a id="inbox-led" href="/inbox?led=1">`) {
		t.Fatalf("the link without a lead: %q", ledLink.FindString(b))
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	if b := e.inboxOf(t, "dora", "/inbox"); ledText(b) != "Led by others · 1" {
		t.Fatalf("the link: %q", ledText(b))
	}
	b := e.inboxOf(t, "dora", "/inbox?led=1")
	names, _ := queues(b)
	if strings.Join(names, ",") != "Ready to approve,Ready to mark reported" || !inQueue(b, "approve", acmeKey) || strings.Contains(b, other) {
		t.Fatalf("the filter shows %v:\n%s", names, b)
	}
	if ledText(b) != "Led by others · 1" || !strings.Contains(b, `<a id="inbox-led" class="on" aria-current="true" href="/inbox">`) {
		t.Errorf("the link while it is on: %q", ledLink.FindString(b))
	}
	if !strings.Contains(queue(b, "approve"), `name="id" value="`+acmeKey+`"`) {
		t.Error("no pick in the filter")
	}
	// for nobody else, the lead included: the address is their Inbox
	for _, u := range []string{"alice", "bob", "pen2"} {
		b := e.inboxOf(t, u, "/inbox?led=1")
		if ledText(b) != "" || queue(b, "notes") == "" {
			t.Errorf("%s has the filter", u)
		}
	}
	if b := setupSimple(t).inboxOf(t, "anna", "/inbox?led=1"); ledText(b) != "" || queue(b, "notes") == "" {
		t.Error("the simple workflow has the filter")
	}
}

// A lead who is disabled takes nothing: the findings are every director's
// again, and leave when the account is enabled.
func TestDisabledLeadGivesBack(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.signedOff(t)
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	for i, off := range []bool{false, true, false} {
		if i > 0 {
			if err := e.srv.Store.DB().SetDisabled("pen2", off); err != nil {
				t.Fatal(err)
			}
		}
		b := e.inboxOf(t, "dora", "/inbox")
		if inQueue(b, "approve", acmeKey) != off || (ledText(b) == "Led by others · 0") != off {
			t.Errorf("the lead is disabled: %v, %q:\n%s", off, ledText(b), queue(b, "approve"))
		}
	}
}

// With the last lead gone, by role, from the team or as an account, the
// findings are back.
func TestAllLeadsRemoved(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.signedOff(t)
	want := func(when string, mine bool) {
		t.Helper()
		if got := inQueue(e.inboxOf(t, "dora", "/inbox"), "approve", acmeKey); got != mine {
			t.Errorf("%s: with the directors %v, want %v", when, got, mine)
		}
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	e.teamRole(t, "acme", "alice", store.MemberLead)
	want("two leads", false)
	e.teamRole(t, "acme", "alice", "")
	want("one of two is none any more", false)
	e.teamRole(t, "acme", "pen2", store.MemberReviewer)
	want("a reviewer is no lead", true)
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	want("a lead again", false)
	if err := e.srv.Store.RemoveMember("acme", "pen2", wDora); err != nil {
		t.Fatal(err)
	}
	want("off the team", true)
	if err := e.srv.Store.AddMembers("acme", []string{"pen2"}, wDora); err != nil {
		t.Fatal(err)
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	want("back as a lead", false)
	if err := e.srv.Store.DB().DeleteUser("pen2"); err != nil {
		t.Fatal(err)
	}
	want("the account deleted", true)
}

var navBadge = regexp.MustCompile(`Inbox <span class="badge0?">(\d+)</span>`)

// The top bar counts the Inbox without the filter, also while it is on.
func TestLedBadge(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.newEng(t, "beta", "alice", "bob")
	e.signedOff(t)
	e.toSignedOff(t, "beta", "Zebra")
	e.srv.Notifier.Wait()
	if err := e.srv.Store.DB().MarkAllRead("dora"); err != nil {
		t.Fatal(err)
	}
	badge := func(path string) string {
		t.Helper()
		m := navBadge.FindStringSubmatch(e.inboxOf(t, "dora", path))
		if m == nil {
			t.Fatalf("%s: no badge", path)
		}
		return m[1]
	}
	if n := badge("/inbox"); n != "2" {
		t.Fatalf("without a lead: %s", n)
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	for _, p := range []string{"/inbox", "/inbox?led=1", "/inbox/badge", "/e/acme"} {
		if n := badge(p); n != "1" {
			t.Errorf("%s: %s", p, n)
		}
	}
}

// A director who is an assigned reviewer has the finding to review until they
// signed off; then it waits for the lead.
func TestDirectorStillReviews(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.toVerification(t)
	st := e.srv.Store
	if err := st.SetReviewers("acme", fdir, []string{"bob", "dora"}, wDora); err != nil {
		t.Fatal(err)
	}
	if err := st.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	if b := e.inboxOf(t, "dora", "/inbox"); !inQueue(b, "approve", acmeKey) {
		t.Fatal("without a lead it is ready to approve")
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	b := e.inboxOf(t, "dora", "/inbox")
	if !inQueue(b, "review", acmeKey) || inQueue(b, "approve", acmeKey) || ledText(b) != "Led by others · 0" {
		t.Fatalf("not to review (%q):\n%s", ledText(b), b)
	}
	if err := st.Transition("acme", fdir, workflow.Clear, "", wDora); err != nil {
		t.Fatal(err)
	}
	if b := e.inboxOf(t, "dora", "/inbox"); strings.Contains(b, acmeKey) || ledText(b) != "Led by others · 1" {
		t.Fatalf("after the sign-off (%q):\n%s", ledText(b), b)
	}
}

// A lead who is the only one that signed off cannot approve: the finding
// stays with the directors until somebody else signs off too.
func TestLedButLeadCannotApprove(t *testing.T) {
	e := setup(t)
	e.toVerification(t)
	st := e.srv.Store
	if err := st.SetReviewers("acme", fdir, []string{"bob", "carol"}, wDora); err != nil {
		t.Fatal(err)
	}
	e.teamRole(t, "acme", "bob", store.MemberLead)
	if err := st.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	if b := e.inboxOf(t, "dora", "/inbox"); !inQueue(b, "approve", acmeKey) || ledText(b) != "Led by others · 0" {
		t.Fatalf("in nobody's queue (%q)", ledText(b))
	}
	if inQueue(e.inboxOf(t, "bob", "/inbox"), "approve", acmeKey) {
		t.Fatal("the lead approves on their own sign-off")
	}
	wCarol := config.User{Username: "carol", Role: "reviewer"}
	if err := st.Transition("acme", fdir, workflow.Clear, "", wCarol); err != nil {
		t.Fatal(err)
	}
	if b := e.inboxOf(t, "dora", "/inbox"); inQueue(b, "approve", acmeKey) || ledText(b) != "Led by others · 1" {
		t.Fatalf("after the second sign-off (%q)", ledText(b))
	}
	if !inQueue(e.inboxOf(t, "bob", "/inbox"), "approve", acmeKey) {
		t.Fatal("the lead does not have it")
	}
}

// The filter stays on in Load more, in the live refresh and in the answer of a
// bulk run.
func TestLedFilterKept(t *testing.T) {
	e := setup(t)
	e.srv.pageSize = 1
	e.pen2(t)
	e.newEng(t, "beta", "alice", "bob")
	e.signedOff(t)
	e.toSignedOff(t, "acme", "XSS")
	e.toSignedOff(t, "beta", "Zebra")
	e.toSignedOff(t, "beta", "Yak")
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	hx := map[string]string{"HX-Request": "true"}
	b := e.inboxOf(t, "dora", "/inbox?led=1")

	// more
	next := e.do(t, "dora", "GET", moreURL(b, "approve"), nil, hx).Body.String()
	if got := strings.Join(append(titlesIn(queue(b, "approve")), titlesIn(next)...), ","); got != "SQL injection,XSS" || moreURL(next, "approve") != "" {
		t.Errorf("Load more: %s", got)
	}
	if u := moreURL(e.inboxOf(t, "dora", "/inbox"), "approve"); strings.Contains(u, "led") {
		t.Errorf("Load more without the filter: %s", u)
	}

	// refresh
	live := func(b string) string {
		t.Helper()
		m := regexp.MustCompile(`hx-get="(/inbox\?live=1[^"]*)"`).FindStringSubmatch(b)
		if m == nil {
			t.Fatalf("no live address:\n%s", b)
		}
		return html.UnescapeString(m[1])
	}
	mine := e.inboxOf(t, "dora", "/inbox")
	for _, p := range []string{b, mine} {
		if rec := e.do(t, "dora", "GET", live(p), nil, hx); rec.Code != http.StatusNoContent {
			t.Errorf("%s with nothing new: %d", live(p), rec.Code)
		}
	}
	e.toSignedOff(t, "acme", "CSRF")
	rec := e.do(t, "dora", "GET", live(b), nil, hx)
	if a := rec.Body.String(); rec.Code != 200 || strings.Contains(a, "beta") || !strings.Contains(live(a), "led=1") ||
		!strings.Contains(a, `<a id="inbox-led" hx-swap-oob="innerHTML">Led by others · 3</a>`) {
		t.Errorf("the refresh with the filter: %d\n%s", rec.Code, a)
	}
	// the queues are as they were, the link's number is not
	rec = e.do(t, "dora", "GET", live(mine), nil, hx)
	if a := rec.Body.String(); rec.Code != 200 || strings.Contains(a, "SQL injection") || strings.Contains(live(a), "led=1") || ledText(a) != "Led by others · 3" {
		t.Errorf("the refresh without it: %d\n%s", rec.Code, a)
	}

	// bulk
	const form = `hx-post="/inbox/bulk?led=1"`
	if !strings.Contains(b, form) || strings.Contains(mine, form) {
		t.Error("the bar's address")
	}
	run := func(path, action, key string) string {
		t.Helper()
		rec := e.do(t, "dora", "POST", path, url.Values{"action": {action}, "id": {key}, "reason": {"too early"}}, hx)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "1 moved") {
			t.Fatalf("%s %s: %d\n%s", action, key, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	for _, act := range []string{"approve", "report", "unreport"} {
		a := run("/inbox/bulk?led=1", act, acmeKey)
		if r := row(a, acmeKey); !strings.Contains(r, " checked") || strings.Contains(a, "beta/") || !strings.Contains(a, form) {
			t.Errorf("after %s:\n%s", act, a)
		}
		if u := moreURL(a, "approve"); !strings.Contains(u, "led=1") {
			t.Errorf("Load more after %s: %q", act, u)
		}
	}
}

// A finding that a run made the lead's stays on the page for the next run: the
// director approves what only the lead signed off, marks it reported and takes
// that back.
func TestLedByARunStaysInPlace(t *testing.T) {
	e := setup(t)
	e.signedOff(t)
	low := "acme/" + e.secondSignedOff(t)
	e.teamRole(t, "acme", "bob", store.MemberLead)
	for _, act := range []string{"approve", "report", "unreport"} {
		b := e.inboxRun(t, "", act, acmeKey, low)
		if i, j := strings.Index(b, `data-key="`+acmeKey+`"`), strings.Index(b, `data-key="`+low+`"`); !strings.Contains(b, "2 moved") || i < 0 || j < i {
			t.Fatalf("after %s the rows are at %d and %d:\n%s", act, i, j, b)
		}
	}
}

// With the filter on, a finding that a run brings back to the director's own
// side stays on the page too.
func TestLedFilterRevertToOwnSide(t *testing.T) {
	e := setup(t)
	e.pen2(t)
	e.signedOff(t)
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	b := e.inboxRun(t, e.inboxOf(t, "dora", "/inbox?led=1"), "approve", acmeKey)
	b = e.inboxRun(t, b, "report", acmeKey)
	e.teamRole(t, "acme", "pen2", "")
	if b = e.inboxRun(t, b, "unreport", acmeKey); !strings.Contains(b, "1 moved") || !inQueue(b, "report", acmeKey) {
		t.Fatalf("the row is gone:\n%s", b)
	}
}

// A row an earlier run made the lead's stays while the next run is about
// another one, on the first page and once only with Load more.
func TestLedByAnEarlierRunStays(t *testing.T) {
	e := setup(t)
	e.srv.pageSize = 1
	e.newEng(t, "beta", "alice", "bob")
	e.signedOff(t)
	low := "acme/" + e.secondSignedOff(t)
	var others []string
	for _, title := range []string{"Zebra", "Yak"} {
		d := e.toSignedOff(t, "beta", title)
		if err := e.srv.Store.Transition("beta", d, workflow.Approve, "", wDora); err != nil {
			t.Fatal(err)
		}
		others = append(others, "beta/"+d)
	}
	e.teamRole(t, "acme", "bob", store.MemberLead)
	b := e.inboxRun(t, e.inboxOf(t, "dora", "/inbox"), "approve", acmeKey, low)
	// two runs without low: it stays in both
	for _, act := range []string{"report", "unreport"} {
		b = e.inboxRun(t, b, act, acmeKey)
		if !inQueue(b, "report", low) {
			t.Fatalf("after %s of the other the row is gone:\n%s", act, b)
		}
		all := queue(b, "report")
		for u := moreURL(b, "report"); u != ""; {
			next := e.do(t, "dora", "GET", u, nil, map[string]string{"HX-Request": "true"}).Body.String()
			all += next
			u = moreURL(next, "report")
		}
		for _, k := range append([]string{acmeKey, low}, others...) {
			if n := strings.Count(all, `data-key="`+k+`"`); n != 1 {
				t.Errorf("after %s: %s is there %d times", act, k, n)
			}
		}
	}
	// the page loaded again is the Inbox as it is now
	if strings.Contains(e.inboxOf(t, "dora", "/inbox"), low) {
		t.Error("the lead's finding is in the director's Inbox")
	}
}

var alongInput = regexp.MustCompile(`<input type="hidden" name="along" value="([^"]*)">`)

// inboxRun posts dora's bulk run from the Inbox page, with the hidden fields
// the page's form has; it returns the answer.
func (e *env) inboxRun(t *testing.T, page, action string, keys ...string) string {
	t.Helper()
	form := url.Values{"action": {action}, "id": keys, "reason": {"too early"}}
	for _, m := range alongInput.FindAllStringSubmatch(page, -1) {
		form.Add("along", html.UnescapeString(m[1]))
	}
	path := "/inbox/bulk"
	if strings.Contains(page, `hx-post="/inbox/bulk?led=1"`) {
		path += "?led=1"
	}
	rec := e.do(t, "dora", "POST", path, form, map[string]string{"HX-Request": "true"})
	if rec.Code != 200 {
		t.Fatalf("%s: %d\n%s", action, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// The link keeps its place when the stale number beside it gets more digits.
func TestLedLinkFixedPlace(t *testing.T) {
	e := setup(t)
	wantAll(t, "the head", e.inboxOf(t, "dora", "/inbox"), `</nav>
    <span class="qslot"><span class="qcnt zero">0</span></span>`)
	wantAll(t, "style.css", e.do(t, "dora", "GET", "/static/style.css", nil, nil).Body.String(),
		".qslot { width: 44px; flex: none; display: flex; justify-content: flex-end; }")
}

// secondSignedOff makes a finding of a lower severity with bob's sign-off in
// acme.
func (e *env) secondSignedOff(t *testing.T) string {
	t.Helper()
	d := e.inReview(t, "acme", "Verbose errors", "low")
	if err := e.srv.Store.Transition("acme", d, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	return d
}

// Check stale counts and starts what the page lists, and leads back to it.
func TestLedCheckStale(t *testing.T) {
	e := setupSerial(t)
	e.pen2(t)
	const one = "- id: none\n  target: title\n  regex_forbid: 'zzz'\n"
	e.rules(t, one, nil)
	e.toVerification(t)
	e.checked(t, "acme", fdir)
	if err := e.srv.Store.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	e.teamRole(t, "acme", "pen2", store.MemberLead)
	e.rules(t, one+"- id: no-zebra\n  target: title\n  regex_forbid: 'zebra'\n", nil)
	head := func(path string) string {
		t.Helper()
		return between(e.inboxOf(t, "dora", path), `<div class="titlerow">`, "</form>")
	}
	if h := head("/inbox"); !strings.Contains(h, `<span class="qcnt zero">0</span>`) || !strings.Contains(h, `action="/inbox/check-stale"`) {
		t.Errorf("without the filter:\n%s", h)
	}
	if h := head("/inbox?led=1"); !strings.Contains(h, `<span class="qcnt">1</span>`) || !strings.Contains(h, `action="/inbox/check-stale?led=1"`) {
		t.Errorf("with the filter:\n%s", h)
	}
	press := func(path, to string) int64 {
		t.Helper()
		rec := e.do(t, "dora", "POST", path, url.Values{}, nil)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != to {
			t.Fatalf("%s: %d to %q", path, rec.Code, rec.Header().Get("Location"))
		}
		e.srv.Store.WaitChecks()
		run, _, err := e.srv.Store.DB().LatestRun("acme", "F-001")
		if err != nil {
			t.Fatal(err)
		}
		return run.ID
	}
	first := press("/inbox/check-stale", "/inbox")
	if again := press("/inbox/check-stale?led=1", "/inbox?led=1"); again == first {
		t.Error("the filter's press started no check")
	}
	if b := e.inboxOf(t, "dora", "/inbox?led=1"); !inQueue(b, "approve", acmeKey) {
		t.Errorf("checked, and not in the filter:\n%s", b)
	}
	// an open check keeps it from the lead's queue and from the filter alike
	e.rules(t, "- id: any\n  target: title\n  regex_forbid: 'SQL'\n", nil)
	e.checked(t, "acme", fdir)
	if b := e.inboxOf(t, "dora", "/inbox?led=1"); inQueue(b, "approve", acmeKey) || ledText(b) != "Led by others · 0" {
		t.Errorf("an open check: %q", ledText(b))
	}
}
