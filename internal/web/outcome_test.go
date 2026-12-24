package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// fixedSlot is the slot of a finding whose retest in rt ended Fixed, emptySlot
// that of one without a finished retest.
const (
	emptySlot = `<span class="rtslot"></span>`
	fixedSlot = `<span class="rtslot"><a href="/e/rt/f/001">Retest<span class="tag result-fixed">Fixed</span></a></span>`
)

// slotOf is the retest slot in the crumbs line of b's one head, after the empty
// slot for a Jira issue.
func slotOf(t *testing.T, what, b string) string {
	t.Helper()
	_, head, _ := strings.Cut(b, `id="fhead"`)
	crumbs := between(head, `<nav class="crumbs">`, "</nav>")
	_, slot, ok := strings.Cut(crumbs, `<span class="idchip">F-001</span><span class="trackslot"></span>`)
	if !ok || strings.Count(b, `class="rtslot"`) != 1 {
		t.Fatalf("%s: no slot after the ID, or not one:\n%s", what, crumbs)
	}
	return slot
}

// list is acme's findings list, or what query asks of it, as user gets it.
func (e *env) list(t *testing.T, user, query string, hdr map[string]string) string {
	t.Helper()
	rec := e.do(t, user, "GET", "/e/acme"+query, nil, hdr)
	if rec.Code != 200 {
		t.Fatalf("list%s: %d", query, rec.Code)
	}
	return rec.Body.String()
}

// The original's page shows how its finished retest ended, as a link to the
// copy: nothing while the copy is in work, and after the retest is archived
// the same.
func TestOutcomeOnOriginal(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.toComplete(t)
	page := func() string { return e.do(t, "alice", "GET", fshort, nil, nil).Body.String() }
	want := func(when, want string) {
		t.Helper()
		if got := slotOf(t, when, page()); got != want {
			t.Fatalf("%s: %s", when, got)
		}
	}
	want("no retest", emptySlot)
	if err := st.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{fdir}, "", wDora); err != nil {
		t.Fatal(err)
	}
	st.SetRetestResult("rt", fdir, "not_fixed", wDora)
	want("the copy a draft", emptySlot)
	st.SetReviewers("rt", fdir, []string{"bob"}, wDora)
	st.UpdateSeverity("rt", fdir, "high", "", wDora)
	if err := st.Transition("rt", fdir, workflow.Submit, "", wDora); err != nil {
		t.Fatal(err)
	}
	st.Transition("rt", fdir, workflow.Clear, "", wBob)
	want("the copy signed off", emptySlot)
	if err := st.Transition("rt", fdir, workflow.Approve, "", wDora); err != nil {
		t.Fatal(err)
	}
	want("not fixed", `<span class="rtslot"><a href="/e/rt/f/001">Retest<span class="tag result-not_fixed">Not fixed</span></a></span>`)
	e.retestFixed(t)
	want("fixed", fixedSlot)
	noInline(t, "the page", page())
	if err := st.Archive("rt", wDora); err != nil {
		t.Fatal(err)
	}
	want("archived", fixedSlot)
	// the copy itself has no later retest
	if got := slotOf(t, "the copy", e.do(t, "alice", "GET", rtShort, nil, nil).Body.String()); got != emptySlot {
		t.Fatalf("the copy: %s", got)
	}
}

// The simple workflow shows it once the copy is complete.
func TestSimpleOutcome(t *testing.T) {
	e := setupSimple(t)
	st := e.srv.Store
	e.completeAs(t, fdir, sAnna)
	if err := st.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{fdir}, "", sAnna); err != nil {
		t.Fatal(err)
	}
	if err := st.SetRetestResult("rt", fdir, "fixed", sAnna); err != nil {
		t.Fatal(err)
	}
	if got := slotOf(t, "a draft", e.do(t, "ben", "GET", fshort, nil, nil).Body.String()); got != emptySlot {
		t.Fatalf("a draft: %s", got)
	}
	if err := st.Transition("rt", fdir, workflow.Complete, "", sAnna); err != nil {
		t.Fatal(err)
	}
	if got := slotOf(t, "complete", e.do(t, "ben", "GET", fshort, nil, nil).Body.String()); got != fixedSlot {
		t.Fatalf("complete: %s", got)
	}
}

// The page of a merged finding leads to its target; opened itself, it shows
// how its own retest ended, and the target shows nothing of it.
func TestOutcomeOfMergedFinding(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.toComplete(t)
	e.completeRetest(t)
	e.retestFixed(t)
	dst, err := st.CreateFinding("acme", "Same thing", e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Merge("acme", fdir, dst.Dir, wDora); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "alice", "GET", fshort, nil, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("the merged finding: %d", rec.Code)
	}
	if got := slotOf(t, "the merged finding", e.do(t, "alice", "GET", fshort+"?source=1", nil, nil).Body.String()); got != fixedSlot {
		t.Fatalf("the merged finding: %s", got)
	}
	if b := e.do(t, "alice", "GET", findingURL("acme", dst.Dir), nil, nil).Body.String(); !strings.Contains(b, emptySlot) {
		t.Fatalf("the target:\n%s", between(b, `<nav class="crumbs">`, "</nav>"))
	}
}

// Whatever draws the head draws the slot, empty and filled, so nothing in the
// line moves.
func TestHeadSlotAlwaysThere(t *testing.T) {
	e := setup(t)
	saved := func(title string) string {
		t.Helper()
		form := e.opened(t, "dora", "/title/edit")
		form.Set("title", title)
		rec := e.do(t, "dora", "POST", saveAll, allForm(sent{"title", form}), hxReq)
		if rec.Code != 200 {
			t.Fatalf("Save all: %d %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	check := func(want, title string) {
		t.Helper()
		for what, b := range map[string]string{
			"the page":         e.do(t, "dora", "GET", fshort, nil, nil).Body.String(),
			"the live head":    e.do(t, "dora", "GET", fshort+"/head", nil, hxReq).Body.String(),
			"the title editor": e.do(t, "dora", "GET", fshort+"/title/edit", nil, hxReq).Body.String(),
			"Save all":         saved(title),
		} {
			if got := slotOf(t, what, b); got != want {
				t.Errorf("%s: %s, want %s", what, got, want)
			}
		}
	}
	e.toComplete(t)
	check(emptySlot, "One")
	e.completeRetest(t)
	e.retestFixed(t)
	check(fixedSlot, "Two")
	css := stylesheet(t)
	wantAll(t, "style.css", css, ".crumbs .rtslot { width: 176px; height: 22px; flex: none;", ".rtslot .tag { height: 22px; }")
}

// An index that cannot be read leaves the slot empty: the head is drawn, and
// the error is in the log.
func TestOutcomeErrorLeavesSlotEmpty(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	e.completeRetest(t)
	if err := os.Remove(filepath.Join(e.dir, ".git", "HEAD")); err != nil {
		t.Fatal(err)
	}
	e.srv.Store.Invalidate("")
	rec := e.do(t, "dora", "GET", fshort+"/head", nil, hxReq)
	if rec.Code != 200 {
		t.Fatalf("the head: %d", rec.Code)
	}
	if got := slotOf(t, "the head", rec.Body.String()); got != emptySlot {
		t.Fatalf("the slot: %s", got)
	}
	if !strings.Contains(e.log.Text(), "the retest outcomes are not read") {
		t.Fatalf("log: %s", e.log.Text())
	}
}

// Who cannot open the retest sees nothing of it: no name, no link, no column.
func TestOutcomeHiddenFromOtherTeams(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	e.completeRetest(t)
	e.retestFixed(t)
	pages := func(user string) map[string]string {
		return map[string]string{
			"the page":      e.do(t, user, "GET", fshort, nil, nil).Body.String(),
			"the live head": e.do(t, user, "GET", fshort+"/head", nil, hxReq).Body.String(),
			"the list":      e.list(t, user, "", nil),
			"the live list": e.list(t, user, "", map[string]string{"HX-Request": "true", "HX-Trigger": "findings"}),
		}
	}
	sees := func(user string) {
		t.Helper()
		for what, b := range pages(user) {
			if !strings.Contains(b, `href="/e/rt/f/001"`) || !strings.Contains(b, "result-fixed") {
				t.Errorf("%s does not see it in %s", user, what)
			}
		}
	}
	sees("dora")
	sees("alice") // on the retest's team, as on the original's
	if err := e.srv.Store.RemoveMember("rt", "alice", wDora); err != nil {
		t.Fatal(err)
	}
	for what, b := range pages("alice") {
		for _, never := range []string{"/e/rt", ">RT<", "col-retest", "result-fixed", "Fixed"} {
			if strings.Contains(b, never) {
				t.Errorf("%s has %q", what, never)
			}
		}
	}
	if got := slotOf(t, "alice", e.do(t, "alice", "GET", fshort, nil, nil).Body.String()); got != emptySlot {
		t.Errorf("alice's slot: %s", got)
	}
	sees("dora")
}

const retestHead = `<th class="col-retest">Retest</th>`

// The list has a Retest column when a finding of the engagement has an outcome
// the viewer can see, whatever the filter, the page and the answer.
func TestOutcomeColumnOnlyWithOutcomes(t *testing.T) {
	e := setup(t)
	e.srv.pageSize = 1
	e.toComplete(t)
	d2 := e.second(t, "alice")
	live := map[string]string{"HX-Request": "true", "HX-Trigger": "findings"}
	heads := func(b string) int { return strings.Count(between(b, "<thead>", "</thead>"), "<th ") }
	b := e.list(t, "dora", "", nil)
	if strings.Contains(b, "col-retest") || strings.Contains(b, "table findings retested") || heads(b) != 9 {
		t.Fatalf("a column without an outcome:\n%s", between(b, "<thead>", "</thead>"))
	}
	e.completeRetest(t)
	e.retestFixed(t)
	b = e.list(t, "dora", "", nil)
	order := regexp.MustCompile(`<th class="col-([a-z]+)"`).FindAllStringSubmatch(between(b, "<thead>", "</thead>"), -1)
	var keys []string
	for _, m := range order {
		keys = append(keys, m[1])
	}
	if strings.Join(keys, " ") != "pick id title severity cvss status retest chat author reviewers" || !strings.Contains(b, retestHead) {
		t.Fatalf("columns %q", keys)
	}
	const cell = `<td><a href="/e/rt/f/001"><span class="tag result-fixed">Fixed</span></a></td>`
	if r := frow(b, fdir); !strings.Contains(r, cell) || strings.Count(r, "<td") != 10 {
		t.Fatalf("the row: %s", r)
	}
	wantAll(t, "the list", b, `<table class="table findings retested" data-arrows>`, `id="findings-more"><td colspan="10">`)
	noInline(t, "the list", b)
	// the other finding: a dash, on Load more as under a filter without F-001
	dash := func(what, b string) {
		t.Helper()
		if r := frow(b, d2); strings.Count(r, "<td") != 10 || !strings.Contains(strings.Join(strings.Fields(r), " "), `draft</span></td> <td><span class="muted">—</span></td> <td class="cnt">`) {
			t.Errorf("%s: %s", what, r)
		}
	}
	dash("Load more", e.list(t, "dora", "?offset=1", hxReq))
	for what, b := range map[string]string{"a filter": e.list(t, "dora", "?status=draft", nil), "the live list": e.list(t, "dora", "?status=draft", live)} {
		if !strings.Contains(b, retestHead) {
			t.Errorf("%s has no column", what)
		}
		dash(what, b)
	}
	if b := e.list(t, "dora", "?status=reported", nil); !strings.Contains(b, retestHead) || !strings.Contains(b, `<tr class="emptyrow"><td colspan="10">—</td></tr>`) {
		t.Errorf("the empty list:\n%s", between(b, "<tbody>", "</tbody>"))
	}
	// a bulk run that takes the only finding with one out of the default list
	code, b := e.bulkPost(t, "dora", url.Values{"action": {"withdraw"}, "id": {fdir}, "reason": {"x"}, "wtype": {"other"}})
	if code != 200 || !strings.Contains(b, retestHead) || !strings.Contains(frow(b, fdir), cell) {
		t.Fatalf("after a bulk run: %d\n%s", code, b)
	}
	if b := e.list(t, "dora", "", nil); !strings.Contains(b, retestHead) || frow(b, fdir) != "" {
		t.Error("the withdrawn finding is listed, or no column")
	}
	if b := e.list(t, "dora", "?status=withdrawn", nil); !strings.Contains(frow(b, fdir), cell) || !strings.Contains(frow(b, fdir), `class="title typed"`) {
		t.Errorf("the withdrawn row: %s", frow(b, fdir))
	}
}

// Load more appends rows with the columns of the list it stands in, also when
// a retest ended since that list was drawn, or the viewer lost sight of it.
func TestLoadMoreKeepsTheListsColumns(t *testing.T) {
	e := setup(t)
	e.srv.pageSize = 1
	e.toComplete(t)
	e.second(t, "alice")
	if _, err := e.srv.Store.CreateFinding("acme", "Third", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	// more loads the two other rows, one at a time, each with cells cells
	more := func(what, b string, cells int) {
		t.Helper()
		for range 2 {
			_, u := fidsOf(b)
			if u == "" {
				t.Fatalf("%s: no Load more", what)
			}
			b = e.do(t, "alice", "GET", u, nil, hxReq).Body.String()
			ids, next := fidsOf(b)
			if len(ids) != 1 || strings.Count(frow(b, ids[0]), "<td") != cells {
				t.Errorf("%s: want one row of %d cells:\n%s", what, cells, b)
			}
			if next != "" && !strings.Contains(b, `id="findings-more"><td colspan="`+strconv.Itoa(cells)+`">`) {
				t.Errorf("%s: the next Load more does not span %d", what, cells)
			}
		}
	}
	before := e.list(t, "alice", "", nil)
	e.completeRetest(t)
	e.retestFixed(t)
	more("drawn before the retest ended", before, 9)
	after := e.list(t, "alice", "", nil)
	more("drawn after it", after, 10)
	if strings.Contains(between(after, `<nav class="seg nocap fseg"`, "</thead>"), "retest=") {
		t.Error("a filter or a sort link keeps the columns")
	}
	if err := e.srv.Store.RemoveMember("rt", "alice", wDora); err != nil {
		t.Fatal(err)
	}
	more("the viewer off the retest", after, 10)
}

// A retest that was retested has both columns: its own Result and how the next
// retest ended.
func TestOutcomeColumnInRetest(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	e.completeRetest(t)
	st := e.srv.Store
	if err := st.CreateRetest(store.Engagement{ID: "rt2", Name: "RT2"}, "rt", []string{fdir}, "", wDora); err != nil {
		t.Fatal(err)
	}
	st.SetRetestResult("rt2", fdir, "risk_accepted", wDora)
	st.SetReviewers("rt2", fdir, []string{"bob"}, wDora)
	st.Transition("rt2", fdir, workflow.Submit, "", wDora)
	st.Transition("rt2", fdir, workflow.Clear, "", wBob)
	if err := st.Transition("rt2", fdir, workflow.Approve, "", wDora); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "alice", "GET", "/e/rt", nil, nil).Body.String()
	r := frow(b, fdir)
	own, next := strings.Index(r, `<td><span class="tag result-not_fixed">Not fixed</span></td>`), strings.Index(r, `<td><a href="/e/rt2/f/001"><span class="tag result-risk_accepted">Risk accepted</span></a></td>`)
	if own < 0 || next < own || strings.Index(b, `<th class="col-result">`) > strings.Index(b, retestHead) || strings.Count(r, "<td") != 11 {
		t.Fatalf("the row: %s", r)
	}
	// the copy's page: its own panel and the slot
	b = e.do(t, "alice", "GET", rtShort, nil, nil).Body.String()
	if !strings.Contains(slotOf(t, "the copy", b), `href="/e/rt2/f/001"`) || !strings.Contains(b, `<span class="tag result-not_fixed">Not fixed</span>`) {
		t.Fatalf("the copy: %s", slotOf(t, "the copy", b))
	}
}

// With the column the title keeps room for a withdrawn row's type (152 px)
// from a window of 1280 on, in a retest with Result and Retest too, and a tag
// keeps its 120 px. The widths on the screen are checked in a browser.
func TestOutcomeColumnLeavesTitleRoom(t *testing.T) {
	css := stylesheet(t)
	px := func(re string) int {
		t.Helper()
		m := regexp.MustCompile(`(?m)^` + re).FindStringSubmatch(css)
		if m == nil {
			t.Fatalf("style.css has no %s", re)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	width := func(sel, col string) int {
		t.Helper()
		return px(`(?:@media \(width < 1440px\) \{ )?` + regexp.QuoteMeta(sel) + ` th\.col-` + col + `(?:, [^{]*)? \{ width: (\d+)px;`)
	}
	pad := 2 * px(`\.findings\.retested th, \.findings\.retested td \{ padding: 0 (\d+)px; \}`)
	tag := width(".findings.retested", "severity")
	if tag-pad < 120 {
		t.Errorf("a tag's column has %d px", tag-pad)
	}
	// Reviewers is narrower only beside Result, below 1440
	const both = ".findings.retested:has(th.col-result)"
	plain, narrow := width(".findings", "reviewers"), width(both, "reviewers")
	for what, w := range map[string]struct{ tags, reviewers int }{"an original": {3, plain}, "a retest": {4, narrow}} {
		fixed := 40 + width(".findings.retested", "id") + w.tags*tag + 2*width(".findings", "cvss") + width(".findings.retested", "author") + w.reviewers
		// the window less the scroll bar's 15 px and main's 32 at each side
		if title := 1280 - 15 - 64 - fixed - pad; title < 152 {
			t.Errorf("%s: a title has %d px", what, title)
		}
	}
	// a third reviewer's mark (10 px: signed off or not) is inside the cell
	gap, least := px(`\.rvs \{ display: flex; gap: (\d+)px;`), px(`\.rv \{ [^}]*min-width: (\d+)px;`)
	if at := 2 * (least + gap); at+10 > plain-pad {
		t.Errorf("an original: the third reviewer starts at %d of %d px", at, plain-pad)
	}
	q := `@media \(width < 1440px\) \{ ` + regexp.QuoteMeta(both)
	gap, least = px(q+` \.rvs \{ gap: (\d+)px;`), px(q+` \.rv \{ min-width: (\d+)px;`)
	if at := 2 * (least + gap); at+10 > narrow-pad {
		t.Errorf("a retest: the third reviewer starts at %d of %d px", at, narrow-pad)
	}
	if strings.Contains(css, ".findings.retested th.col-reviewers") {
		t.Error("an original's Reviewers column is narrowed too")
	}
	wantAll(t, "style.css", css, ".findings.retested th.col-severity, .findings.retested th.col-status, .findings.retested th.col-result, .findings.retested th.col-retest {")
}
