package web

import (
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// whileComplete runs fn with the test finding of acme stored as complete,
// then puts its state back. Only a complete finding is retested (Q11); the
// tests that use this go on to work on the original as a draft.
func (e *env) whileComplete(t *testing.T, fn func()) {
	t.Helper()
	d := e.srv.Store.DB()
	put := func(st db.State) {
		t.Helper()
		if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-001", st) }); err != nil {
			t.Fatal(err)
		}
	}
	prev, err := d.State("acme", "F-001")
	if err != nil {
		t.Fatal(err)
	}
	st := prev
	st.Status, st.ApprovedHash = "complete", ""
	put(st)
	fn()
	put(prev)
}

// retestOfTest makes the retest id of acme with the test finding copied.
func (e *env) retestOfTest(t *testing.T, id string) {
	t.Helper()
	e.whileComplete(t, func() {
		if err := e.srv.Store.CreateRetest(store.Engagement{ID: id, Name: "RT"}, "acme", []string{fdir}, "", wDora); err != nil {
			t.Fatal(err)
		}
	})
}

func TestNewRetestFlow(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	e.srv.Store.CreateFinding("acme", "Open redirect", e.authorOf(wAlice))
	if rec := e.do(t, "alice", "GET", "/e/acme/retest/new", nil, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("pentester form code %d", rec.Code)
	}
	b := e.do(t, "dora", "GET", "/e/acme/retest/new", nil, nil).Body.String()
	// Q11: the complete finding is listed and pre-selected; the draft cannot
	// be retested and is not listed
	if !strings.Contains(b, `id="pick-F-001-sql-injection" checked`) || strings.Contains(b, `F-002-open-redirect`) {
		t.Fatalf("form selection:\n%s", between(b, `<section class="panel pickpanel">`, "</section>"))
	}
	if !strings.Contains(b, `value="acme-retest"`) || !strings.Contains(b, `name="assignee"`) {
		t.Fatal("id not prefilled or no retester field")
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/retest/new", url.Values{"id": {"x"}, "name": {"X"}, "finding": {"F-001-sql-injection"}, "assignee": {"mallory"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown assignee code %d", rec.Code)
	}
	// a draft posted all the same is refused by name, and the form comes back
	form := url.Values{"id": {"acme-rt"}, "name": {"ACME retest"}, "finding": {"F-001-sql-injection", "F-002-open-redirect"}}
	rec := e.do(t, "dora", "POST", "/e/acme/retest/new", form, nil)
	if b := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(between(b, `<div class="errslot">`, "</div>"), "finding F-002-open-redirect is draft") || !strings.Contains(b, `value="ACME retest"`) {
		t.Fatalf("a draft: code %d:\n%s", rec.Code, b)
	}
	// a finding named by its number is copied under its own folder's name
	form["finding"] = []string{"1"}
	rec = e.do(t, "dora", "POST", "/e/acme/retest/new", form, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme-rt" {
		t.Fatalf("code %d loc %q body %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if refs, err := e.srv.Store.ListFindings("acme-rt"); err != nil || len(refs) != 1 || refs[0].Dir != "F-001-sql-injection" {
		t.Fatalf("copies %+v %v", refs, err)
	}
	b = e.do(t, "alice", "GET", "/e/acme-rt", nil, nil).Body.String()
	if !strings.Contains(b, "Retest of") || !strings.Contains(b, `href="/e/acme"`) || !strings.Contains(b, "SQL injection") || !strings.Contains(b, `<th class="col-result"><a`) || !strings.Contains(b, ">Result") {
		t.Fatalf("retest engagement page:\n%s", b)
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/retest/new", url.Values{"id": {"x"}, "name": {"X"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty selection code %d", rec.Code)
	}
}

// The New retest picker has its head above its table, as the export picker
// does (TestExportPickHeadFirst): first in the page, with the count of ticked
// findings rendered by the server.
func TestNewRetestPickHeadFirst(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	e.srv.Store.CreateFinding("acme", "Open redirect", e.authorOf(wAlice))
	b := e.do(t, "dora", "GET", "/e/acme/retest/new", nil, nil).Body.String()
	panel := between(b, `<section class="panel pickpanel">`, "</section>")
	head, table := strings.Index(panel, `class="panelhead"`), strings.Index(panel, "<table")
	if head < 0 || table < 0 || head > table {
		t.Fatalf("pick panel order:\n%s", panel)
	}
	// the draft is not listed, so it is not counted (Q11)
	if !strings.Contains(panel, `<span class="mono selof" data-of="1">1 of 1</span>`) {
		t.Fatalf("no count in the head:\n%s", panel)
	}
	// drawn again after a refusal, it counts the ticked rows: not a finding
	// no longer listed, nor one sent twice
	for _, picks := range [][]string{{"F-001-sql-injection", "F-009-gone"}, {"F-001-sql-injection", "F-001-sql-injection"}} {
		rec := e.do(t, "dora", "POST", "/e/acme/retest/new", url.Values{"id": {"acme"}, "name": {"X"}, "finding": picks}, nil)
		panel := between(rec.Body.String(), `<section class="panel pickpanel">`, "</section>")
		if rec.Code != http.StatusBadRequest || !strings.Contains(panel, `data-of="1">1 of 1</span>`) || strings.Count(panel, " checked>") != 1 {
			t.Fatalf("%v: %d\n%s", picks, rec.Code, panel)
		}
	}
}

func TestRetestPanel(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	if err := e.srv.Store.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{"F-001-sql-injection"}, "", wDora); err != nil {
		t.Fatal(err)
	}
	p := "/e/rt/f/F-001-sql-injection"
	b := e.do(t, "alice", "GET", p, nil, nil).Body.String()
	if !strings.Contains(b, `id="retest"`) || !strings.Contains(b, `href="/e/acme/f/001"`) {
		t.Fatalf("retest panel missing:\n%s", b)
	}
	// the choices, in one order
	var got []string
	for _, m := range regexp.MustCompile(`name="result" value="([^"]*)"`).FindAllStringSubmatch(b, -1) {
		got = append(got, m[1])
	}
	if strings.Join(got, " ") != "fixed partially_fixed not_fixed risk_accepted not_retested" {
		t.Fatalf("choices: %q", got)
	}
	rec := e.do(t, "alice", "POST", p+"/retest", url.Values{"result": {"partially_fixed"}}, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `value="partially_fixed" checked`) {
		t.Fatalf("code %d body:\n%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("HX-Refresh") != "true" {
		t.Fatal("result change doesn't refresh the page (workflow bar/gate stay stale)")
	}
	if rec := e.do(t, "alice", "POST", p+"/retest", url.Values{"result": {"maybe"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid result code %d", rec.Code)
	}
	if b := e.do(t, "alice", "GET", "/e/rt", nil, nil).Body.String(); !strings.Contains(b, "Partially fixed") {
		t.Fatal("table lacks result pill")
	}
	// Not retested is a result like the others
	if rec := e.do(t, "alice", "POST", p+"/retest", url.Values{"result": {"not_retested"}, "was": {"partially_fixed"}}, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `value="not_retested" checked`) {
		t.Fatalf("not retested: %d\n%s", rec.Code, rec.Body.String())
	}
	if b := e.do(t, "alice", "GET", "/e/rt", nil, nil).Body.String(); !strings.Contains(b, `<span class="tag result-not_retested">Not retested</span>`) {
		t.Fatal("table lacks the tag of Not retested")
	}
	css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String()
	for _, r := range workflow.RetestResults {
		if !strings.Contains(css, "\n.tag.result-"+r) {
			t.Errorf("style.css has no tag for %s", r)
		}
	}
	// the original finding page has no retest panel
	if b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String(); strings.Contains(b, `id="retest"`) {
		t.Fatal("retest panel on original")
	}
}

// A retest whose source names no finding (no "/": only `yars migrate` of a
// hand-edited file can store one) shows the original as missing, not an
// empty link and status (backlog, M7).
func TestRetestSourceWithoutFinding(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	if err := e.srv.Store.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{"F-001-sql-injection"}, "", wDora); err != nil {
		t.Fatal(err)
	}
	d := e.srv.Store.DB()
	st, err := d.State("rt", "F-001")
	if err != nil {
		t.Fatal(err)
	}
	st.RetestSource = "acme"
	if err := d.TxFor("rt", func(tx *db.Tx) error { return tx.PutState("rt", "F-001", st) }); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "alice", "GET", "/e/rt/f/F-001-sql-injection", nil, nil).Body.String()
	i := strings.Index(b, `id="retest"`)
	if i < 0 {
		t.Fatal("no retest panel")
	}
	orig := b[i:]
	orig = orig[:strings.Index(orig, "</summary>")]
	if strings.Contains(orig, `href=""`) || strings.Contains(orig, `class="tag status-"`) || !strings.Contains(orig, `<span class="slot w96"></span>`) {
		t.Fatalf("the original's head:\n%s", orig)
	}
}

// The result form says which result it showed: a choice made on a page
// that is out of date (someone set another result since) is refused, and
// the panel comes back with the result as it is now (backlog, M7).
func TestRetestResultBase(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	if err := e.srv.Store.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{"F-001-sql-injection"}, "", wDora); err != nil {
		t.Fatal(err)
	}
	p := "/e/rt/f/F-001-sql-injection"
	if b := e.do(t, "alice", "GET", p, nil, nil).Body.String(); !strings.Contains(b, `<input type="hidden" name="was" value="">`) {
		t.Fatal("the form does not say which result it shows")
	}
	if rec := e.do(t, "alice", "POST", p+"/retest", url.Values{"result": {"fixed"}, "was": {""}}, nil); rec.Code != http.StatusOK {
		t.Fatalf("first choice: %d", rec.Code)
	}
	// bob's page still shows no result
	rec := e.do(t, "bob", "POST", p+"/retest", url.Values{"result": {"not_fixed"}, "was": {""}}, nil)
	b := rec.Body.String()
	if rec.Code != http.StatusConflict || !strings.Contains(b, "the result changed since you opened the page") || !strings.Contains(b, `value="fixed" checked`) || !strings.Contains(b, `name="was" value="fixed"`) {
		t.Fatalf("a choice on an old page: %d\n%s", rec.Code, b)
	}
	if rec := e.do(t, "bob", "POST", p+"/retest", url.Values{"result": {"not_fixed"}, "was": {"fixed"}}, nil); rec.Code != http.StatusOK {
		t.Fatalf("a choice on the current page: %d", rec.Code)
	}
	// the result someone already chose (or a second click) is no conflict
	if rec := e.do(t, "alice", "POST", p+"/retest", url.Values{"result": {"not_fixed"}, "was": {"fixed"}}, nil); rec.Code != http.StatusOK {
		t.Fatalf("the result already chosen: %d", rec.Code)
	}
	// each choice is a version of the file
	if b := e.do(t, "alice", "GET", "/e/rt/f/001/history", nil, nil).Body.String(); strings.Count(b, "retest result") < 2 {
		t.Fatalf("the history does not have the two choices:\n%s", b)
	}
}

// The result panel follows a result set elsewhere (another window, a push)
// and a lock, as the finding's other panels do. It is sent alone, so an
// original opened beside it stays open.
func TestRetestResultRefreshesLive(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.toComplete(t)
	if err := st.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{fdir}, "", wDora); err != nil {
		t.Fatal(err)
	}
	live := func(b string) string {
		t.Helper()
		tag := openTag(t, b, "retest-result")
		m := regexp.MustCompile(`hx-get="([^"]+)"`).FindStringSubmatch(tag)
		if m == nil || !strings.Contains(tag, "sse:content") || !strings.Contains(tag, "sse:workflow") || !strings.Contains(tag, "data-sse") {
			t.Fatalf("the result does not refresh live: %s", tag)
		}
		return strings.ReplaceAll(m[1], "&amp;", "&")
	}
	u := live(e.do(t, "alice", "GET", "/e/rt/f/"+fdir, nil, nil).Body.String())
	if rec := e.do(t, "alice", "GET", u, nil, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("unchanged: %d", rec.Code)
	}
	if err := st.SetRetestResult("rt", fdir, "risk_accepted", wDora); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "alice", "GET", u, nil, nil)
	b := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(b, `value="risk_accepted" checked`) || !strings.Contains(b, `name="was" value="risk_accepted"`) || strings.Contains(b, `id="retest"`) {
		t.Fatalf("after a result set elsewhere: %d\n%s", rec.Code, b)
	}
	// a complete finding is locked: the choice goes, the tag stays
	u = live(b)
	st.SetReviewers("rt", fdir, []string{"bob"}, wDora)
	st.UpdateSeverity("rt", fdir, "high", "", wDora)
	st.Transition("rt", fdir, workflow.Submit, "", wDora)
	st.Transition("rt", fdir, workflow.Clear, "", wBob)
	if err := st.Transition("rt", fdir, workflow.Approve, "", wDora); err != nil {
		t.Fatal(err)
	}
	if b := e.do(t, "alice", "GET", u, nil, nil).Body.String(); !strings.Contains(b, `<span class="tag result-risk_accepted">`) || strings.Contains(b, "<form") {
		t.Fatalf("after the approval:\n%s", b)
	}
	// a finding that is no retest's copy has no such panel
	if rec := e.do(t, "alice", "GET", fshort+"/retest", nil, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("the original: %d", rec.Code)
	}
	e.outsider(t)
	if rec := e.do(t, "eve", "GET", "/e/rt/f/"+fdir+"/retest", nil, nil); rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "retest-result") {
		t.Fatalf("an outsider: %d", rec.Code)
	}
}

// A retest that fails for a reason other than the form's (here the disk)
// answers the form again with what was typed and a line saying so, not a
// bare "internal error" (backlog, M7).
func TestRetestCreateFailureKeepsForm(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into read-only folders")
	}
	e := setup(t)
	e.toComplete(t)
	engs := filepath.Join(e.dir, "engagements")
	if err := os.Chmod(engs, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(engs, 0o755) })
	form := url.Values{"id": {"acme-rt2"}, "name": {"Second look"}, "finding": {"F-001-sql-injection"}}
	rec := e.do(t, "dora", "POST", "/e/acme/retest/new", form, nil)
	b := rec.Body.String()
	if rec.Code != http.StatusInternalServerError || !strings.Contains(b, "<html") || !strings.Contains(b, "the retest could not be created; try again") || !strings.Contains(b, `value="Second look"`) {
		t.Fatalf("code %d:\n%s", rec.Code, b)
	}
}

// Q13: an attachment over the read limit (written into the repository by
// hand) is named in the New retest form with the limit, not "try again".
func TestRetestOversizeAttachmentForm(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	big := filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "attachments", "dump.png")
	if err := os.MkdirAll(filepath.Dir(big), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	f.Truncate(20<<20 + 1)
	f.Close()
	form := url.Values{"id": {"acme-rt"}, "name": {"Second look"}, "finding": {fdir}}
	rec := e.do(t, "dora", "POST", "/e/acme/retest/new", form, nil)
	b := rec.Body.String()
	if rec.Code != http.StatusBadRequest || !strings.Contains(between(b, `<div class="errslot">`, "</div>"), ">finding F-001-sql-injection: attachment dump.png is larger than 20 MB</p>") || !strings.Contains(b, `value="Second look"`) {
		t.Fatalf("code %d:\n%s", rec.Code, b)
	}
}

// A retest engagement with no source (only a hand edit on the server makes
// one: the website and pushes refuse it) names none in its head, instead of
// linking to /e/ (backlog, M7).
func TestRetestHeadWithoutSource(t *testing.T) {
	e := setup(t)
	repo := filepath.Join(e.dir, "engagements", "acme")
	f := filepath.Join(repo, "engagement.yaml")
	b, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "type: pentest") {
		t.Fatalf("engagement.yaml:\n%s", b)
	}
	if err := os.WriteFile(f, []byte(strings.Replace(string(b), "type: pentest", "type: retest", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qam", "hand edit").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	e.srv.Store.Invalidate("acme")
	page := e.do(t, "alice", "GET", "/e/acme", nil, nil).Body.String()
	if !strings.Contains(page, "Retest of") || strings.Contains(page, `href="/e/"`) {
		t.Fatalf("the head links nowhere:\n%s", page)
	}
}

func TestRetestPanelLocked(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.toComplete(t)
	if err := st.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{"F-001-sql-injection"}, "", wDora); err != nil {
		t.Fatal(err)
	}
	d := "F-001-sql-injection"
	st.SetRetestResult("rt", d, "risk_accepted", wDora)
	st.SetReviewers("rt", d, []string{"bob"}, wDora)
	st.UpdateSeverity("rt", d, "high", "", wDora)
	if err := st.Transition("rt", d, workflow.Submit, "", wDora); err != nil {
		t.Fatal(err)
	}
	st.Transition("rt", d, workflow.Clear, "", wBob)
	if err := st.Transition("rt", d, workflow.Approve, "", wDora); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "alice", "POST", "/e/rt/f/"+d+"/retest", url.Values{"result": {"not_fixed"}}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("locked code %d", rec.Code)
	}
	b := e.do(t, "alice", "GET", "/e/rt/f/"+d, nil, nil).Body.String()
	panel := between(b, `<section class="panel resultp`, "</section>")
	if strings.Count(panel, `class="tag`) != 1 || !strings.Contains(panel, `<span class="tag result-risk_accepted">Risk accepted</span>`) || strings.Contains(panel, "<form") {
		t.Fatalf("the locked panel:\n%s", panel)
	}
}
