package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
)

const (
	issuePath  = "/e/acme/export/issue"
	issuedPath = "/e/acme/export/issued/"
	noPandoc   = "pandoc is not installed on the server"
)

// pressIssue sends the Issue page's form as user, as a page without a format
// does: a PDF.
func (e *env) pressIssue(t *testing.T, user, version, change string, dirs ...string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, user, "POST", issuePath, url.Values{"finding": dirs, "version": {version}, "change": {change}}, nil)
}

// pressIssueAs is pressIssue with the format chosen on the page.
func (e *env) pressIssueAs(t *testing.T, user, format, version, change string, dirs ...string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, user, "POST", issuePath, url.Values{"finding": dirs, "version": {version}, "format": {format}, "change": {change}}, nil)
}

// keepIssue keeps version v of acme, issued by u after the versions there are,
// with a file no pandoc made. It holds the findings ids (none: F-001).
func (e *env) keepIssue(t *testing.T, u config.User, v, status string, ids ...string) db.ReportIssue {
	t.Helper()
	if len(ids) == 0 {
		ids = []string{"F-001"}
	}
	r, err := e.srv.Store.AddIssue(t.Context(), store.NewIssue{Eng: "acme", Version: v, Status: status, Note: issueNote, Commit: e.headOf(t, "acme"), Filename: issueFilename("acme", v, status, "pdf"),
		Findings: ids, Data: []byte("%PDF-1.7 " + v), At: time.Now(), After: store.NewestIssue(e.issuedOf(t, "acme")).ID}, u)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// onExport is the Export page user gets, without the layout.
func (e *env) onExport(t *testing.T, user string) string {
	t.Helper()
	rec := e.do(t, user, "GET", "/e/acme/export", nil, nil)
	if rec.Code != 200 {
		t.Fatalf("%s's Export page: %d", user, rec.Code)
	}
	noInline(t, "the Export page", rec.Body.String())
	return between(rec.Body.String(), "<main", "</main>")
}

var (
	issuedPanelRe = regexp.MustCompile(`(?s)<section class="panel compact" id="issued".*?</section>`)
	issuedRowRe   = regexp.MustCompile(`(?s)<tr>.*?</tr>`)
	lineBreakRe   = regexp.MustCompile(`\s*\n\s*`)
)

// issuedPanel is the Issued panel in b and its rows, each on one line.
func issuedPanel(t *testing.T, b string) (panel string, rows []string) {
	t.Helper()
	if panel = issuedPanelRe.FindString(b); panel == "" {
		t.Fatalf("no Issued panel in:\n%s", b)
	}
	for _, r := range issuedRowRe.FindAllString(between(panel, "<tbody>", "</tbody>"), -1) {
		rows = append(rows, lineBreakRe.ReplaceAllString(r, ""))
	}
	return panel, rows
}

// panelRow is how the panel shows r; remove: with Remove, else its empty slot.
func panelRow(r db.ReportIssue, remove bool) string {
	format := map[string]string{".pdf": "PDF", ".docx": "Word"}[filepath.Ext(r.Filename)]
	tag, last := "status-draft", `<span class="slot w96"></span>`
	if r.Status == store.IssueFinal {
		tag = "status-complete"
	}
	if remove {
		last = `<button class="btn danger sm w96" formaction="` + issuedPath + r.Version + `/remove" data-confirm="Remove version ` + r.Version + `?">Remove</button>`
	}
	return `<tr><td class="mono">` + r.Version + `</td><td><span class="tag ` + tag + `">` + r.Status + `</span></td><td>` + format + `</td><td class="mono">` + string(day(r.TS)) + `</td><td>` + r.By +
		`</td><td title="` + r.Note + `"><span class="chg">` + r.Note + `</span></td><td class="num">1</td><td class="mono" title="` + r.Commit + `">` + short(r.Commit) +
		`</td><td><div class="actions"><a class="btn ghost sm w112" href="` + issuedPath + r.Version + `">Download</a>` + last + `</div></td></tr>`
}

// issueOptions are the versions the Issue page in b offers.
func issueOptions(b string) string {
	const sel = `<select name="version">`
	return strings.TrimPrefix(between(b, sel, "</select>"), sel)
}

// formatOptions are the formats the Issue page in b offers.
func formatOptions(b string) string {
	const sel = `<select name="format">`
	return strings.TrimPrefix(between(b, sel, "</select>"), sel)
}

// Export › Issue offers the next draft and the next final version of the
// ticked findings, and shows the document control of the versions there are.
// Directors only: anyone else is refused before a PDF is made.
func TestIssuePage(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	query := "?finding=" + fdir + "&finding=" + f2
	page := func() string {
		t.Helper()
		rec := e.do(t, "dora", "GET", issuePath+query, nil, nil)
		if rec.Code != 200 {
			t.Fatalf("the Issue page: %d\n%s", rec.Code, rec.Body.String())
		}
		noInline(t, "the Issue page", rec.Body.String())
		return between(rec.Body.String(), "<main", "</main>")
	}
	b := page()
	head := e.headOf(t, "acme")
	back := `href="/e/acme/export?finding=` + fdir + `&amp;finding=` + f2 + `"`
	wantAll(t, "the Issue page", b, `<form class="newf" method="post" action="`+issuePath+`">`, "<h1>Issue</h1>",
		`<a href="/e/acme/export">Export</a><span class="sep" aria-hidden="true">/</span><span class="muted">Issue</span></nav>`,
		`<a class="btn secondary w128" `+back+`>Cancel</a>`, `<button class="btn primary w128">Issue</button>`,
		`<div class="errslot"></div>`,
		`<input type="hidden" name="finding" value="`+fdir+`"><input type="hidden" name="finding" value="`+f2+`">`,
		`<input name="change" value="" required maxlength="200">`,
		`<span class="flabel">Findings</span><span class="fvalue mono">2 of 2</span>`,
		`<span class="flabel">Withdrawn</span><span class="fvalue mono">0</span>`,
		`<span class="flabel">Commit</span><span class="fvalue mono" title="`+head+`">`+head[:7]+`</span>`)
	if got := issueOptions(b); got != `<option value="0.1 draft">0.1 draft</option><option value="1.0 final">1.0 final</option>` {
		t.Errorf("the first versions: %s", got)
	}
	if got := formatOptions(b); got != `<option value="pdf">PDF</option><option value="docx">Word</option>` {
		t.Errorf("the formats: %s", got)
	}
	var cells []string
	for _, m := range regexp.MustCompile(`<(?:label class="field"|span class="flabel")>(?:<span>)?(\w+) ?<`).FindAllStringSubmatch(between(b, `<div class="fgrid five">`, "</section>"), -1) {
		cells = append(cells, m[1])
	}
	if got := strings.Join(cells, " "); got != "Version Format Findings Withdrawn Commit Change" {
		t.Errorf("the fields: %s", got)
	}
	// without a version the table is the report's own, with the pages' empty row
	if n := checkEmptyRows(t, issuePath, b); n != 1 {
		t.Errorf("%d empty tables", n)
	}
	empty := export.ControlTable(nil)
	if want := empty[:strings.Index(empty, "<tbody>")]; !strings.Contains(b, want) {
		t.Errorf("the head of the empty table is not the report's:\n%s", between(b, `<table class="rp-control">`, "<tbody>"))
	}

	one := e.keepIssue(t, wDora, "0.1", store.IssueDraft)
	b = page()
	if got := issueOptions(b); got != `<option value="0.2 draft">0.2 draft</option><option value="1.0 final">1.0 final</option>` {
		t.Errorf("after 0.1: %s", got)
	}
	two := e.keepIssue(t, wDora, "1.0", store.IssueFinal)
	b = page()
	if got := issueOptions(b); got != `<option value="1.1 draft">1.1 draft</option><option value="1.1 final">1.1 final</option>` {
		t.Errorf("after 1.0: %s", got)
	}
	if want := export.ControlTable(controlRows([]db.ReportIssue{two, one})); !strings.Contains(b, want) || checkEmptyRows(t, issuePath, b) != 0 {
		t.Errorf("the document control:\n%s", between(b, "Document control", "</section>"))
	}

	for _, user := range []string{"alice", "bob"} {
		if rec := e.do(t, user, "GET", issuePath+query, nil, nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s's Issue page: %d", user, rec.Code)
		}
		if rec := e.pressIssue(t, user, "1.1 draft", issueNote, fdir); rec.Code != http.StatusForbidden {
			t.Errorf("%s's press: %d", user, rec.Code)
		}
	}
	if n := e.srv.exports.len(); n != 0 {
		t.Errorf("%d jobs of accounts that may not issue", n)
	}

	// what may not leave: the Export page with its alert, as the preview. A
	// press keeps the Issue page, with what was typed and ticked
	if _, err := e.srv.Store.CreateFinding("acme", "Draft one", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	for dirs, why := range map[string]string{"": "select at least one finding", "F-003-draft-one": "F-003 is draft"} {
		form := url.Values{"version": {"1.1 final"}, "change": {issueNote}}
		picked := ""
		if dirs != "" {
			form.Set("finding", dirs)
			picked = `<input type="hidden" name="finding" value="` + dirs + `">`
		}
		rec := e.do(t, "dora", "GET", issuePath+"?"+form.Encode(), nil, nil)
		if b := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(b, `<p class="error" role="alert" title="`+why+`">`) || !strings.Contains(b, "<h1>Export</h1>") {
			t.Errorf("the page with %q: %d", dirs, rec.Code)
		}
		rec = e.do(t, "dora", "POST", issuePath, form, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("the press with %q: %d", dirs, rec.Code)
		}
		pressKept(t, "the press with "+dirs, rec, why)
		wantAll(t, "the press with "+dirs, rec.Body.String(), picked, `<option value="1.1 final" selected>`)
	}
}

// pressKept wants rec, the answer to a press with issueNote, to be the Issue
// page with the error why and the line that was typed.
func pressKept(t *testing.T, what string, rec *httptest.ResponseRecorder, why string) {
	t.Helper()
	wantAll(t, what, rec.Body.String(), "<h1>Issue</h1>", `<div class="errslot"><p class="error" title="`+why+`">`+why+`</p></div>`,
		`<input name="change" value="`+issueNote+`" required`)
}

// Issue is pressed on the website: the job's slot shows it, and the slot's
// last poll brings the Issued panel with the version, so nobody reloads. The
// whole team downloads the very file that was kept.
func TestIssueFromTheWebsite(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	t.Cleanup(func() { e.openGate(t) })
	b := e.onExport(t, "dora")
	if panel, rows := issuedPanel(t, b); len(rows) != 0 || checkEmptyRows(t, "Issued", panel) != 1 || !strings.Contains(panel, `<h2>Issued</h2><span class="badge0">0</span>`) {
		t.Errorf("the panel without a version:\n%s", panel)
	}
	if strings.Index(b, `id="issued"`) > strings.Index(b, "<h2>History</h2>") {
		t.Error("the Issued panel is below History")
	}
	rec := e.pressIssue(t, "dora", "0.1 draft", "  "+issueNote+" ", fdir)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/export?finding="+fdir {
		t.Fatalf("the press: %d %q\n%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	e.pandocStarted(t)
	slot := e.jobSlot(t, "dora")
	poll := jobPoll(slot)
	if poll == "" || !strings.Contains(slot, ">running</span>") || !strings.Contains(slot, ">Report 0.1 draft</span>") {
		t.Fatalf("the slot after the press:\n%s", slot)
	}
	if b := e.do(t, "dora", "GET", poll, nil, nil).Body.String(); !strings.Contains(b, ">running</span>") || strings.Contains(b, `id="issued"`) {
		t.Errorf("the poll of a running job:\n%s", b)
	}
	e.openGate(t)
	var polled string
	waitUntil(t, "the polled slot to end", func() bool {
		polled = e.do(t, "dora", "GET", poll, nil, nil).Body.String()
		return !strings.Contains(polled, ">running</span>")
	})
	is := e.issuedOf(t, "acme")
	if len(is) != 1 || is[0].Note != issueNote || !strings.Contains(polled, ">ready</span>") {
		t.Fatalf("issued %+v, the slot:\n%s", is, polled)
	}
	want := panelRow(is[0], true)
	panel, rows := issuedPanel(t, polled)
	if !strings.Contains(panel, `id="issued" hx-swap-oob="true">`) || len(rows) != 1 || rows[0] != want {
		t.Errorf("the panel in the last poll:\n%s\nwant the row\n%s", panel, want)
	}
	// to alice dora's job is no job: the empty slot, and nothing beside it
	if b := e.do(t, "alice", "GET", poll, nil, nil).Body.String(); !strings.Contains(b, `id="export-job"`) || strings.Contains(b, `id="issued"`) {
		t.Errorf("another account's poll:\n%s", b)
	}
	panel, rows = issuedPanel(t, e.onExport(t, "dora"))
	if strings.Contains(panel, "hx-swap-oob") || len(rows) != 1 || rows[0] != want || !strings.Contains(panel, `<h2>Issued</h2><span class="badge">1</span>`) {
		t.Errorf("the panel on the page:\n%s", panel)
	}

	_, kept, err := e.srv.Store.IssueFile("acme", "0.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{"alice", "dora"} {
		rec := e.do(t, user, "GET", issuedPath+"0.1", nil, nil)
		if h := rec.Header(); rec.Code != 200 || rec.Body.String() != string(kept) || len(kept) == 0 || h.Get("Content-Type") != "application/pdf" ||
			h.Get("Content-Disposition") != `attachment; filename="acme-0.1-draft.pdf"` || h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s's download: %d, %d bytes of %d, %v", user, rec.Code, rec.Body.Len(), len(kept), h)
		}
	}
	if strings.Contains(e.log.Text(), "Marker4t8z") {
		t.Errorf("the line on what changed is in the log:\n%s", e.log.Text())
	}

	// a pentester's own job brings the panel too, without Remove
	e.pressPDF(t, "alice")
	waitUntil(t, "alice's PDF", func() bool { return strings.Contains(e.jobSlot(t, "alice"), ">ready</span>") })
	tok := strings.TrimPrefix(jobDownload(t, e.jobSlot(t, "alice")), "/e/acme/export/download/")
	if _, rows := issuedPanel(t, e.do(t, "alice", "GET", "/e/acme/export/job/"+tok, nil, nil).Body.String()); len(rows) != 1 || rows[0] != panelRow(is[0], false) {
		t.Errorf("the panel alice's job brings: %v", rows)
	}
}

// A page that is behind is refused and drawn again: the versions as they are
// now, the line on what changed and the findings as they were sent.
func TestIssueStalePage(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	t.Cleanup(func() { e.openGate(t) })
	const line = `Tom & "Jerry" <b>`
	refused := func(rec *httptest.ResponseRecorder, what string, code int, why, options, change string) {
		t.Helper()
		b := rec.Body.String()
		if rec.Code != code || !strings.Contains(b, `<div class="errslot"><p class="error" title="`+why+`">`+why+`</p></div>`) {
			t.Errorf("%s: %d, %s", what, rec.Code, between(b, `<div class="errslot">`, "</div>"))
		}
		if got := issueOptions(b); got != options {
			t.Errorf("%s: the versions %s", what, got)
		}
		if !strings.Contains(b, `<input name="change" value="`+change+`" required`) || !strings.Contains(b, `<input type="hidden" name="finding" value="`+fdir+`">`) {
			t.Errorf("%s: what was typed is gone:\n%s", what, between(b, "<main", "</main>"))
		}
	}
	const kept = "Tom &amp; &#34;Jerry&#34; &lt;b&gt;"
	const after01 = `<option value="0.2 draft" selected>0.2 draft</option><option value="1.0 final">1.0 final</option>`
	e.keepIssue(t, wDora, "0.1", store.IssueDraft)
	refused(e.pressIssue(t, "dora", "0.1 draft", line, fdir), "0.1 again", http.StatusConflict, "version 0.1 is issued already", after01, kept)
	refused(e.pressIssue(t, "dora", "0.3 draft", line, fdir), "0.3 after 0.1", http.StatusConflict, "invalid value: version 0.3 draft is not the next one", after01, kept)

	const badNote = "invalid value: the change must be one line of 1–200 characters"
	refused(e.pressIssue(t, "dora", "0.2 draft", " ", fdir), "an empty line", http.StatusBadRequest, badNote, after01, " ")
	long := strings.Repeat("x", 201)
	refused(e.pressIssue(t, "dora", "0.2 draft", long, fdir), "a long line", http.StatusBadRequest, badNote, after01, long)

	// one job an account, and the server's cap
	if rec := e.pressIssue(t, "dora", "0.2 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("the press: %d", rec.Code)
	}
	const final = `<option value="0.2 draft">0.2 draft</option><option value="1.0 final" selected>1.0 final</option>`
	refused(e.pressIssue(t, "dora", "1.0 final", line, fdir), "beside a job", http.StatusConflict, errJobMine.Error(), final, kept)
	e.addUser(t, config.User{Username: "dirk", Role: "director"})
	e.srv.exports.jobsMax = 1
	refused(e.pressIssue(t, "dirk", "1.0 final", line, fdir), "over the cap", http.StatusServiceUnavailable, errJobsFull.Error(), final, kept)
	if is := e.issuedOf(t, "acme"); len(is) != 1 {
		t.Errorf("issued %+v", is)
	}
}

// A director takes back the newest version: its row and its file go. Nobody
// takes back an older one, which later reports name.
func TestIssueRemove(t *testing.T) {
	e := setup(t)
	one := e.keepIssue(t, wDora, "0.1", store.IssueDraft)
	two := e.keepIssue(t, wDora, "0.2", store.IssueDraft)
	if _, rows := issuedPanel(t, e.onExport(t, "alice")); len(rows) != 2 || rows[0] != panelRow(two, false) || rows[1] != panelRow(one, false) {
		t.Errorf("a pentester's panel: %v", rows)
	}
	if _, rows := issuedPanel(t, e.onExport(t, "dora")); len(rows) != 2 || rows[0] != panelRow(two, true) || rows[1] != panelRow(one, false) {
		t.Errorf("a director's panel: %v", rows)
	}
	remove := func(user, v string) *httptest.ResponseRecorder {
		t.Helper()
		return e.do(t, user, "POST", issuedPath+v+"/remove", url.Values{"finding": {fdir}}, nil)
	}
	for _, user := range []string{"alice", "bob"} {
		if rec := remove(user, "0.2"); rec.Code != http.StatusForbidden {
			t.Errorf("%s removes: %d", user, rec.Code)
		}
	}
	const why = "only the newest version can be removed"
	if rec := remove("dora", "0.1"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `<p class="error" role="alert" title="`+why+`">`+why+`</p>`) {
		t.Errorf("an older version: %d", rec.Code)
	}
	for _, v := range []string{"0.3", "0.2.1", "x"} {
		if rec := remove("dora", v); rec.Code != http.StatusNotFound {
			t.Errorf("%s, which is no version: %d", v, rec.Code)
		}
	}
	if is := e.issuedOf(t, "acme"); len(is) != 2 {
		t.Fatalf("a refused removal removed: %+v", is)
	}
	if rec := remove("dora", "0.2"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/export#issued" {
		t.Fatalf("Remove: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if files, _ := os.ReadDir(filepath.Join(e.dir, ".yars", "issued", "acme")); len(files) != 1 || files[0].Name() != "0.1.pdf" {
		t.Errorf("the files after it: %v", files)
	}
	if _, rows := issuedPanel(t, e.onExport(t, "dora")); len(rows) != 1 || rows[0] != panelRow(one, true) {
		t.Errorf("the panel after it: %v", rows)
	}
	b := e.do(t, "dora", "GET", "/admin/activity?action=export", nil, nil).Body.String()
	if !strings.Contains(b, "export.issue.remove") || !strings.Contains(b, "0.2 draft") {
		t.Error("Activity's Export filter does not show the removal")
	}
}

// Remove takes the file out of the slot of whoever issued it too. Another
// version and another file wait on.
func TestIssueRemoveDropsTheWaitingFile(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	link := func(version string) string {
		t.Helper()
		if rec := e.pressIssue(t, "dora", version, issueNote, fdir); rec.Code != http.StatusSeeOther {
			t.Fatalf("Issue %s: %d", version, rec.Code)
		}
		return jobDownload(t, e.jobEnded(t, "dora"))
	}
	code := func(user, path string) int { return e.do(t, user, "GET", path, nil, nil).Code }
	one, two := link("0.1 draft"), link("0.2 draft")
	e.pressPDF(t, "alice")
	pdf := jobDownload(t, e.jobEnded(t, "alice"))
	if a, b, c := code("dora", one), code("dora", two), code("alice", pdf); a != 200 || b != 200 || c != 200 {
		t.Fatalf("before: %d %d %d", a, b, c)
	}
	if rec := e.do(t, "dora", "POST", issuedPath+"0.2/remove", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("Remove: %d", rec.Code)
	}
	if a, b, c := code("dora", one), code("dora", two), code("alice", pdf); a != 200 || b != http.StatusNotFound || c != 200 {
		t.Errorf("after: %d %d %d", a, b, c)
	}
	if strings.Contains(e.onExport(t, "dora"), two) {
		t.Error("the page still links the removed version's file")
	}
}

// A stored file that is not the issued one is not given out. The log says
// which; a version that is none is not found.
func TestIssuedFile(t *testing.T) {
	e := setup(t)
	e.keepIssue(t, wDora, "0.1", store.IssueDraft)
	get := func(v string) *httptest.ResponseRecorder {
		t.Helper()
		return e.do(t, "alice", "GET", issuedPath+v, nil, nil)
	}
	if rec := get("0.1"); rec.Code != 200 || rec.Body.String() != "%PDF-1.7 0.1" {
		t.Fatalf("the file: %d %q", rec.Code, rec.Body.String())
	}
	for _, v := range []string{"0.2", "0.1.pdf", "..%2F0.1", "x"} {
		if rec := get(v); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", v, rec.Code)
		}
	}
	if err := os.WriteFile(filepath.Join(e.dir, ".yars", "issued", "acme", "0.1.pdf"), []byte("%PDF-1.7 0.9"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := get("0.1"); rec.Code != http.StatusConflict || strings.TrimSpace(rec.Body.String()) != store.ErrIssueChanged.Error() || rec.Header().Get("Content-Disposition") != "" {
		t.Errorf("a changed file: %d %q", rec.Code, rec.Body.String())
	}
	if recs := e.log.With("an issued report is not the file that was issued"); len(recs) != 1 || recs[0].Str("eng") != "acme" || recs[0].Str("version") != "0.1" {
		t.Errorf("the log: %v", recs)
	}
}

// The versions of an engagement whose folder was deleted are as gone as its
// Export page, for a director too.
func TestIssuedFileOfADeletedEngagement(t *testing.T) {
	e := setup(t)
	e.keepIssue(t, wDora, "0.1", store.IssueDraft)
	if err := os.RemoveAll(filepath.Join(e.dir, "engagements", "acme")); err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{"alice", "dora"} {
		if rec := e.do(t, user, "GET", issuedPath+"0.1", nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s gets the file: %d", user, rec.Code)
		}
	}
}

// An archived engagement issues and removes nothing. Its versions stay to
// download, and the buttons keep their places.
func TestIssuedArchived(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	one := e.keepIssue(t, wDora, "0.1", store.IssueDraft)
	open := e.onExport(t, "dora")
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	b := e.onExport(t, "dora")
	const button = `<button class="btn secondary w128" formaction="` + issuePath + `" formmethod="get">Issue</button>`
	off := strings.Replace(button, ">Issue", " disabled>Issue", 1)
	const actions = `<div class="actions">`
	if was := between(open, actions, "</div>"); !strings.Contains(was, button) || between(b, actions, "</div>") != strings.Replace(was, button, off, 1) {
		t.Errorf("the title row:\n%s\nbefore it was archived:\n%s", between(b, actions, "</div>"), was)
	}
	if _, rows := issuedPanel(t, b); len(rows) != 1 || rows[0] != panelRow(one, false) {
		t.Errorf("the panel: %v", rows)
	}
	if rec := e.do(t, "alice", "GET", issuedPath+"0.1", nil, nil); rec.Code != 200 {
		t.Errorf("a download: %d", rec.Code)
	}
	for what, rec := range map[string]*httptest.ResponseRecorder{
		"the page": e.do(t, "dora", "GET", issuePath+"?finding="+fdir, nil, nil),
		"Remove":   e.do(t, "dora", "POST", issuedPath+"0.1/remove", url.Values{}, nil),
	} {
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `<p class="error" role="alert" title="`+store.ErrArchived.Error()+`">`) {
			t.Errorf("%s: %d", what, rec.Code)
		}
	}
	rec := e.pressIssue(t, "dora", "0.2 draft", issueNote, fdir)
	if rec.Code != http.StatusForbidden {
		t.Errorf("a press: %d", rec.Code)
	}
	pressKept(t, "a press", rec, store.ErrArchived.Error())
	if is := e.issuedOf(t, "acme"); len(is) != 1 || e.srv.exports.len() != 0 {
		t.Errorf("issued %+v, %d jobs", is, e.srv.exports.len())
	}
}

// Off the team each address answers as the Export page does, for a version
// that is there too.
func TestIssueOutsideTheTeam(t *testing.T) {
	e := setup(t)
	e.keepIssue(t, wDora, "0.1", store.IssueDraft)
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"})
	page := e.do(t, "pen2", "GET", "/e/acme/export", nil, nil)
	for what, rec := range map[string]*httptest.ResponseRecorder{
		"the page": e.do(t, "pen2", "GET", issuePath+"?finding="+fdir, nil, nil), "a press": e.pressIssue(t, "pen2", "0.2 draft", issueNote, fdir),
		"the file": e.do(t, "pen2", "GET", issuedPath+"0.1", nil, nil), "Remove": e.do(t, "pen2", "POST", issuedPath+"0.1/remove", url.Values{}, nil),
	} {
		if rec.Code != http.StatusNotFound || rec.Code != page.Code || rec.Body.String() != page.Body.String() {
			t.Errorf("%s: %d %q, the Export page %d", what, rec.Code, rec.Body.String(), page.Code)
		}
	}
	if is := e.issuedOf(t, "acme"); len(is) != 1 {
		t.Errorf("issued %+v", is)
	}
}

// In the simple workflow everyone issues and takes back.
func TestIssueSimple(t *testing.T) {
	e := setupSimple(t)
	e.toCompleteSimple(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir(), PandocPath: "pandoc"}
	for range exportJobsAtOnce { // no worker is free, so this pandoc never runs
		e.srv.jobSlots <- struct{}{}
	}
	if b := e.onExport(t, "ben"); !strings.Contains(b, `formaction="`+issuePath+`" formmethod="get">Issue</button>`) {
		t.Error("ben's Export page has no Issue")
	}
	if rec := e.do(t, "ben", "GET", issuePath+"?finding="+fdir, nil, nil); rec.Code != 200 {
		t.Errorf("ben's Issue page: %d", rec.Code)
	}
	if rec := e.pressIssue(t, "ben", "0.1 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Errorf("ben's press: %d", rec.Code)
	}
	if slot := e.jobSlot(t, "ben"); !strings.Contains(slot, ">queued</span>") || !strings.Contains(slot, ">Report 0.1 draft</span>") {
		t.Errorf("ben's slot:\n%s", slot)
	}
	e.keepIssue(t, wBen, "0.1", store.IssueDraft)
	if rec := e.do(t, "ben", "POST", issuedPath+"0.1/remove", url.Values{}, nil); rec.Code != http.StatusSeeOther || len(e.issuedOf(t, "acme")) != 0 {
		t.Errorf("ben's Remove: %d", rec.Code)
	}
}

// A Word version, in the simple workflow too.
func TestIssueSimpleWord(t *testing.T) {
	e := setupSimpleSerial(t)
	e.toCompleteSimple(t)
	e.exporters(t, fakePandoc)
	if rec := e.pressIssueAs(t, "ben", "docx", "0.1 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("ben's press: %d", rec.Code)
	}
	if slot := e.jobEnded(t, "ben"); !strings.Contains(slot, "acme-0.1-draft.docx") {
		t.Errorf("ben's slot:\n%s", slot)
	}
	if is := e.issuedOf(t, "acme"); len(is) != 1 || is[0].By != "ben" || is[0].Filename != "acme-0.1-draft.docx" {
		t.Errorf("issued %+v", is)
	}
}

// A version is a PDF or a Word file. A page from before the choice sends no
// format: a PDF. A refused press keeps the format that was chosen.
func TestIssueFormat(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	const word = `<option value="pdf">PDF</option><option value="docx" selected>Word</option>`
	for _, c := range []struct {
		what, format, change string
		dirs                 []string
		why, options         string
	}{
		{"an unknown format", "exe", issueNote, []string{fdir}, "unknown format", `<option value="pdf">PDF</option><option value="docx">Word</option>`},
		{"another case", "DOCX", issueNote, []string{fdir}, "unknown format", `<option value="pdf">PDF</option><option value="docx">Word</option>`},
		{"an empty line", "docx", " ", []string{fdir}, "invalid value: the change must be one line of 1–200 characters", word},
		{"no finding", "docx", issueNote, nil, "select at least one finding", word},
	} {
		rec := e.pressIssueAs(t, "dora", c.format, "1.0 final", c.change, c.dirs...)
		b := rec.Body.String()
		if rec.Code != http.StatusBadRequest || formatOptions(b) != c.options {
			t.Errorf("%s: %d, the formats %s", c.what, rec.Code, formatOptions(b))
		}
		wantAll(t, c.what, b, `<div class="errslot"><p class="error" title="`+c.why+`">`+c.why+`</p></div>`,
			`<option value="1.0 final" selected>`, `<input name="change" value="`+c.change+`" required`)
	}
	if n := e.srv.exports.len(); n != 0 {
		t.Fatalf("%d jobs of refused presses", n)
	}
	if rec := e.pressIssue(t, "dora", "0.1 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("a press without a format: %d", rec.Code)
	}
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, "acme-0.1-draft.pdf") {
		t.Errorf("without a format:\n%s", slot)
	}
}

// A Word version is made, kept, recorded and given out as a PDF is.
func TestIssueWord(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	// the gated pandoc, which writes down what it was asked for
	e.exporters(t, strings.Replace(gatedPandoc, `out=""`, `printf '%s\n' "$@" > "$(dirname "$0")/args"; out=""`, 1))
	t.Cleanup(func() { e.openGate(t) })
	if rec := e.pressIssueAs(t, "dora", "docx", "0.1 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("the press: %d\n%s", rec.Code, rec.Body.String())
	}
	e.pandocStarted(t)
	if slot := e.jobSlot(t, "dora"); !strings.Contains(slot, ">Report 0.1 draft · Word</span>") {
		t.Errorf("the slot while it is made:\n%s", slot)
	}
	e.openGate(t)
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, ">ready</span>") || !strings.Contains(slot, "acme-0.1-draft.docx") {
		t.Fatalf("the slot:\n%s", slot)
	}
	if args, err := os.ReadFile(filepath.Join(e.pandocDir(), "args")); err != nil || !strings.Contains(string(args), "\n-t\ndocx\n") {
		t.Errorf("pandoc was asked for %q %v", args, err)
	}
	row, kept, err := e.srv.Store.IssueFile("acme", "0.1")
	if err != nil || row.Filename != "acme-0.1-draft.docx" || !strings.Contains(string(kept), "Penetration test report · version 0.1 draft<") {
		t.Fatalf("the row %+v, %d bytes, %v", row, len(kept), err)
	}
	if h, _ := e.srv.Store.DB().Exports("acme", 10); len(h) != 1 || h[0].Destination != "download:issue 0.1 draft docx" || !h[0].OK {
		t.Errorf("history %+v", h)
	}
	rec := e.do(t, "alice", "GET", issuedPath+"0.1", nil, nil)
	if h := rec.Header(); rec.Code != 200 || rec.Body.String() != string(kept) || h.Get("Content-Disposition") != `attachment; filename="acme-0.1-draft.docx"` ||
		h.Get("Content-Type") != "application/vnd.openxmlformats-officedocument.wordprocessingml.document" {
		t.Errorf("the download: %d, %d bytes of %d, %v", rec.Code, rec.Body.Len(), len(kept), h)
	}
	two := e.keepIssue(t, wDora, "0.2", store.IssueDraft)
	panel, rows := issuedPanel(t, e.onExport(t, "dora"))
	if len(rows) != 2 || rows[0] != panelRow(two, true) || rows[1] != panelRow(row, false) || !strings.Contains(rows[1], "<td>Word</td>") {
		t.Errorf("the panel:\n%s", panel)
	}
	if heads, cells := strings.Count(panel, "<th "), strings.Count(rows[1], "<td"); heads+1 != cells { // Change has no width of its own
		t.Errorf("%d heads, %d cells", heads+1, cells)
	}
	// a row of another kind, from an uploaded backup, is no file
	if _, err := e.srv.Store.DB().Exec("UPDATE report_issues SET filename = '../x.docx' WHERE version = '0.2'"); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "alice", "GET", issuedPath+"0.2", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("a row that leads elsewhere: %d", rec.Code)
	}
}

// A Word version waits for no PDF worker, as every Word report.
func TestIssueWordWaitsForNoPDF(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.addUser(t, config.User{Username: "dirk", Role: "director"})
	for range exportJobsAtOnce { // every PDF worker is taken
		e.srv.jobSlots <- struct{}{}
	}
	if rec := e.pressIssueAs(t, "dirk", "pdf", "0.1 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("dirk's press: %d", rec.Code)
	}
	if rec := e.pressIssueAs(t, "dora", "docx", "0.1 draft", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("dora's press: %d", rec.Code)
	}
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, ">ready</span>") {
		t.Errorf("the Word version:\n%s", slot)
	}
	if slot := e.jobSlot(t, "dirk"); !strings.Contains(slot, ">queued</span>") || !strings.Contains(slot, ">Report 0.1 draft</span>") {
		t.Errorf("the PDF:\n%s", slot)
	}
}

// Without pandoc there is no report to issue: the button keeps its place,
// disabled, and a press is refused.
func TestIssueWithoutPandoc(t *testing.T) {
	e := setup(t)
	e.toComplete(t)
	for what, x := range map[string]*export.Runner{"no pandoc": {Dir: t.TempDir()}, "no exporting": nil} {
		e.srv.Export = x
		if b := e.onExport(t, "dora"); !strings.Contains(b, `formaction="`+issuePath+`" formmethod="get" disabled>Issue</button>`) {
			t.Errorf("%s: Issue can be pressed", what)
		}
		rec := e.do(t, "dora", "GET", issuePath+"?finding="+fdir, nil, nil)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `<p class="error" role="alert" title="`+noPandoc+`">`) {
			t.Errorf("%s: the page: %d", what, rec.Code)
		}
		if rec = e.pressIssue(t, "dora", "0.1 draft", issueNote, fdir); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: a press: %d", what, rec.Code)
		}
		pressKept(t, what, rec, noPandoc)
	}
	if n := e.srv.exports.len(); n != 0 {
		t.Errorf("%d jobs", n)
	}
}

// The versions and the line on what changed reach the report as the page
// sent them (the line cleaned), and a final one is named so.
func TestIssueFinalFromTheWebsite(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	if _, err := e.issue(context.Background(), "acme", "0.1", store.IssueDraft, fdir); err != nil {
		t.Fatal(err)
	}
	if rec := e.pressIssue(t, "dora", "1.0 final", "Final <b>report</b>", fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("the press: %d", rec.Code)
	}
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, "acme-1.0.pdf") {
		t.Fatalf("the slot:\n%s", slot)
	}
	b := e.do(t, "alice", "GET", issuedPath+"1.0", nil, nil).Body.String()
	if !strings.Contains(b, "Penetration test report · version 1.0<") || !strings.Contains(b, "<td>Final &lt;b&gt;report&lt;/b&gt;</td>") {
		t.Errorf("the file:\n%s", between(b, `id="rp-control"`, "</table>"))
	}
	panel, rows := issuedPanel(t, e.onExport(t, "dora"))
	if len(rows) != 2 || !strings.Contains(rows[0], `<span class="tag status-complete">final</span>`) || !strings.Contains(rows[0], `<td title="Final &lt;b&gt;report&lt;/b&gt;"><span class="chg">Final &lt;b&gt;report&lt;/b&gt;</span></td>`) {
		t.Errorf("the panel:\n%s", panel)
	}

	// a final one is a Word file too
	if rec := e.pressIssueAs(t, "dora", "docx", "1.1 final", issueNote, fdir); rec.Code != http.StatusSeeOther {
		t.Fatalf("the Word press: %d", rec.Code)
	}
	if slot := e.jobEnded(t, "dora"); !strings.Contains(slot, "acme-1.1.docx") {
		t.Errorf("the slot of the Word version:\n%s", slot)
	}
	rec := e.do(t, "alice", "GET", issuedPath+"1.1", nil, nil)
	if h := rec.Header(); rec.Code != 200 || h.Get("Content-Disposition") != `attachment; filename="acme-1.1.docx"` || h.Get("Content-Type") != export.ContentTypeOf("a.docx") {
		t.Errorf("the Word download: %d, %v", rec.Code, h)
	}
}
