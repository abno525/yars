package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/wstg"
)

const (
	coveragePath = "/e/acme/coverage"
	covInfo      = coveragePath + "/INFO"
	covInpv      = coveragePath + "/INPV"
)

// covRows is what acme's file says of the chapter with that key.
func (e *env) covRows(t *testing.T, key string) []store.CoverageRow {
	t.Helper()
	c, err := e.srv.Store.Coverage("acme")
	if err != nil {
		t.Fatal(err)
	}
	return c.Chapter(key)
}

// setCoverage saves the rows of a chapter over whatever is there.
func (e *env) setCoverage(t *testing.T, key string, rows ...store.CoverageRow) {
	t.Helper()
	if err := e.srv.Store.UpdateCoverage("acme", key, rows, "", wDora); err != nil {
		t.Fatal(err)
	}
}

// writeCoverage writes the file as somebody on the server could.
func (e *env) writeCoverage(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(e.dir, "engagements", "acme", "report", "coverage.yaml")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// covForm is a chapter's form over base: test, state, findings, note, test, …
func covForm(base string, cells ...string) url.Values {
	f := url.Values{"base": {base}}
	for i := 0; i+3 < len(cells); i += 4 {
		f.Set("state_"+cells[i], cells[i+1])
		f.Set("findings_"+cells[i], cells[i+2])
		f.Set("note_"+cells[i], cells[i+3])
	}
	return f
}

// covRow is the table row of a test in a panel or an editor, after its ID.
func covRow(b, id string) string {
	cell := `<td class="mono">` + id + `</td>`
	return strings.TrimPrefix(between(b, cell, "</tr>"), cell)
}

func TestCoverageTab(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", coveragePath, nil, nil).Body.String()
	noInline(t, "the tab", b)
	tabs := tabsOf(t, b)
	wantAll(t, "the tabs", tabs, `<a aria-keyshortcuts="V" class="etab on" href="`+coveragePath+`" aria-current="page">Coverage</a>`)
	if i := strings.Index(tabs, coveragePath); i < strings.Index(tabs, reportPath) || i > strings.Index(tabs, "/e/acme/settings") {
		t.Errorf("Coverage is not between Report and Settings:\n%s", tabs)
	}
	if n := strings.Count(b, ">"+html.EscapeString(wstg.Credit)+"<"); n != 1 {
		t.Errorf("the guide is credited %d times", n)
	}
	// every chapter in the guide's order, with every test
	last := -1
	for _, c := range wstg.Chapters() {
		i := strings.Index(b, `id="coverage-`+c.Key+`"`)
		if i <= last {
			t.Fatalf("%s is not in its place", c.Key)
		}
		last = i
		p := between(b, `id="coverage-`+c.Key+`"`, "</section>")
		wantAll(t, c.Key, p, "<h2>"+html.EscapeString(c.Name)+"</h2>", ">0 of "+strconv.Itoa(len(c.Tests))+"</span>",
			`aria-keyshortcuts="E" data-kskip hx-get="`+coveragePath+"/"+c.Key+`/edit"`, `<span class="pstate error" title=""></span>`)
		for _, x := range c.Tests {
			if r := covRow(p, x.ID); !strings.Contains(r, "<td>"+html.EscapeString(x.Name)+"</td><td>—</td><td class=\"mono\">—</td>") {
				t.Errorf("%s: %q", x.ID, r)
			}
		}
	}
}

func TestCoveragePanelAndEditor(t *testing.T) {
	e := setup(t)
	ed := e.do(t, "alice", "GET", covInfo+"/edit", nil, nil).Body.String()
	noInline(t, "the editor", ed)
	wantAll(t, "the editor", ed, `class="panel editing" id="coverage-INFO"`, `<select name="state_WSTG-INFO-01" aria-label="State" data-draft>`,
		`<option value="" selected>—</option><option value="tested">Tested</option><option value="not-tested">Not tested</option><option value="not-applicable">Not applicable</option>`,
		`name="findings_WSTG-INFO-01" value=""`, `name="note_WSTG-INFO-01" value=""`)
	for _, no := range []string{"data-dirty", "data-unsaved", "Add row", "Remove", "WSTG-INPV"} {
		if strings.Contains(ed, no) {
			t.Errorf("the editor has %s:\n%s", no, ed)
		}
	}
	base := editorBase(t, ed)
	// a save of nothing is no commit
	head := e.lastCommit(t)
	e.postTargets(t, "alice", covInfo, editorForm(ed), http.StatusOK)
	if got := e.lastCommit(t); got != head {
		t.Errorf("an empty chapter made the commit %q", got)
	}

	b := e.postTargets(t, "alice", covInfo, covForm(base, "WSTG-INFO-01", "tested", " F-001,F-009  F-001 ", " search <b> ", "WSTG-INFO-02", "not-applicable", "", ""), http.StatusOK)
	noInline(t, "the panel", b)
	wantAll(t, "the saved panel", b, `class="panel" id="coverage-INFO"`, ">2 of 10</span>")
	// a finding that exists is a link, another is text
	if r := covRow(b, "WSTG-INFO-01"); !strings.Contains(r, `<td>Tested</td><td class="mono"><a href="`+fshort+`">F-001</a>, F-009</td><td class="clip" title="search &lt;b&gt;">search &lt;b&gt;</td>`) {
		t.Errorf("the row:\n%s", r)
	}
	if r := covRow(b, "WSTG-INFO-02"); !strings.Contains(r, "<td>Not applicable</td>") {
		t.Errorf("the row:\n%s", r)
	}
	if got := e.lastCommit(t); got != "alice|report: edit coverage of INFO" {
		t.Errorf("commit %q", got)
	}
	want := []store.CoverageRow{{Test: "WSTG-INFO-01", State: "tested", Note: "search <b>", Findings: []string{"F-001", "F-009"}}, {Test: "WSTG-INFO-02", State: "not-applicable"}}
	if got := e.covRows(t, "INFO"); !slices.EqualFunc(got, want, store.CoverageRow.Equal) {
		t.Errorf("stored %+v", got)
	}
	// the editor opens with them and saves them as they are
	ed = e.do(t, "bob", "GET", covInfo+"/edit", nil, nil).Body.String()
	wantAll(t, "the editor of a set chapter", covRow(ed, "WSTG-INFO-01"), `<option value="tested" selected>`, `value="F-001, F-009"`, `value="search &lt;b&gt;"`)
	e.postTargets(t, "bob", covInfo, editorForm(ed), http.StatusOK)
	if got := e.lastCommit(t); got != "alice|report: edit coverage of INFO" {
		t.Errorf("nothing changed, and there is the commit %q", got)
	}

	// another chapter has a base of its own
	e.postTargets(t, "bob", covInpv, covForm(store.CoverageHash(nil), "WSTG-INPV-13", "not-tested", "", "no time"), http.StatusOK)
	if got := e.covRows(t, "INFO"); !slices.EqualFunc(got, want, store.CoverageRow.Equal) || len(e.covRows(t, "INPV")) != 1 {
		t.Errorf("the other chapter: %+v", got)
	}
	// and all of it goes again
	e.postTargets(t, "bob", covInfo, covForm(store.CoverageHash(want)), http.StatusOK)
	if got := e.covRows(t, "INFO"); len(got) != 0 {
		t.Errorf("stored %+v", got)
	}
	styleSheet(t).want(t, ".atable.aedit.coverage td:nth-child(4) input", "font: 500 13px var(--mono)")
}

// A refused save (400, 409) brings the typed rows back unsaved. A refused row
// keeps the base it was typed over; after a conflict the second Save writes.
func TestCoverageRefused(t *testing.T) {
	e := setup(t)
	first := store.CoverageHash(nil)
	e.setCoverage(t, "INFO", store.CoverageRow{Test: "WSTG-INFO-03", State: "tested"})
	head := e.lastCommit(t)
	unsaved := func(b string) {
		t.Helper()
		if tag := guardedForm(t, b, covInfo); !strings.Contains(tag, "data-unsaved") {
			t.Errorf("the form is not unsaved: %s", tag)
		}
		if r := covRow(b, "WSTG-INFO-01"); strings.Count(r, "data-dirty") != 3 {
			t.Errorf("a field is not marked unsaved:\n%s", r)
		}
	}
	for _, c := range []struct{ state, findings, note, msg, shown string }{
		{"", "", "a note alone", "WSTG-INFO-01: a state is required", `value="a note alone"`},
		{"tested", "F-001 none", "", `WSTG-INFO-01: "none" is no finding ID, such as F-001`, `value="F-001, none"`},
		{"done", "", "", "WSTG-INFO-01: the state is tested, not-tested or not-applicable", ""},
		{"tested", "", strings.Repeat("n", 501), "WSTG-INFO-01: the note is one line, at most 500 characters", ""},
	} {
		b := e.postTargets(t, "alice", covInfo, covForm(first, "WSTG-INFO-01", c.state, c.findings, c.note), http.StatusBadRequest)
		unsaved(b)
		wantAll(t, c.msg, html.UnescapeString(b), ">"+c.msg+"</span>", c.shown)
		if valueOf(b, "base") != first {
			t.Error("a refused row took the base of now: its next save would write over the newer rows")
		}
	}
	var b string
	for _, base := range []string{first, "none"} {
		b = e.postTargets(t, "alice", covInfo, covForm(base, "WSTG-INFO-01", "tested", "F-001", "typed"), http.StatusConflict)
		unsaved(b)
		wantAll(t, "a conflict", b, ">The chapter changed since you read it</span>", `value="typed"`, `value="F-001"`)
	}
	if got := e.lastCommit(t); got != head {
		t.Errorf("a refused save made the commit %q", got)
	}
	e.postTargets(t, "alice", covInfo, covForm(valueOf(b, "base"), "WSTG-INFO-01", "tested", "F-001", "typed"), http.StatusOK)
	if got := e.covRows(t, "INFO"); len(got) != 1 || got[0].Note != "typed" {
		t.Errorf("the second save stored %+v", got)
	}
}

// A draft is drawn from the posted fields, over the posted base, and nothing is
// saved.
func TestCoverageDraw(t *testing.T) {
	e := setup(t)
	e.setCoverage(t, "INFO", store.CoverageRow{Test: "WSTG-INFO-03", State: "tested"})
	head := e.lastCommit(t)
	page := e.do(t, "alice", "GET", covInfo+"/edit", nil, nil).Body.String()
	if tag := guardedForm(t, page, covInfo); !strings.Contains(tag, `data-draft-via="`+covInfo+`"`) {
		t.Errorf("no place to draw a draft: %s", tag)
	}
	draft := draftOf(t, page, covInfo)
	if draft.Get("state_WSTG-INFO-03") != "tested" {
		t.Fatalf("a draft keeps no state: %v", draft)
	}
	draft.Set("op", "draw")
	if b := e.postTargets(t, "alice", covInfo, draft, http.StatusOK); strings.Contains(b, "data-unsaved") {
		t.Error("what is saved counts as a change")
	}
	draft.Set("base", "older")
	draft.Set("state_WSTG-INFO-01", "not-tested")
	draft.Set("findings_WSTG-INFO-01", "F-001,")
	b := e.postTargets(t, "alice", covInfo, draft, http.StatusOK)
	wantAll(t, "a draft", b, "data-guard data-unsaved>", `name="base" value="older"`, ">2 of 10</span>")
	wantAll(t, "the drawn row", covRow(b, "WSTG-INFO-01"), `<option value="not-tested" selected>`, `value="F-001"`)
	if got := e.lastCommit(t); got != head {
		t.Errorf("drawing made the commit %q", got)
	}
}

// A finding leads where its page leads: a merged one's to the other finding, a
// moved one's to its new place, for who can open that.
func TestCoverageFindingLinks(t *testing.T) {
	e := setup(t)
	other, err := e.srv.Store.CreateFinding("acme", "Missing HSTS", e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	e.setCoverage(t, "INFO", store.CoverageRow{Test: "WSTG-INFO-01", State: "tested", Findings: []string{"F-002"}})
	if err := e.srv.Store.Merge("acme", other.Dir, fdir, wDora); err != nil {
		t.Fatal(err)
	}
	link := func(user string) string {
		t.Helper()
		return between(covRow(e.do(t, user, "GET", covInfo, nil, nil).Body.String(), "WSTG-INFO-01"), `<td class="mono">`, "</td>")
	}
	if l := link("alice"); l != `<td class="mono"><a href="/e/acme/f/002">F-002</a>` {
		t.Errorf("a merged finding: %q", l)
	}
	if rec := e.do(t, "alice", "GET", "/e/acme/f/002", nil, nil); rec.Header().Get("Location") != fshort {
		t.Errorf("its page leads to %q", rec.Header().Get("Location"))
	}
	e.setCoverage(t, "INFO", store.CoverageRow{Test: "WSTG-INFO-01", State: "tested", Findings: []string{"F-1"}})
	if l := link("alice"); l != `<td class="mono"><a href="`+fshort+`">F-1</a>` {
		t.Errorf("an ID with other zeros: %q", l)
	}
	e.setCoverage(t, "INFO", store.CoverageRow{Test: "WSTG-INFO-01", State: "tested", Findings: []string{"F-001"}})
	e.newEng(t, "beta", "alice")
	if _, err := e.srv.Store.MoveFinding("acme", fdir, "beta", false, wDora); err != nil {
		t.Fatal(err)
	}
	if l := link("alice"); l != `<td class="mono"><a href="/e/beta/f/001">F-001</a>` {
		t.Errorf("a moved finding: %q", l)
	}
	if l := link("bob"); l != `<td class="mono">F-001` {
		t.Errorf("a moved finding for who cannot open it: %q", l)
	}
	if got := e.covRows(t, "INFO"); !slices.Equal(got[0].Findings, []string{"F-001"}) {
		t.Errorf("the file was rewritten: %+v", got)
	}
}

func TestCoverageArchived(t *testing.T) {
	e := setup(t)
	e.setCoverage(t, "INFO", store.CoverageRow{Test: "WSTG-INFO-01", State: "tested"})
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "alice", "GET", coveragePath, nil, nil).Body.String()
	if strings.Contains(b, "/edit\"") {
		t.Error("an archived engagement offers Edit")
	}
	wantAll(t, "archived", between(b, `id="coverage-INFO"`, "</section>"), "<td>Tested</td>", `<span class="slot w96 lockslot">`)
	if rec := e.do(t, "alice", "GET", covInfo+"/edit", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("edit: %d", rec.Code)
	}
	for _, op := range []string{"", "draw"} {
		f := covForm("", "WSTG-INFO-01", "not-tested", "", "")
		f.Set("op", op)
		e.postTargets(t, "alice", covInfo, f, http.StatusForbidden)
	}
}

func TestCoverageNotFound(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"}) // on no team
	form := covForm("", "WSTG-INFO-01", "tested", "", "")
	for _, c := range [][3]string{
		{"dora", "GET", "/e/nope/coverage"}, {"dora", "GET", coveragePath + "/NOPE"}, {"dora", "GET", coveragePath + "/NOPE/edit"}, {"dora", "POST", coveragePath + "/NOPE"},
		{"dora", "GET", "/e/nope/coverage/INFO"}, {"dora", "POST", "/e/nope/coverage/INFO"},
		{"pen2", "GET", coveragePath}, {"pen2", "GET", covInfo}, {"pen2", "GET", covInfo + "/edit"}, {"pen2", "POST", covInfo},
	} {
		if rec := e.do(t, c[0], c[1], c[2], form, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %s %s: %d", c[0], c[1], c[2], rec.Code)
		}
	}
	if got := e.covRows(t, "INFO"); len(got) != 0 {
		t.Errorf("stored %+v", got)
	}
}

// A file that does not load leaves the tab standing with Edit off, and nothing
// writes over it. The log never quotes it.
func TestCoverageBrokenFile(t *testing.T) {
	const words, file = "report/coverage.yaml does not load", "tests: marker7q\n"
	e := setup(t)
	p := e.writeCoverage(t, file)
	rec := e.do(t, "alice", "GET", coveragePath, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("the tab: %d", rec.Code)
	}
	for _, b := range []string{between(rec.Body.String(), `id="coverage-INFO"`, "</section>"), e.do(t, "alice", "GET", covInfo, nil, nil).Body.String()} {
		wantAll(t, "the panel", b, `<span class="pstate error" title="`+words+`">`+words+`</span>`, `<button type="button" class="btn ghost sm w96" disabled>Edit</button>`, "WSTG-INFO-01")
	}
	if rec := e.do(t, "alice", "GET", covInfo+"/edit", nil, nil); rec.Code != http.StatusUnprocessableEntity || strings.TrimSpace(rec.Body.String()) != words+"; change it on the server" {
		t.Errorf("edit: %d %s", rec.Code, rec.Body.String())
	}
	for _, op := range []string{"", "draw"} {
		f := covForm(store.CoverageHash(nil), "WSTG-INFO-01", "tested", "", "")
		f.Set("op", op)
		if b := e.postTargets(t, "alice", covInfo, f, http.StatusUnprocessableEntity); strings.TrimSpace(b) != words+"; change it on the server" {
			t.Errorf("op %q: %s", op, b)
		}
	}
	if recs := e.log.With("coverage: the file is not read"); len(recs) == 0 || recs[0].Str("eng") != "acme" || !strings.Contains(recs[0].Str("err"), words) {
		t.Errorf("no log line:\n%s", e.log.Text())
	}
	if strings.Contains(e.log.Text(), "marker7q") {
		t.Errorf("the log quotes the file:\n%s", e.log.Text())
	}
	if body, _ := os.ReadFile(p); string(body) != file {
		t.Errorf("the file was written over: %q", body)
	}
}

// Rows of another release are not shown, and a save keeps them.
func TestCoverageOtherReleaseOnTheTab(t *testing.T) {
	e := setup(t)
	p := e.writeCoverage(t, "wstg: \"9.0\"\ntests:\n  - test: WSTG-INFO-77\n    state: tested\n")
	b := e.do(t, "alice", "GET", covInfo, nil, nil).Body.String()
	if strings.Contains(b, "WSTG-INFO-77") || !strings.Contains(b, ">0 of 10</span>") {
		t.Errorf("the panel:\n%s", b)
	}
	e.postTargets(t, "alice", covInfo, covForm(editorBase(t, e.do(t, "alice", "GET", covInfo+"/edit", nil, nil).Body.String()), "WSTG-INFO-01", "tested", "", ""), http.StatusOK)
	if body, _ := os.ReadFile(p); !strings.Contains(string(body), "WSTG-INFO-77") || !strings.Contains(string(body), "WSTG-INFO-01") {
		t.Errorf("the file:\n%s", body)
	}
}

func TestSimpleCoverage(t *testing.T) {
	e := setupSimple(t)
	if b := e.do(t, "ben", "GET", coveragePath, nil, nil).Body.String(); !strings.Contains(tabsOf(t, b), ">Coverage</a>") {
		t.Errorf("no tab:\n%s", b)
	}
	e.postTargets(t, "ben", covInfo, covForm(store.CoverageHash(nil), "WSTG-INFO-01", "tested", "", ""), http.StatusOK)
	if got := e.lastCommit(t); got != "ben|report: edit coverage of INFO" {
		t.Errorf("commit %q", got)
	}
}

// The file is in git: without a database the tab is there, unlike the board.
func TestCoverageTabNoDB(t *testing.T) {
	e := setup(t)
	s := &Server{Store: store.New(e.srv.Store.Repo(), config.Default(), nil), Index: e.srv.Index}
	p := &page{Eng: store.Engagement{ID: "acme"}}
	if err := s.tabsFor(p, "coverage"); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, l := range p.ETab.Items {
		keys = append(keys, l.Key)
	}
	if !slices.Equal(keys, []string{"findings", "overview", "report", "coverage", "settings"}) {
		t.Errorf("the tabs: %v", keys)
	}
	r := httptest.NewRequest("GET", covInfo, nil)
	r.SetPathValue("eng", "acme")
	r.SetPathValue("chapter", "INFO")
	if v, ok := s.coverageRef(httptest.NewRecorder(), r); !ok || len(v.Rows) != 10 {
		t.Errorf("the panel: %v %+v", ok, v)
	}
}
