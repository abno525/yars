package web

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// wrote gives a section of a finding its text.
func (e *env) wrote(t *testing.T, eng, dir, section, text string) {
	t.Helper()
	if err := e.srv.Store.UpdateSection(eng, dir, section, text, "", wDora); err != nil {
		t.Fatal(err)
	}
}

// finds makes a finding whose Impact is text.
func (e *env) finds(t *testing.T, eng, title, text string) string {
	t.Helper()
	ref, err := e.srv.Store.CreateFinding(eng, title, e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	e.wrote(t, eng, ref.Dir, "Impact", text)
	return ref.Dir
}

// searched is the Search page as user gets it.
func (e *env) searched(t *testing.T, user, query string) string {
	t.Helper()
	rec := e.do(t, user, "GET", "/search"+query, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("/search%s: %d", query, rec.Code)
	}
	return rec.Body.String()
}

var (
	searchLinkRe   = regexp.MustCompile(`<td class="title(?: typed)?"><a href="([^"]*)"`)
	searchFilterRe = regexp.MustCompile(`id="flt-([a-z-]+)" aria-keyshortcuts="(\d)" href="([^"]*)" hx-get="([^"]*)" hx-target="#search" hx-swap="outerHTML" hx-push-url="true" title="([^"]*)">([^<]*)</a>`)
)

// linksOf are the addresses the rows of b link to, in order.
func linksOf(b string) []string {
	var out []string
	for _, m := range searchLinkRe.FindAllStringSubmatch(b, -1) {
		out = append(out, m[1])
	}
	return out
}

// searchFilters lists the page's status filters as "key digit label".
func searchFilters(b string) string {
	var out []string
	for _, m := range searchFilterRe.FindAllStringSubmatch(between(b, `aria-label="Status"`, "</nav>"), -1) {
		out = append(out, m[1]+" "+m[2]+" "+m[6])
	}
	return strings.Join(out, ",")
}

// The Search page: the engagement select, the status filter, the box and the
// table are there with nothing typed, without a match and with one.
func TestSearchPage(t *testing.T) {
	e := setup(t)
	e.wrote(t, "acme", fdir, "Impact", "A login without zqword, every row can be read.")
	const none = "all 1 All · 0,draft 2 Draft · 0,verification 3 Verification · 0,signed-off 4 Signed off · 0,complete 5 Complete · 0,reported 6 Reported · 0,withdrawn 7 Withdrawn · 0"
	for _, q := range []string{"", "?q=zzz", "?q=zqword"} {
		b := e.searched(t, "alice", q)
		if n := strings.Count(b, `id="sq"`); n != 1 {
			t.Errorf("%q: id=sq %d times", q, n)
		}
		wantAll(t, "/search"+q, b, `<h1>Search</h1>`, `<select id="seng" name="eng"`, `maxlength="200"`,
			`<table class="table stable searcht" data-arrows>`,
			`<th class="c-title">Title</th><th class="c-sev">Severity</th><th class="c-tag">Status</th><th class="c-eng">Engagement · ID</th><th class="c-start">Start</th><th>Match</th>`)
		checkEmptyRows(t, "/search"+q, b)
		rows := between(b, "<tbody>", "</tbody>")
		if q == "?q=zqword" {
			continue
		}
		if strings.Count(rows, "<tr") != 1 || !strings.Contains(rows, `<tr class="emptyrow"><td colspan="6">—</td></tr>`) {
			t.Errorf("%q: rows:\n%s", q, rows)
		}
		if got := searchFilters(b); got != none {
			t.Errorf("%q: filters %s", q, got)
		}
	}
	b := e.searched(t, "alice", "?q=zqword")
	rows := between(b, "<tbody>", "</tbody>")
	if got := linksOf(rows); len(got) != 1 || got[0] != fshort+"#s-impact" {
		t.Fatalf("links %q:\n%s", got, rows)
	}
	wantAll(t, "the row", rows, `title="SQL injection" data-nav id="row-acme-F-001">SQL injection</a>`,
		`<span class="tag status-draft">draft</span>`, `<span class="engid">acme</span> · <span class="fid">F-001</span>`,
		`<td class="mono">—</td>`, // no start date
		`<span class="mwhere">Impact</span><span class="mtext">A login without <mark>zqword</mark>, every row can be read.</span>`,
		`title="Impact · A login without zqword, every row can be read."`)
	if got := searchFilters(b); !strings.HasPrefix(got, "all 1 All · 1,draft 2 Draft · 1,verification 3 Verification · 0,") {
		t.Errorf("filters %s", got)
	}
	if !strings.Contains(between(b, `id="sq"`, ">"), `value="zqword"`) {
		t.Errorf("the box does not show the search: %s", between(b, `id="sq"`, ">"))
	}
}

// A row opens the finding where the word stands.
func TestSearchLinks(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	if err := st.UpdateDetails("acme", fdir, map[string]string{"Location": "POST /zqdetail"}, "", wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateAssets("acme", fdir, []finding.Asset{{Host: "app.example", Note: "behind zqnote"}}, "", wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCVSS("acme", fdir, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", map[string]string{"AC": "a zqreason"}, "", wAlice); err != nil {
		t.Fatal(err)
	}
	e.wrote(t, "acme", fdir, "Attack path", "From the zqpath on.")
	for _, c := range []struct{ word, url, where string }{
		{"zqdetail", fshort + "#details", "Details"},
		{"zqnote", fshort + "#assets", "Assets"},
		{"zqreason", fshort + "#cvss", "CVSS"},
		{"zqpath", fshort + "#s-attack-path", "Attack path"},
		{"injection", fshort, "Title"},
	} {
		rows := between(e.searched(t, "alice", "?q="+c.word), "<tbody>", "</tbody>")
		if got := linksOf(rows); len(got) != 1 || got[0] != c.url {
			t.Errorf("%s: links %q, want %s", c.word, got, c.url)
		}
		wantAll(t, c.word, rows, `<span class="mwhere">`+c.where+`</span>`, "<mark>"+c.word+"</mark>")
	}
}

// The status filter counts the hits of every state; All leaves the withdrawn
// ones out. Each address holds what the other controls are set to.
func TestSearchFilters(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.wrote(t, "acme", fdir, "Impact", "zqword")
	draft, sent, gone := e.finds(t, "acme", "Draft", "zqword"), e.finds(t, "acme", "Sent", "zqword"), e.finds(t, "acme", "Gone", "zqword")
	e.toVerification(t)
	if err := st.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	if err := st.SetReviewers("acme", sent, []string{"bob"}, wDora); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSeverity("acme", sent, "low", "", wDora); err != nil {
		t.Fatal(err)
	}
	if err := st.Transition("acme", sent, workflow.Submit, "", wDora); err != nil {
		t.Fatal(err)
	}
	if err := withdrawOther(st, gone, "dup", wDora); err != nil {
		t.Fatal(err)
	}
	const counts = "all 1 All · 3,draft 2 Draft · 1,verification 3 Verification · 1,signed-off 4 Signed off · 1,complete 5 Complete · 0,reported 6 Reported · 0,withdrawn 7 Withdrawn · 1"
	all := []string{fshort + "#s-impact", findingURL("acme", draft) + "#s-impact", findingURL("acme", sent) + "#s-impact"}
	for _, c := range []struct {
		status, on string
		links      []string
	}{
		{"", "all", all},
		{"nonsense", "all", all},
		{"draft", "draft", all[1:2]},
		{"signed-off", "signed-off", all[:1]},
		{"verification", "verification", all[2:]},
		{"complete", "complete", nil},
		// the finding itself, not the one it may be merged into
		{"withdrawn", "withdrawn", []string{findingURL("acme", gone) + "?source=1#s-impact"}},
	} {
		b := e.searched(t, "alice", "?q=zqword&status="+c.status)
		if got := linksOf(b); !slices.Equal(got, c.links) {
			t.Errorf("status=%s: links %q, want %q", c.status, got, c.links)
		}
		if got := searchFilters(b); got != counts {
			t.Errorf("status=%s: filters %s", c.status, got)
		}
		seg := between(b, `aria-label="Status"`, "</nav>")
		if !strings.Contains(seg, `<a class="on" id="flt-`+c.on+`"`) || strings.Count(seg, `class="on"`) != 1 {
			t.Errorf("status=%s: the filter marked on:\n%s", c.status, seg)
		}
		if strings.Contains(b, "nonsense") {
			t.Errorf("an unknown status travels in the page's addresses")
		}
	}

	b := e.searched(t, "alice", "?q=zqword&status=draft&eng=acme")
	links := searchFilterRe.FindAllStringSubmatch(b, -1)
	if len(links) != 7 {
		t.Fatalf("%d filters:\n%s", len(links), between(b, `aria-label="Status"`, "</nav>"))
	}
	for _, m := range links {
		want := "/search?eng=acme&amp;q=zqword&amp;status=" + m[1]
		if m[1] == "all" {
			want = "/search?eng=acme&amp;q=zqword"
		}
		if m[3] != want || m[4] != want || m[5] != m[6] {
			t.Errorf("filter %s: %q", m[1], m)
		}
	}
	for what, c := range map[string][2]string{
		"the select": {`hx-trigger="yars:choose"`, "/search?q=zqword&amp;status=draft"},
		"the box":    {`from:#sq`, "/search?eng=acme&amp;status=draft"},
	} {
		form := regexp.MustCompile(`<form class="fsearch"[^>]*` + c[0] + `[^>]*>`).FindString(b)
		if !strings.Contains(form, ` action="`+c[1]+`" hx-get="`+c[1]+`" hx-target="#search" hx-swap="outerHTML" hx-push-url="true"`) {
			t.Errorf("%s: %s", what, form)
		}
	}
}

// The page tells nothing of an engagement the account cannot open: no row,
// no count, no option, and naming it is as naming none.
func TestSearchTeamGate(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.addUser(t, config.User{Username: "ann", Role: "pentester", IsAdmin: true})
	if err := st.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta Corp"}, e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	e.wrote(t, "acme", fdir, "Impact", "zqword")
	theirs := findingURL("beta", e.finds(t, "beta", "Other", "zqword")) + "#s-impact"
	mine := fshort + "#s-impact"

	b := e.searched(t, "alice", "?q=zqword")
	if got := linksOf(b); !slices.Equal(got, []string{mine}) || strings.Contains(strings.ToLower(b), "beta") || !strings.Contains(b, ">All · 1</a>") {
		t.Errorf("alice: links %q:\n%s", got, between(b, "<main>", "</main>"))
	}
	named, unknown := e.searched(t, "alice", "?q=zqword&eng=beta"), e.searched(t, "alice", "?q=zqword&eng=nosuch")
	if main := between(named, "<main>", "</main>"); main == "" || main != between(unknown, "<main>", "</main>") {
		t.Errorf("a hidden engagement answers otherwise than one that is not there:\n%s", main)
	}
	// a director, and an admin who is none, see both
	for _, u := range []string{"dora", "ann"} {
		b := e.searched(t, u, "?q=zqword")
		if got := linksOf(b); !slices.Equal(got, []string{mine, theirs}) || !strings.Contains(b, ">All · 2</a>") || !strings.Contains(between(b, `<select id="seng"`, "</select>"), `<option value="beta" >Beta Corp</option>`) {
			t.Errorf("%s: links %q:\n%s", u, got, between(b, `<select id="seng"`, "</nav>"))
		}
	}
	if err := st.AddMembers("beta", []string{"alice"}, wDora); err != nil {
		t.Fatal(err)
	}
	if got := linksOf(e.searched(t, "alice", "?q=zqword&eng=beta")); !slices.Equal(got, []string{theirs}) {
		t.Errorf("on the team: links %q", got)
	}
}

// The select narrows the rows and the counts to one engagement. It acts on a
// choice, not on every option the keys move through.
func TestSearchEngagementSelect(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta Corp", Start: "2026-03-02"}, e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	e.retestOfTest(t, "rt")
	e.wrote(t, "acme", fdir, "Impact", "zqword")
	theirs := findingURL("beta", e.finds(t, "beta", "Other", "zqword")) + "#s-impact"

	b := e.searched(t, "dora", "?q=zqword")
	sel := between(b, `<select id="seng"`, "</select>")
	if tag := between(sel, "<select", ">"); !strings.Contains(tag, " data-choose") || !strings.Contains(tag, ` class="w240"`) {
		t.Errorf("select: %s", tag)
	}
	wantAll(t, "select", sel, `<option value="">All engagements</option>`, `<option value="acme" >ACME Web</option>`, `<option value="rt" >RT (retest)</option>`)
	if strings.Contains(sel, "selected") {
		t.Errorf("an engagement is picked:\n%s", sel)
	}
	// the newest engagement first
	if got := linksOf(b); !slices.Equal(got, []string{theirs, fshort + "#s-impact"}) || !strings.Contains(b, `<td class="mono">2026-03-02</td>`) {
		t.Errorf("links %q", got)
	}

	b = e.searched(t, "dora", "?q=zqword&eng=acme")
	if got := linksOf(b); !slices.Equal(got, []string{fshort + "#s-impact"}) || !strings.HasPrefix(searchFilters(b), "all 1 All · 1,draft 2 Draft · 1,") {
		t.Errorf("eng=acme: links %q, filters %s", got, searchFilters(b))
	}
	if sel := between(b, `<select id="seng"`, "</select>"); !strings.Contains(sel, `<option value="acme" selected>ACME Web</option>`) || strings.Count(sel, "selected") != 1 {
		t.Errorf("eng=acme: select:\n%s", sel)
	}
}

// The table shows one page of the hits; Load more brings the next rows alone,
// of the same search, status and engagement.
func TestSearchLoadMore(t *testing.T) {
	e := setup(t)
	e.srv.pageSize = 3
	var want []string
	for i := range 7 {
		want = append(want, findingURL("acme", e.finds(t, "acme", fmt.Sprintf("Number %d", i), "zqword"))+"#s-impact")
	}
	b := e.searched(t, "alice", "?q=zqword&status=draft&eng=acme")
	if got := linksOf(b); !slices.Equal(got, want[:3]) || !strings.Contains(b, ">All · 7</a>") {
		t.Fatalf("links %q", got)
	}
	more := regexp.MustCompile(`<tr class="more" id="search-more"><td colspan="6"><button type="button" class="btn secondary w152" hx-get="([^"]*)" hx-target="#search-more" hx-swap="outerHTML" hx-sync="#search:drop">Load (?:3|1) more</button></td></tr>`)
	for i, page := range [][]string{want[3:6], want[6:]} {
		m := more.FindStringSubmatch(b)
		if m == nil {
			t.Fatalf("no Load more:\n%s", b)
		}
		if next := fmt.Sprintf("/search?eng=acme&amp;offset=%d&amp;q=zqword&amp;status=draft", 3*(i+1)); m[1] != next {
			t.Errorf("Load more asks %s, want %s", m[1], next)
		}
		b = e.do(t, "alice", "GET", strings.ReplaceAll(m[1], "&amp;", "&"), nil, hxReq).Body.String()
		if got := linksOf(b); !slices.Equal(got, page) {
			t.Errorf("%s: links %q, want %q", m[1], got, page)
		}
		if strings.Contains(b, "<table") || strings.Contains(b, `id="sq"`) || strings.Contains(b, "emptyrow") {
			t.Errorf("%s: more than rows:\n%s", m[1], b)
		}
	}
	if more.MatchString(b) {
		t.Error("Load more after the last row")
	}
}

// htmx gets the page's own part alone.
func TestSearchFragment(t *testing.T) {
	e := setup(t)
	rec := e.do(t, "alice", "GET", "/search?q=sql", nil, hxReq)
	b := strings.TrimSpace(rec.Body.String())
	if rec.Code != http.StatusOK || !strings.HasPrefix(b, `<div id="search" `) || strings.Contains(b, "<html") || strings.Contains(b, "<header") || len(linksOf(b)) != 1 {
		t.Fatalf("%d:\n%s", rec.Code, b)
	}
}

// Text, titles and section names are shown as typed, never as HTML.
func TestSearchEscapes(t *testing.T) {
	e := setup(t)
	e.wrote(t, "acme", fdir, "Impact", "zqx <script>alert(1)</script>")
	e.wrote(t, "acme", e.finds(t, "acme", "Bold <b>title</b>", ""), "A <i>name</i>", "zqy here")
	b := e.searched(t, "alice", "?q=zqx")
	wantAll(t, "the text", b, `title="Impact · zqx &lt;script&gt;alert(1)&lt;/script&gt;"`, `<span class="mtext"><mark>zqx</mark> &lt;script&gt;alert(1)&lt;/script&gt;</span>`)
	if strings.Contains(b, "<script>alert") {
		t.Error("the text is HTML")
	}
	b = e.searched(t, "alice", "?q="+url.QueryEscape("<script>alert"))
	wantAll(t, "the marked word", b, `<span class="mtext">zqx <mark>&lt;script&gt;alert</mark>(1)&lt;/script&gt;</span>`)
	if strings.Contains(b, "<script>alert") {
		t.Error("the marked word is HTML")
	}
	b = e.searched(t, "alice", "?q=zqy")
	wantAll(t, "the title", b, `title="Bold &lt;b&gt;title&lt;/b&gt;"`, `>Bold &lt;b&gt;title&lt;/b&gt;</a>`)
	wantAll(t, "the section's name", b, `title="A &lt;i&gt;name&lt;/i&gt; · zqy here"`, `<span class="mwhere">A &lt;i&gt;name&lt;/i&gt;</span>`)
	if strings.Contains(b, "<b>") || strings.Contains(b, "<i>") {
		t.Error("the title or the name is HTML")
	}
	if b := e.searched(t, "alice", "?q="+url.QueryEscape(`"><script>alert(2)</script>`)); strings.Contains(b, "<script>alert") {
		t.Error("the typed text is HTML")
	}
}

// A long search is cut, surrounding spaces do not count, and every one of
// many words has to be there.
func TestSearchTrimmed(t *testing.T) {
	e := setup(t)
	e.wrote(t, "acme", fdir, "Impact", "zqword")
	if b := e.searched(t, "alice", "?q=++zqword++"); len(linksOf(b)) != 1 || !strings.Contains(between(b, `id="sq"`, ">"), `value="zqword"`) {
		t.Error("spaces around the search count")
	}
	long := strings.Repeat("a", 300)
	if b := e.searched(t, "alice", "?q="+long); strings.Contains(b, long) || !strings.Contains(b, `value="`+strings.Repeat("a", 200)+`"`) {
		t.Error("the search is not cut to 200 characters")
	}
	var words []string
	for i := range 100 {
		words = append(words, string(rune(0x4e00+i)))
	}
	many := "?q=" + url.QueryEscape(strings.Join(words, " "))
	for n, want := range map[int]int{99: 0, 100: 1} {
		e.wrote(t, "acme", fdir, "Impact", strings.Join(words[:n], " "))
		if got := len(linksOf(e.searched(t, "alice", many))); got != want {
			t.Errorf("%d of 100 words: %d rows, want %d", n, got, want)
		}
	}
}

// The simple workflow has its own states, and everyone sees every finding.
func TestSearchSimpleMode(t *testing.T) {
	e := setupSimple(t)
	e.wrote(t, "acme", fdir, "Impact", "zqword")
	b := e.searched(t, "ben", "?q=zqword")
	if got := linksOf(b); len(got) != 1 || got[0] != fshort+"#s-impact" {
		t.Errorf("links %q", got)
	}
	if got := searchFilters(b); got != "all 1 All · 1,draft 2 Draft · 1,complete 3 Complete · 0,reported 4 Reported · 0,withdrawn 5 Withdrawn · 0" {
		t.Errorf("filters %s", got)
	}
}

// Search reads what is saved: of two people at one section it finds the text
// of the save that went through, not that of the refused one.
func TestSearchTwoEditors(t *testing.T) {
	e := setup(t)
	mine, theirs := e.opened(t, "alice", "/s/Impact/edit"), e.opened(t, "bob", "/s/Impact/edit")
	theirs.Set("body", "Bob wrote zqbob.")
	if rec := e.do(t, "bob", "POST", fshort+"/s/Impact", theirs, hxReq); rec.Code != http.StatusOK {
		t.Fatalf("bob's save: %d", rec.Code)
	}
	mine.Set("body", "Alice wrote zqalice.")
	if rec := e.do(t, "alice", "POST", fshort+"/s/Impact", mine, hxReq); rec.Code != http.StatusConflict {
		t.Fatalf("alice's save over it: %d", rec.Code)
	}
	for word, want := range map[string][]string{"zqbob": {fshort + "#s-impact"}, "zqalice": nil} {
		if got := linksOf(e.searched(t, "alice", "?q="+word)); !slices.Equal(got, want) {
			t.Errorf("%s: links %q, want %q", word, got, want)
		}
	}
}

// Every part of a Save all, which is one commit, is found at once.
func TestSearchAfterSaveAll(t *testing.T) {
	e := setup(t)
	if got := linksOf(e.searched(t, "alice", "?q=zqtitle")); got != nil {
		t.Fatalf("before the save: links %q", got)
	}
	title, details := e.opened(t, "alice", "/title/edit"), e.opened(t, "alice", "/details/edit")
	cv, impact := e.opened(t, "alice", "/cvss/edit"), e.opened(t, "alice", "/s/Impact/edit")
	title.Set("title", "Blind zqtitle injection")
	details.Set("row:Location", "POST /zqdetail")
	cv.Set("C", "H")
	cv.Set("I", "N")
	cv.Set("A", "N")
	cv.Set("reason_C", "Every zqreason is read")
	impact.Set("body", "The zqimpact of it.")
	before := e.commits(t)
	rec := e.do(t, "alice", "POST", saveAll, allForm(sent{"title", title}, sent{"details", details}, sent{"cvss", cv}, sent{"s/Impact", impact}), hxReq)
	if rec.Code != http.StatusOK || e.commits(t) != before+1 {
		t.Fatalf("save all: %d, %d commits", rec.Code, e.commits(t)-before)
	}
	for word, want := range map[string]string{
		"zqtitle": fshort, "zqdetail": fshort + "#details", "zqreason": fshort + "#cvss", "zqimpact": fshort + "#s-impact",
		"zqtitle+zqreason+zqdetail+zqimpact": fshort + "#cvss", // the first word in the text decides
	} {
		if got := linksOf(e.searched(t, "alice", "?q="+word)); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: links %q, want %q", word, got, want)
		}
	}
}

// A template's text is not found, a finding made from it is.
func TestSearchNotTemplates(t *testing.T) {
	e := setup(t)
	e.addTemplate(t, "hsts", "Missing HSTS header")
	const q = "?q=%22does+not+send%22"
	if got := linksOf(e.searched(t, "alice", q)); got != nil {
		t.Fatalf("the template is found: %q", got)
	}
	if rec := e.do(t, "alice", "POST", "/e/acme/findings/new", url.Values{"title": {"HSTS on api"}, "mode": {"template"}, "template": {"hsts"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("new finding: %d", rec.Code)
	}
	if got := linksOf(e.searched(t, "alice", q)); !slices.Equal(got, []string{"/e/acme/f/002#s-description"}) {
		t.Errorf("the finding made from it: links %q", got)
	}
}

// A finding copied into a retest is found once, in the engagement it comes
// from, and what is written into the copy is not found.
func TestSearchRetest(t *testing.T) {
	e := setup(t)
	e.wrote(t, "acme", fdir, "Impact", "zqword")
	e.retestOfTest(t, "rt")
	e.wrote(t, "rt", fdir, "Impact", "zqword and zqadded")
	b := e.searched(t, "dora", "?q=zqword")
	if got := linksOf(b); !slices.Equal(got, []string{fshort + "#s-impact"}) || !strings.Contains(b, `<span class="engid">acme</span>`) || !strings.Contains(b, ">All · 1</a>") {
		t.Errorf("links %q", got)
	}
	for _, q := range []string{"?q=zqword&eng=rt", "?q=zqadded"} {
		if got := linksOf(e.searched(t, "dora", q)); got != nil {
			t.Errorf("%s: links %q", q, got)
		}
	}
}

// The text a merge brought is found in the target. The source is under
// Withdrawn only, and its link opens the source, not the target.
func TestSearchMerged(t *testing.T) {
	e := setup(t)
	e.mergeFirst(t)
	b := e.searched(t, "alice", "?q=rows+table")
	if got := linksOf(b); !slices.Equal(got, []string{"/e/acme/f/002#s-impact"}) || !strings.Contains(b, ">All · 1</a>") || !strings.Contains(b, ">Withdrawn · 1</a>") {
		t.Errorf("links %q, filters %s", got, searchFilters(b))
	}
	got := linksOf(e.searched(t, "alice", "?q=rows+table&status=withdrawn"))
	if !slices.Equal(got, []string{fshort + "?source=1#s-impact"}) {
		t.Fatalf("withdrawn: links %q", got)
	}
	page, _, _ := strings.Cut(got[0], "#")
	if rec := e.do(t, "alice", "GET", page, nil, asPage); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `id="s-impact"`) {
		t.Errorf("the source: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
}

// An archived engagement's findings are found, and open read only.
func TestSearchArchived(t *testing.T) {
	e := setup(t)
	e.wrote(t, "acme", fdir, "Impact", "zqword")
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	b := e.searched(t, "alice", "?q=zqword")
	if got := linksOf(b); !slices.Equal(got, []string{fshort + "#s-impact"}) || !strings.Contains(between(b, `<select id="seng"`, "</select>"), `<option value="acme" >ACME Web</option>`) {
		t.Fatalf("links %q", got)
	}
	rec := e.do(t, "alice", "GET", fshort, nil, asPage)
	if p := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(p, `id="s-impact"`) || strings.Contains(p, "/s/Impact/edit") {
		t.Errorf("the finding: %d:\n%s", rec.Code, p)
	}
}

// The row's text is read from the file after the index found the row. A file
// changed since gives the start of its first section, one that is gone or
// cannot be read a dash and the finding's plain address.
func TestSearchFileGone(t *testing.T) {
	e := setup(t)
	e.wrote(t, "acme", fdir, "Impact", "zqword")
	if got := linksOf(e.searched(t, "alice", "?q=zqword")); len(got) != 1 {
		t.Fatalf("links %q", got)
	}
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	ref.F.SetSection("Impact", "Other words.")
	file := filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "finding.md")
	if err := os.WriteFile(file, ref.F.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	b := e.searched(t, "alice", "?q=zqword")
	if got := linksOf(b); !slices.Equal(got, []string{fshort + "#s-impact"}) {
		t.Errorf("changed: links %q", got)
	}
	wantAll(t, "changed", b, `<span class="mwhere">Impact</span><span class="mtext">Other words.</span>`)

	for what, change := range map[string]func() error{
		"gone":            func() error { return os.Remove(file) },
		"no front matter": func() error { return os.WriteFile(file, []byte("## Impact\n\nzqword\n"), 0o644) },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		b = e.searched(t, "alice", "?q=zqword")
		if got := linksOf(b); !slices.Equal(got, []string{fshort}) {
			t.Errorf("%s: links %q", what, got)
		}
		wantAll(t, what, b, `<td><span class="muted">—</span></td>
    </tr>`, ">All · 1</a>")
	}
}

// Every answer takes the place of the whole part, and with it the target of
// any other request still out. So one is out at a time for the filters, the
// select and the box together, and the last choice aborts the one before: the
// page and its address agree. Load more adds to the rows shown; it aborts no
// choice, and a choice aborts it.
func TestSearchLastChoiceWins(t *testing.T) {
	e := setup(t)
	e.srv.pageSize = 1
	e.finds(t, "acme", "One", "zqword")
	e.finds(t, "acme", "Two", "zqword")
	b := between(e.searched(t, "alice", "?q=zqword"), "<main>", "</main>")
	wantAll(t, "/search", b, `<div id="search" hx-sync="this:replace">`, `hx-target="#search-more" hx-swap="outerHTML" hx-sync="#search:drop">`)
	if n := strings.Count(b, "hx-sync"); n != 2 {
		t.Errorf("hx-sync %d times: a control of its own order is not held to the page's", n)
	}
}

// The box keeps its text when an answer takes its place, as the findings
// list's does: what was typed and not answered yet also when a filter has the
// focus by then, the caret only while the box has it. Once the new box is
// wired a text that differs from the answer's is searched; the answer holds it
// trimmed, so a space at its end, as before the next word, is no new search.
// The box's delayed search does not abort a filter used meanwhile. The page
// opens with the caret in the box, by script: htmx would obey an autofocus
// attribute at every answer and take the focus off a filter. Only the text is
// checked here; the typing runs in a browser.
func TestSearchBoxScript(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	keeper := jsFunc(t, js, "var yarsBoxes = {findings: 'fq', search: 'sq', board: 'tb-q'};", "// The Search page opens")
	wantAll(t, "the keeper", keeper,
		`function yarsBare(s) { return s.replace(/^[\s\u0085]+|[\s\u0085]+$/g, ''); }`,
		"yarsBox = b && (on || b.value !== b.defaultValue) ?",
		"if (b.value !== was.value) b.value = was.value;\n  if (!was.on) return;",
		"if (b && yarsBare(b.value) !== yarsBare(b.defaultValue)) b.dispatchEvent(new Event('search', {bubbles: true}));")
	wantAll(t, "a box that waits", jsFunc(t, js, "function yarsBoxWaits(d)", "\n}\n"),
		"d.elt !== b.form", `d.target.querySelector('[hx-target="#search"].htmx-request')`, "out !== b.form")
	wantAll(t, "before a request", jsFunc(t, js, "document.addEventListener('htmx:confirm', function (evt) {", "\n});"),
		"if (yarsBoxWaits(evt.detail)) { evt.preventDefault(); return; }")
	if strings.Contains(js, "yarsFq") {
		t.Error("app.js keeps a second keeper for the findings list")
	}
	// one request once the typing stops, and one for the kept text
	for p, id := range map[string]string{"/e/acme": "fq", "/search": "sq"} {
		wantAll(t, p, e.do(t, "alice", "GET", p, nil, nil).Body.String(),
			`hx-trigger="input changed delay:200ms from:#`+id+`, search from:#`+id+`, submit"`)
	}
	// the team board's too, and a newer search of it aborts the one before
	wantAll(t, "the board's box", between(e.do(t, "alice", "GET", "/e/acme/board", nil, nil).Body.String(), `<form class="tbsearch"`, ">"),
		`hx-sync="this:replace"`, `hx-trigger="input changed delay:300ms from:#tb-q, search from:#tb-q, submit"`)
	wantAll(t, "the box on opening", jsFunc(t, js, "var sq = document.getElementById('sq');", "\n});"),
		"sq.focus({preventScroll: true});", "sq.setSelectionRange(sq.value.length, sq.value.length);")
	if tag := between(e.searched(t, "alice", "?q=sql"), `id="sq"`, ">"); strings.Contains(tag, "autofocus") {
		t.Errorf("the box has an autofocus attribute: %s", tag)
	}
}

// The columns have fixed widths, and a typed word is bold, not on yellow.
func TestSearchStyles(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".searchlist .seg.fseg > a", "--seg-w: 128px", "flex-basis: 128px", "padding: 0 4px")
	css.want(t, ".table.searcht td", "height: 56px")
	css.want(t, ".table.searcht th.c-title", "width: 24%")
	css.want(t, ".table.searcht th.c-sev", "width: 136px")
	css.want(t, ".table.searcht th.c-tag", "width: 136px")
	css.want(t, ".table.searcht th.c-eng", "width: 186px")
	css.want(t, ".table.searcht th.c-start", "width: 96px")
	for _, sel := range []string{".mwhere", ".mtext"} {
		css.want(t, sel, "display: block", "white-space: nowrap", "overflow: hidden", "text-overflow: ellipsis")
	}
	css.want(t, ".searcht mark", "background: none", "color: var(--text)", "font-weight: 700")
}
