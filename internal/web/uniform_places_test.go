package web

import (
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// headsOf are the table heads of tbl, and it checks that each row of tbl has a
// cell under every one.
func headsOf(t *testing.T, what, tbl string) []string {
	t.Helper()
	head, body, ok := strings.Cut(tbl, "</thead>")
	if !ok {
		t.Fatalf("%s: no table:\n%s", what, tbl)
	}
	var out []string
	for _, m := range regexp.MustCompile(`(?s)<th[^>]*>(.*?)</th>`).FindAllStringSubmatch(head, -1) {
		out = append(out, regexp.MustCompile(`<[^>]*>`).ReplaceAllString(m[1], ""))
	}
	for _, row := range strings.Split(body, "<tr")[1:] {
		if strings.Count(row, "<td") != len(out) && !strings.Contains(row, `<td colspan="`+strconv.Itoa(len(out))+`"`) {
			t.Errorf("%s: not one cell under each of %d heads: <tr%s", what, len(out), row)
		}
	}
	return out
}

// The team's Action column is there for who may change the team, and only for
// them. A row they cannot change keeps its empty place.
func TestTeamActionColumn(t *testing.T) {
	team := func(e *env, user string) []string {
		t.Helper()
		return headsOf(t, user, between(e.do(t, user, "GET", "/e/acme/settings", nil, nil).Body.String(), `<table class="table stable teamtable flush">`, "</table>"))
	}
	e, simple := setup(t), setupSimple(t)
	for _, c := range []struct {
		e    *env
		user string
		want []string
	}{
		{e, "dora", []string{"User", "Role", "Action"}}, {e, "alice", []string{"User", "Role"}}, {e, "bob", []string{"User", "Role"}},
		{simple, "anna", []string{"User", "Action"}},
	} {
		if got := team(c.e, c.user); !slices.Equal(got, c.want) {
			t.Errorf("%s sees %q, want %q", c.user, got, c.want)
		}
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if err := simple.srv.Store.Archive("acme", wAnna); err != nil {
		t.Fatal(err)
	}
	if got := team(e, "dora"); !slices.Equal(got, []string{"User", "Role"}) {
		t.Errorf("archived: %q", got)
	}
	if got := team(simple, "anna"); !slices.Equal(got, []string{"User"}) {
		t.Errorf("archived, simple: %q", got)
	}
}

// Possible duplicates has its Merge column for who may merge the finding.
func TestDupsMergeColumn(t *testing.T) {
	e := setup(t)
	if _, err := e.srv.Store.CreateFinding("acme", "SQL injection", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	dups := func(user, path string) []string {
		t.Helper()
		return headsOf(t, user+" "+path, between(e.do(t, user, "GET", path, nil, nil).Body.String(), `<table class="table dtable">`, "</table>"))
	}
	all := []string{"ID", "Title", "Status", "Severity", "Similarity"}
	for path, users := range map[string][]string{fpath: {"alice", "bob"}, "/e/acme/findings/new": {"alice"}, "/e/acme/findings/new/dups?title=SQL+injection": {"dora"}} {
		for _, u := range users {
			if got := dups(u, path); !slices.Equal(got, all) {
				t.Errorf("GET %s by %s: %q", path, u, got)
			}
		}
	}
	if got := dups("dora", fpath); !slices.Equal(got, append(slices.Clone(all), "Merge")) {
		t.Errorf("a director's: %q", got)
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if got := dups("dora", fpath); !slices.Equal(got, all) {
		t.Errorf("archived: %q", got)
	}
	// beside the finding the severity is then the last column: its tag keeps
	// off the panel's edge
	styleSheet(t).want(t, ".side .dtable:not(:has(.c-go)) th:nth-child(4)", "width: 156px")
}

// The result of a send has the columns that something stands in: a file has
// neither a change nor a button.
func TestSendResultColumns(t *testing.T) {
	e := setup(t)
	base := []string{"ID", "Author", "Sent as", "Result"}
	for _, c := range []struct {
		what  string
		items []store.SentItem
		want  []string
	}{
		{"a file", []store.SentItem{{ID: "F-001", OK: true, Marked: true}, {ID: "F-002", OK: true}}, nil},
		{"a service", []store.SentItem{{ID: "F-001", OK: true, SentAs: "server", Action: "created", URL: "https://jira.test/browse/A-1"}, {ID: "F-002", SentAs: "server", Error: "no answer"}}, []string{"Change", "Action"}},
		{"nothing arrived", []store.SentItem{{ID: "F-001", SentAs: "server", Error: "no answer"}}, nil},
		{"the author's key failed", []store.SentItem{{ID: "F-001", Dir: fdir, SentAs: "alice", Error: "key expired"}}, []string{"Action"}},
		{"another's key failed", []store.SentItem{{ID: "F-001", Dir: fdir, SentAs: "bob", Error: "key expired"}}, []string{"Action"}},
		{"another's key failed and went again", []store.SentItem{{ID: "F-001", Dir: fdir, SentAs: "bob", Error: "key expired", Retried: true}}, nil},
	} {
		rec := httptest.NewRecorder()
		e.srv.exec(rec, "export.html", "export_result", &sendResult{Dest: "Jira", State: "partial", Items: c.items, ServerURL: "/e/acme/export/history/1/server", Renew: "/settings#conn-jira", Viewer: "alice"})
		tbl := between(rec.Body.String(), `<table class="table stable restable flush">`, "</table>")
		if got := headsOf(t, c.what, tbl); !slices.Equal(got, slices.Concat(base, c.want)) {
			t.Errorf("%s: %q, want also %q", c.what, got, c.want)
		}
	}
}

// labelsOf are the words on the buttons of b, each with its width.
func labelsOf(b string) []string {
	width := regexp.MustCompile(`\bw\d+\b`)
	var out []string
	for _, m := range aButton.FindAllStringSubmatch(b, -1) {
		out = append(out, strings.TrimSpace(regexp.MustCompile(`(?s)<[^>]*>`).ReplaceAllString(m[2], ""))+" "+width.FindString(aClass.FindString(m[1])))
	}
	return out
}

// lockedParts are the parts of a finding's page whose buttons an archived
// engagement switches off: the bar's Check and steps, the "+" of its people,
// Fix with AI, and Comment on each panel.
func lockedParts(t *testing.T, b string) (acts, plus, comments []string, html string) {
	t.Helper()
	wf := wfSection(t, b)
	row := between(wf, `<div class="wfcheck">`, `class="wfpanel`)
	head := between(b, `<div class="headacts flush">`, `<details class="flush"`)
	for _, m := range aButton.FindAllString(b, -1) {
		if strings.HasSuffix(m, ">Comment</button>") {
			comments, html = append(comments, "Comment"), html+m
		}
	}
	for _, m := range regexp.MustCompile(`<(?:summary|button)[^>]*\bclass="btn plus"[^>]*>`).FindAllString(wf, -1) {
		plus, html = append(plus, regexp.MustCompile(`aria-label="[^"]*"`).FindString(m)), html+m+"</button>"
	}
	return labelsOf(row + head), plus, comments, html + row + head
}

// An archived finding shows the buttons its viewer had, in the same places and
// all switched off. Nothing on it can be sent.
func TestArchivedFindingKeepsItsButtons(t *testing.T) {
	steps := map[string]func(*testing.T, *env){
		"draft":        func(*testing.T, *env) {},
		"verification": func(t *testing.T, e *env) { e.toVerification(t) },
		"signed off": func(t *testing.T, e *env) {
			e.toVerification(t)
			if err := e.srv.Store.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
				t.Fatal(err)
			}
		},
		"complete": func(t *testing.T, e *env) { e.toComplete(t) },
		"withdrawn": func(t *testing.T, e *env) {
			if err := withdrawOther(e.srv.Store, fdir, "a duplicate", wAlice); err != nil {
				t.Fatal(err)
			}
		},
	}
	check := func(t *testing.T, e *env, users ...string) {
		t.Helper()
		before := map[string][3][]string{}
		for _, u := range users {
			a, p, c, _ := lockedParts(t, e.do(t, u, "GET", fpath, nil, nil).Body.String())
			before[u] = [3][]string{a, p, c}
			if len(a)+len(p)+len(c) == 0 {
				t.Errorf("%s has no buttons: they are not found any more", u)
			}
		}
		if err := e.srv.Store.Archive("acme", wDora); err != nil {
			t.Fatal(err)
		}
		for _, u := range users {
			b := e.do(t, u, "GET", fpath, nil, nil).Body.String()
			a, p, c, html := lockedParts(t, b)
			for i, got := range [][]string{a, p, c} {
				if !slices.Equal(got, before[u][i]) {
					t.Errorf("%s: archived %q, before %q", u, got, before[u][i])
				}
			}
			for _, m := range aButton.FindAllString(html, -1) {
				if tag, _, _ := strings.Cut(m, ">"); !strings.HasPrefix(tag, `<button type="button"`) || !strings.Contains(tag, " disabled") {
					t.Errorf("%s: works on an archived finding: %s", u, tag)
				}
			}
			for _, bad := range []string{"/action/", "data-reason-toggle", `class="wfpanel`, "<form", fshort + "/checks\"", "data-comment"} {
				if strings.Contains(html, bad) || bad != "<form" && strings.Contains(wfSection(t, b), bad) {
					t.Errorf("%s: archived, the page has %s", u, bad)
				}
			}
		}
	}
	for step, to := range steps {
		t.Run(step, func(t *testing.T) {
			e := setup(t)
			to(t, e)
			e.rules(t, styleRules, nil) // now, or they would stop the steps
			check(t, e, "alice", "bob", "dora")
		})
	}
	t.Run("simple", func(t *testing.T) {
		e := setupSimple(t)
		e.toCompleteSimple(t)
		e.rules(t, styleRules, nil)
		check(t, e, "anna", "ben")
	})
}

// The chat of an archived finding ends in its message box, switched off, as the
// board's threads do.
func TestArchivedChatBox(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	chat := between(e.do(t, "alice", "GET", fpath, nil, nil).Body.String(), `<aside class="panel compact chat"`, "</aside>")
	box := between(chat, `<div class="composer">`, "</aside>")
	wantAll(t, "the box", box, `<textarea rows="3" aria-label="Message" placeholder="Read-only" disabled></textarea>`,
		`<select aria-label="Section" disabled><option>General</option></select>`, `<button type="button" class="btn save w112" disabled>Send</button>`)
	if strings.Contains(chat, "<form") || strings.Contains(chat, `id="chat-text"`) {
		t.Errorf("the archived chat can be written in:\n%s", chat)
	}
	css := styleSheet(t)
	for _, sel := range []string{".composer textarea:disabled", ".composer select:disabled", ".tbcomposer textarea:disabled"} {
		css.want(t, sel, "border-color: var(--line-soft)", "background: var(--surface)")
	}
}

// While a form is sent, the button that sends it is off: with "find button" it
// is the form's first one, which Cancel is when it stands left.
func TestTheSentButtonIsOff(t *testing.T) {
	form := regexp.MustCompile(`(?s)<form[^>]* hx-disabled-elt="([^"]*)"[^>]*>(.*?)</form>`)
	n := 0
	for _, f := range templateFiles(t) {
		for _, m := range form.FindAllStringSubmatch(templateText(t, f), -1) {
			n++
			if strings.Contains(m[0], `class="fbulkform"`) { // its bar has a button for each run
				if m[1] != ".fbulkform button" {
					t.Errorf("%s: while a run is out, %q is off, not the whole bar", f, m[1])
				}
				continue
			}
			first := regexp.MustCompile(`<button[^>]*>`).FindString(m[2])
			if m[1] == "find button" && strings.Contains(first, `type="button"`) {
				t.Errorf("%s: %s is off, not what sends the form", f, first)
			}
		}
	}
	if n < 5 {
		t.Errorf("%d such forms: they are not found any more", n)
	}
}

// Every checkbox and every dot of a list has one size and one colour.
func TestChecksHaveOneLook(t *testing.T) {
	css := styleSheet(t)
	for _, sel := range []string{"input[type=checkbox]", "input[type=radio]"} {
		css.want(t, sel, "width: 18px", "height: 18px", "accent-color: var(--accent)", "vertical-align: middle")
	}
	var coloured []string
	for _, r := range css.rules {
		if slices.ContainsFunc(r.decls, func(d cssDecl) bool { return d.prop == "accent-color" }) {
			coloured = append(coloured, strings.Join(r.sels, ", "))
		}
	}
	if len(coloured) != 1 {
		t.Errorf("style.css: %d rules set accent-color: %q", len(coloured), coloured)
	}
	for _, sel := range []string{".nemember input", ".hookengs .nemember input", ".inboxt .c-pick input", ".benchall td.c-fp input", ".notifytable td.c-ch input", ".sfc .chk input",
		".picktable input[type=checkbox]", ".tpltable input[type=radio]", ".striplist > .strip input", ".findings th.col-pick input", ".findings td.c-pick input"} {
		css.never(t, sel, "width", "height", "accent-color", "vertical-align")
	}
	// the names of a structure's sections are typed in fields as wide as the
	// row, so its box says its height itself
	css.want(t, ".sitem .sapp input", "height: 18px")
	css.want(t, ".opt", "grid-template-columns: 18px minmax(0, 1fr)") // the dot's column
}

// Every head of a table has one look: the Inbox, the team board and the tables
// of names and values too.
func TestTableHeadsHaveOneLook(t *testing.T) {
	css := styleSheet(t)
	look := []string{"height: 44px", "font: 700 12px/1 var(--sans)", "letter-spacing: 0.06em", "text-transform: uppercase", "background: var(--panel)", "color: var(--muted)"}
	css.want(t, ".table th", look...)
	css.want(t, ".kv thead th", append(look, "padding: 0 24px")...)
	for _, sel := range []string{".inboxt thead th", ".inboxt th", ".tbtable th", ".tbtable th.c-lact"} {
		css.never(t, sel, "height", "font", "letter-spacing", "background", "color")
	}
	// a queue's name as the name of any compact panel
	css.want(t, ".panel.compact .panelhead h2", "font-size: 13px", "font-weight: 700", "letter-spacing: 0.08em")
	css.want(t, ".qh h2", "font: 700 13px/1 var(--sans)", "letter-spacing: 0.08em")
	// the findings to pick have one head on both pages that ask for them
	for _, f := range []string{"export.html", "new_retest.html"} {
		tplHas(t, f, `<section class="panel compact pickpanel"`)
	}
}
