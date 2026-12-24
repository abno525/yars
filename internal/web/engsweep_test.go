package web

import (
	"math"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/index"
)

// The Overview's By severity tiles stand in one row. They shared the
// Totals' four-column grid, so the fifth (Info) wrapped alone onto a second
// row. Six columns: the five CVSS severities and the slot of the unscored
// "—" tile, which fills it when a draft has no severity, so no tile moves
// when it comes or goes; more configured severities add columns, still in
// one row.
func TestOverviewSeverityTilesOneRow(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", "/e/acme/overview", nil, nil).Body.String()
	if !strings.Contains(between(b, "<h2>By severity</h2>", "</section>"), `<div class="tiles sevtiles">`) {
		t.Fatalf("By severity panel:\n%s", between(b, "<h2>By severity</h2>", "</section>"))
	}
	if !strings.Contains(between(b, "<h2>Totals</h2>", "</section>"), `<div class="tiles">`) {
		t.Fatalf("Totals panel:\n%s", between(b, "<h2>Totals</h2>", "</section>"))
	}
	// one row, a column per tile
	styleSheet(t).want(t, ".tiles.sevtiles", "grid-template-columns: none", "grid-auto-flow: column", "grid-auto-columns: minmax(0, 1fr)")
	// the "—" tile's place is there whether or not a draft is unscored (an
	// empty slot), so the row has a column per severity plus one in every
	// state, whatever the severities configured
	tiles := func() (n, slots int) {
		p := between(e.do(t, "alice", "GET", "/e/acme/overview", nil, nil).Body.String(), `<div class="tiles sevtiles">`, "</section>")
		return strings.Count(p, `<div class="tile">`), strings.Count(p, `<div class="tileslot"></div>`)
	}
	sevs := len(e.srv.Store.Config().Severities)
	rows, err := e.srv.Index.Rows(index.Query{EngID: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows { // every finding scored: no "—" tile
		if r.Severity == "" {
			if err := e.srv.Store.UpdateSeverity("acme", r.Dir, "low", "", wDora); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n, slots := tiles(); n != sevs || slots != 1 {
		t.Fatalf("no unscored draft: %d tiles, %d slots (want %d and 1)", n, slots, sevs)
	}
	if _, err := e.srv.Store.CreateFinding("acme", "Unscored", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	if n, slots := tiles(); n != sevs+1 || slots != 0 {
		t.Fatalf("an unscored draft: %d tiles, %d slots (want %d and 0)", n, slots, sevs+1)
	}
}

// The title row of an engagement has the same buttons in the same places on
// every tab, and no empty place among them. New lead was the board's only, and
// the other tabs kept its place as a gap at the end of the row: now it stands
// on each and opens the board with its form. It is the primary button on the
// board, New finding elsewhere; n is the primary's key. An archived engagement
// has both disabled; a director has Reopen and Delete in their places. Who may
// not make a retest has no button and no gap for it.
func TestEngHeadButtonsKeepTheirPlace(t *testing.T) {
	e := setup(t)
	headOf := func(user, path string) string {
		b := e.do(t, user, "GET", path, nil, nil).Body.String()
		h := between(b, `<div class="actions">`, "</div>")
		if strings.Contains(h, "slot") {
			t.Errorf("%s as %s: an empty place among the buttons:\n%s", path, user, h)
		}
		return strings.Join(strings.Fields(h), " ")
	}
	const (
		export   = `<div class="actions"> <a class="btn secondary w128" href="/e/acme/export" aria-keyshortcuts="E">Export</a>`
		retest   = ` <a class="btn secondary w128" href="/e/acme/retest/new">New retest</a>`
		finding  = ` <a class="btn primary w128" href="/e/acme/findings/new" aria-keyshortcuts="N">New finding</a> <a class="btn secondary w128" href="/e/acme/board?new=1">New lead</a>`
		lead     = ` <a class="btn secondary w128" href="/e/acme/findings/new">New finding</a> <a class="btn primary w128" href="/e/acme/board?new=1" hx-get="/e/acme/board?new=1" hx-target="#board" hx-swap="outerHTML" hx-push-url="true" aria-keyshortcuts="N">New lead</a>`
		noNew    = ` <button type="button" class="btn secondary w128" disabled>New finding</button>`
		noLead   = ` <button type="button" class="btn secondary w128" disabled>New lead</button>`
		reopen   = ` <form method="post" action="/e/acme/reopen"><button class="btn secondary w128">Reopen</button></form>`
		remove   = ` <a class="btn danger w128" href="/e/acme/delete">Delete</a>`
		director = "dora"
		tester   = "alice"
	)
	tabs := []string{"/e/acme", "/e/acme/overview", "/e/acme/report", "/e/acme/coverage", "/e/acme/settings", "/e/acme/board"}
	check := func(user, path, want string) {
		t.Helper()
		if h := strings.TrimSpace(headOf(user, path)); h != want {
			t.Errorf("%s as %s:\n got %s\nwant %s", path, user, h, want)
		}
	}
	for _, path := range tabs {
		last := finding
		if path == "/e/acme/board" {
			last = lead
		}
		check(director, path, export+retest+last)
		check(tester, path, export+last)
	}
	dora, _ := e.srv.Auth.Lookup("dora")
	if err := e.srv.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	for _, path := range tabs {
		check(director, path, export+retest+reopen+remove)
		check(tester, path, export+noNew+noLead)
	}
}

// The team board fits the window: only its lists scroll. Both panes were
// 760 px, so at 1440 x 900 the page scrolled 152 px. The board is the
// window less what stands above and below it: the top bar, main's top
// padding, the title (the heading's line, a gap and the line under it), a
// gap, the tabs and their line, a gap, and main's bottom padding; an
// archived engagement's bar and its gap come on top. With no lead open the
// thread pane shows a head with the muted "—" (as History's empty change
// panel), not a blank box.
func TestTeamBoardFitsWindow(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", "/e/acme/board", nil, nil).Body.String()
	if !strings.Contains(b, `<section class="tbthread empty" aria-label="Thread"><div class="tbhead"><div class="tbtitle"><h2 class="muted">—</h2></div></div></section>`) {
		t.Fatalf("empty thread pane:\n%s", between(b, `<div id="board"`, "</main>"))
	}
	css := styleSheet(t)
	above := css.px(t, ".topbar", "height") +
		css.box(t, "main", "padding")[0] +
		css.px(t, "h1", "font-size")*css.num(t, "h1", "line-height") +
		css.px(t, ".titlecol", "gap") +
		css.px(t, ".titlerow .sub", "min-height") +
		css.px(t, "main", "gap") +
		css.px(t, ".etab", "height") +
		css.px(t, ".etabs", "border-bottom") +
		css.px(t, "main", "gap") +
		css.box(t, "main", "padding")[2]
	if less := css.calcLess(t, ".tboard", "--tb-h"); math.Ceil(above) != less {
		t.Errorf("%g px stand above and below the board, its --tb-h takes %g px off the window", above, less)
	}
	above += css.px(t, ".archbar", "min-height") + css.px(t, "main", "gap")
	if less := css.calcLess(t, ".archbar ~ .tboard", "--tb-h"); math.Ceil(above) != less {
		t.Errorf("%g px stand above and below an archived board, its --tb-h takes %g px off the window", above, less)
	}
	css.want(t, ".tboard", "height: var(--tb-h)")
	css.want(t, ".tbthread", "height: var(--tb-h)")
	// what the sum takes for granted: one column, the bar on top, no margins
	css.want(t, ".topbar", "position: sticky", "top: 0", "z-index: 10")
	css.want(t, "main", "max-width: 1760px", "margin: 0 auto", "display: flex", "flex-direction: column")
	css.want(t, "h1", "margin: 0", "font-weight: 700")
	css.want(t, ".titlecol", "display: flex", "flex-direction: column")
	css.want(t, ".etabs", "display: flex", "border-bottom: 1px solid var(--line)")
	css.want(t, ".etab", "width: 160px")
	css.want(t, ".archbar", "padding: 0 16px", "display: flex", "align-items: center", "gap: 12px")
	// the empty thread pane is not padded and centred
	css.none(t, ".tbthread.empty")
}

// The Team panel's add row lines up with the table above it: the select
// starts where the User column's text does and ends where the Role
// column's does, Add stands under Remove. The select and Add took the
// generic margin of a panel's form children (.panel > form > *, 16 px 24
// px), so both sat inward and the row was 88 px high. With everyone on the
// team the select is disabled and shows the muted "—", not an empty box.
func TestTeamAddRowLinesUp(t *testing.T) {
	e := setup(t)
	rowOf := func() string {
		b := e.do(t, "dora", "GET", "/e/acme/settings", nil, nil).Body.String()
		return between(b, `<form class="inline flush addrow"`, "</form>")
	}
	r := rowOf()
	if !strings.Contains(r, `<select class="grow flush" name="user" aria-label="Add person" aria-keyshortcuts="A"><option value=`) || !strings.Contains(r, `<button class="btn primary sm w96 flush">Add</button>`) {
		t.Fatalf("add row with people to add:\n%s", r)
	}
	for _, u := range []string{"alice", "bob", "carol", "dora"} {
		e.do(t, "dora", "POST", "/e/acme/settings/team", url.Values{"user": {u}}, nil)
	}
	r = rowOf()
	// disabled, it gives up its key, so the ? list does not offer a (as the
	// board's disabled controls do)
	if !strings.Contains(r, `<select class="grow flush" name="user" aria-label="Add person" disabled><option>—</option></select>`) || !strings.Contains(r, `<button class="btn primary sm w96 flush" disabled>Add</button>`) {
		t.Fatalf("add row with everyone on the team:\n%s", r)
	}
	css := styleSheet(t)
	css.want(t, ".table td", "height: 52px", "padding: 0 16px")
	for _, sel := range []string{".table th.c-role", ".table th.c-state", ".table th.c-check", ".table th.c-svc"} {
		css.want(t, sel, "width: 152px")
	}
	for _, sel := range []string{".table th.c-act", ".table th.c-act2"} {
		css.want(t, sel, "width: 144px")
	}
	// 16: the User column's padding; 32 right: Add (96) ends 128 - 96 from
	// the Action column's start (16 in); 32 gap: Role's padding and Action's
	css.want(t, "form.addrow", "padding: 12px 32px 12px 16px", "gap: 32px", "border-top: 1px solid var(--line)", "background: var(--panel)")
	css.want(t, ".addrow select:disabled", "border-color: var(--line-soft)", "color: var(--off-fg)")
}

// Export's title row: Preview, Issue, Brands and Destinations are the title
// row's secondary buttons, each 128 px, as every other page's (Export, New
// retest, Cancel, Back). Preview was the only full-size ghost button of
// any page (pale border) and Destinations 152 px. Who may not issue or set up
// brands and destinations keeps three 128 px slots.
func TestExportHeadButtonsAlike(t *testing.T) {
	e := setup(t)
	e.srv.Export = &export.Runner{Dir: t.TempDir(), PandocPath: "pandoc"} // exporting on, no destinations yet
	b := e.do(t, "dora", "GET", "/e/acme/export", nil, nil).Body.String()
	h := between(b, `<div class="actions">`, "</div>")
	if !strings.Contains(h, `<button class="btn secondary w128" formaction="/e/acme/export/preview" formmethod="get" aria-keyshortcuts="P">Preview</button>
      <button class="btn secondary w128" formaction="/e/acme/export/issue" formmethod="get">Issue</button>
      <a class="btn secondary w128" href="/e/acme/export/brands">Brands</a>
      <a class="btn secondary w128" href="/e/acme/export/setup">Destinations</a>`) {
		t.Fatalf("director's export head:\n%s", h)
	}
	b = e.do(t, "alice", "GET", "/e/acme/export", nil, nil).Body.String()
	if h := between(b, `<div class="actions">`, "</div>"); !strings.Contains(h, `aria-keyshortcuts="P">Preview</button>
      <span class="slot w128"></span>
      <span class="slot w128"></span>
      <span class="slot w128"></span>`) {
		t.Fatalf("pentester's export head:\n%s", h)
	}
}
