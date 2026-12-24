package web

import (
	"slices"
	"strings"
	"testing"
)

// A file input looks like the app's fields. Restore's was the browser's
// own ("Choose file | No file chosen"): the stylesheet gave it the field's
// box (32 px, as Restore beside it) but nothing to its button, which kept
// the browser's grey and system font, sitting at the top of the box (a file
// input does not centre its content; the rule's Script input had 8 px of
// top padding for it). The button is now the field's left part, its full
// height, in the app's button type on the panel's grey with the field's
// line after it (as the Pattern field's "/" parts); the file's name stands
// beside it, centred with it. Both file inputs (Restore, a script rule's
// Script) drop the field's left padding for it.
func TestFileInputsLikeFields(t *testing.T) {
	e := setup(t)
	e.rules(t, styleRules, nil)
	if b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String(); !strings.Contains(b, `<input class="restorefile" type="file" name="backup"`) {
		t.Fatalf("restore panel:\n%s", between(b, `id="restore"`, "</form>"))
	}
	if b := e.do(t, "dora", "GET", "/admin/rules?new=1", nil, nil).Body.String(); !strings.Contains(b, `<div class="scriptrow"><span class="mono scriptname" title=""></span><input type="file" name="script"`) {
		t.Fatalf("script row:\n%s", between(b, `<div class="scriptrow">`, "</div>"))
	}
	css := styleSheet(t)
	for _, sel := range []string{"input:not([type=checkbox]):not([type=radio])", "select"} {
		css.want(t, sel, "height: 40px", "padding: 0 12px", "border: 1px solid var(--field-line)", "background: var(--bg)", "color: var(--text)", "font: 400 15px var(--sans)")
	}
	css.want(t, "::file-selector-button", "height: 100%", "margin: 0 12px 0 0", "padding: 0 12px", "border: 0", "border-right: 1px solid var(--field-line)",
		"background: var(--panel)", "color: var(--ink)", "font: 600 13px var(--sans)", "cursor: pointer")
	css.want(t, ".panel.sys .restorefile", "width: 280px", "height: 32px", "padding: 0", "flex: none", "align-self: center", "font-size: 13px")
	css.want(t, ".rf .scriptrow input[type=file]", "flex: 1", "width: auto", "padding: 0")
	if got := css.selectorsWith("file-selector-button"); len(got) != 1 {
		t.Errorf("style.css: more than one rule, or none, for the button of a file input: %q", got)
	}
	// a rule for what stands beside a file input is none for the input
	inputs := slices.DeleteFunc(css.selectorsWith("input[type=file]"), func(sel string) bool { return !strings.HasSuffix(sel, "input[type=file]") })
	if len(inputs) != 1 {
		t.Errorf("style.css: more than one rule, or none, for a file input: %q", inputs)
	}
}

// Admin › System: a wide stat takes the rest of its row. Wide stats were
// two cells (520 px) and always end their row, so Last prune and Data
// folder sat beside three empty columns (Data folder cut short) and
// Restore's Folder and Operations' Last operation beside one. The cells
// before them keep their 256 px places, so every row stays in line with
// the five-cell rows (M35); a row of plain cells is unchanged.
func TestSystemWideStatsFillTheirRow(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	wide := 0
	for _, row := range strings.Split(b, `<div class="stats">`)[1:] {
		row = row[:strings.Index(row, "\n    </div>")]
		if i := strings.Index(row, `<div class="st wide">`); i >= 0 {
			wide++
			if strings.Contains(row[i+1:], `<div class="st`) {
				t.Errorf("a wide stat before the end of its row:\n%s", row)
			}
		}
	}
	if wide != 5 {
		t.Fatalf("%d wide stats (By of Backup encryption, Last prune, Folder, Last operation, Data folder)", wide)
	}
	css := styleSheet(t)
	// a wide stat ends where five cells end (5 x 256 + 4 x 8), not at the
	// panel's edge, which moves with the window and the scrollbar
	css.want(t, ".stats", "display: flex", "gap: 8px", "max-width: 1312px")
	css.want(t, ".st", "width: 256px", "height: 72px", "flex: 0 1 256px")
	css.want(t, ".st.wide", "width: 520px", "flex: 1 1 520px")
}

// The final test's browser check: the bench's output keeps its scrollbar's
// room (scrollbar-gutter: stable), and its head's line and its table's
// header band stopped short of the panel's edge there, as New finding's
// lists' did. The box paints them into that room: the head's 1 px line
// under its 40 px, then the 44 px header (43 px band, 1 px line).
func TestBenchHeadRunsIntoScrollbarRoom(t *testing.T) {
	css := styleSheet(t)
	css.want(t, ".benchout", "background: linear-gradient(transparent 39px, var(--line) 39px, var(--line) 40px, var(--panel) 40px, var(--panel) 83px, var(--line) 83px, var(--line) 84px, transparent 84px) no-repeat")
	// what the band stands behind
	css.want(t, ".benchhead", "height: 40px")
	css.want(t, ".table th", "height: 44px")
}

// Review of the sweep fix: an empty value shows the muted dash, and a table
// with no rows its "—" row. The Rules table filtered to a level with no
// rules had only its head; the bench's Hits and the Checks table left an
// empty quote and section blank, where Run on engagement shows "—".
func TestRuleTablesEmptyValues(t *testing.T) {
	e := setup(t)
	e.rules(t, "- id: only-error\n  level: error\n  target: title\n  regex_forbid: zzz\n", nil)
	b := e.do(t, "dora", "GET", "/admin/rules?level=warning", nil, nil).Body.String()
	if rules := between(b, `<table class="table ruletable" data-arrows="focus">`, "</table>"); !strings.Contains(rules, `<tr class="emptyrow"><td colspan="6">—</td></tr>`) {
		t.Errorf("Rules filtered to none:\n%s", rules)
	}
	quote := `{{if .Quote}}<code>{{.Quote}}</code>{{else}}<span class="muted">—</span>{{end}}`
	where := `<td title="{{.Where}}">{{with .Where}}{{.}}{{else}}<span class="muted">—</span>{{end}}</td>`
	for file, n := range map[string]int{"admin.html": 2, "checks.html": 1} {
		src, err := templateFS.ReadFile("templates/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(string(src), quote); got != n {
			t.Errorf("%s: %d quote cells with the dash, want %d", file, got, n)
		}
		if !strings.Contains(string(src), where) {
			t.Errorf("%s: the section cell has no dash", file)
		}
	}
}

// Admin › Rules' test bench. Its fields stood 44 px in from the panel's
// side where the New rule panel beside it has them at 20: the bench's form
// is the panel's child (12 px 20 px, a compact panel's), and its own
// children took the generic margin of a panel's form children too (.panel
// > form > *, 16 px 24 px), as the Team add row's did; they are flush now,
// as there, and the form's 12 px gap stands between them, as between the
// rule's fields. Try (96 px) stood beside Run on engagement (176 px); side
// by side buttons share a width (Cancel and Save, the title rows), so Try
// is 176 too. The Hits table showed only its header before a run and after
// one with no hits; it shows the one empty row ("—"), as every table, and
// so does Run on engagement's.
func TestRuleBenchLikeTheRuleForm(t *testing.T) {
	e := setup(t)
	e.rules(t, styleRules, nil)
	b := e.do(t, "dora", "GET", "/admin/rules", nil, nil).Body.String()
	form := between(b, `<form class="benchform"`, "</form>")
	for _, want := range []string{
		`<label class="rf flush">Rule<select name="rule">`,
		`<div class="rgrid flush">`,
		`<div class="benchrun flush"><button class="btn secondary sm w176">Try</button><button class="btn primary sm w176" name="all" value="1">Run on engagement</button></div>`,
	} {
		if !strings.Contains(form, want) {
			t.Errorf("bench form lacks %s:\n%s", want, form)
		}
	}
	empty := `<tr class="emptyrow"><td colspan="4">—</td></tr>`
	if n := checkEmptyRows(t, "/admin/rules", b); n != 1 || !strings.Contains(between(b, `<div class="benchout flush" id="bench-out">`, "</table>"), empty) {
		t.Errorf("%d empty tables; Hits before a run:\n%s", n, between(b, `<div class="benchout flush" id="bench-out">`, "</table>"))
	}
	ref, err := e.srv.Store.CreateFinding("acme", "Missing HSTS header", e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	out := e.bench(t, "title-word", ref.Dir, false).Body.String()
	if !strings.Contains(out, `<span class="badge0">0</span>`) || !strings.Contains(out, empty) {
		t.Errorf("Hits after a run with none:\n%s", out)
	}
	css := styleSheet(t)
	css.want(t, ".panel > :not(.panelhead):not(table):not(.flush)", "margin: 16px 24px")
	css.want(t, ".panel > form > :not(.panelhead):not(table):not(input[type=hidden]):not(.flush)", "margin: 16px 24px")
	css.want(t, ".panel.compact > :not(.panelhead):not(.flush)", "margin: 12px 20px")
	css.want(t, ".rfields", "display: flex", "flex-direction: column", "gap: 12px")
	css.want(t, ".benchform", "display: flex", "flex-direction: column", "gap: 12px")
	css.want(t, ".benchrun", "display: flex", "justify-content: flex-end")
	css.want(t, ".w176", "width: 176px")
}

// Admin › Structure. Its four lists stood in a grid of three columns, so
// Report sections sat alone in a second row, two thirds of it empty; two
// columns hold the four, in their order, with no empty place (four to a
// row would leave an item 137 px, too narrow for "Executive summary").
// Each list's add row had its input 56 px wider than the items' above
// (and, in Severities, 20 px wider on the left too): after an item's input
// come the count (40) and ↑ ↓ × (32 each), 6 px apart, 160 px; after the
// add row's, Add (96) 8 px on, 104. Add is 152, so 8 + 152 makes 160 and
// it stands under the count and the three buttons; where items show a
// colour swatch (14, 6 on), the add row keeps its place empty.
func TestStructureListsFillTheGrid(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String()
	grid := between(b, `<div class="structgrid">`, `<section class="panel">`)
	if n := strings.Count(grid, `<section class="panel compact slist">`); n != 4 {
		t.Fatalf("%d lists:\n%s", n, grid)
	}
	for _, key := range []string{"section", "detail", "severity", "report"} {
		if !strings.Contains(grid, `<button class="btn secondary sm w152" name="op" value="add:`+key+`">Add</button>`) {
			t.Errorf("%s add row:\n%s", key, between(grid, `<input class="grow" name="new_`+key+`"`, "</div>"))
		}
	}
	if !strings.Contains(between(grid, "Severities", "</section>"), `<span class="sw seg-critical"></span>`) {
		t.Fatalf("severities show no swatch:\n%s", between(grid, "Severities", "</section>"))
	}
	css := styleSheet(t)
	css.want(t, ".structgrid", "display: grid", "grid-template-columns: repeat(2, minmax(0, 1fr))", "gap: 16px", "align-items: start")
	css.want(t, ".sitem", "min-height: 52px", "padding: 0 12px 0 16px", "display: flex", "align-items: center", "gap: 6px")
	css.want(t, ".sitem .sw", "width: 14px", "height: 14px")
	css.want(t, ".sused", "width: 40px", "flex: none")
	css.want(t, ".btn.icon.sm", "width: 32px")
	css.want(t, ".lock", "width: 32px", "height: 32px", "flex: none")
	css.want(t, ".sadd", "min-height: 56px", "padding: 0 12px 0 16px", "display: flex", "align-items: center", "gap: 8px")
	css.want(t, ".w152", "width: 152px")
	css.want(t, ".slist:has(.sitem .sw) .sadd", "padding-left: 36px")
}
