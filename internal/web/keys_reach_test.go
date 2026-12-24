package web

import (
	"net/url"
	"strings"
	"testing"
)

func keysJS(t *testing.T, e *env) string {
	t.Helper()
	return e.do(t, "alice", "GET", "/static/keys.js", nil, nil).Body.String()
}

func templateText(t *testing.T, name string) string {
	t.Helper()
	src, err := templateFS.ReadFile("templates/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(src)
}

// A step in a list shows the whole row, not its link alone. With no row
// focused it goes on from the page's current one: the change History has open,
// the target Merge has picked, the destination that is edited.
func TestRowStepShowsRow(t *testing.T) {
	e := setup(t)
	js := keysJS(t, e)
	wantAll(t, "keys.js", js, "function yarsRowShow(nav)", "(nav.closest('tr') || nav).scrollIntoView({block: 'nearest'})")
	wantAll(t, "yarsRowStep", jsFunc(t, js, "function yarsRowStep(d)", "\n}\n"), "if (i < 0) i = rows.findIndex(yarsRowCurrent);", "yarsRowTake(to)", "yarsRowShow(to)")
	wantAll(t, "yarsRowCurrent", jsFunc(t, js, "function yarsRowCurrent(nav)", "\n}\n"), "nav.matches('a.on, [aria-current], input[type=radio]:checked')")
	// the row a reload gives back too
	wantAll(t, "keys.js", js, "if (!document.querySelector('.once')) yarsRowShow(el);")
}

// Merge and Move: j k and the arrows pick the target, and Merge or Move stays
// in reach however long the list is.
func TestTargetKeys(t *testing.T) {
	e := setup(t)
	js := keysJS(t, e)
	for _, c := range [][2]string{{"merge.html", `<input type="radio" name="into" data-nav `}, {"move.html", `<input type="radio" name="to" data-nav `}} {
		wantAll(t, c[0], templateText(t, c[0]), c[1], `<table class="table tpltable mtable flush" data-arrows>`, `<div class="titlerow stick">`)
	}
	wantAll(t, "yarsRowTake", jsFunc(t, js, "function yarsRowTake(nav, still)", "\n}\n"), "nav.focus({preventScroll: true})", "if (nav.type === 'radio' && !nav.checked) nav.click();")
	wantAll(t, "yarsPick", jsFunc(t, js, "function yarsPick(t)", "\n}\n"), "input[type=radio][data-nav]")
	styleSheet(t).want(t, ".titlerow.stick", "position: sticky", "top: 64px", "background: var(--bg)")
}

// Export and New retest: j k x and the arrows, the arrows from a row only, in
// both tables of Export. History has the arrows too.
func TestPickTableKeys(t *testing.T) {
	e := setup(t)
	if n := strings.Count(templateText(t, "export.html"), `<table class="table stable picktable flush" data-arrows="focus">`); n != 2 {
		t.Errorf("%d tables of Export take the arrows", n)
	}
	wantAll(t, "new_retest.html", templateText(t, "new_retest.html"), `<table class="table stable picktable flush" data-arrows="focus">`, `name="finding" value="{{.Dir}}" data-nav id=`)
	wantAll(t, "history.html", templateText(t, "history.html"), `<div class="evlist flush" data-arrows="focus">`)
	wantAll(t, "yarsArrowKey", jsFunc(t, keysJS(t, e), "function yarsArrowKey(evt, key)", "\n}\n"), "if (!row || !row.closest('[data-arrows=focus]')) return false;")
}

// Enter on a panel whose only button is Edit opens its editor.
func TestEnterEdits(t *testing.T) {
	e := setup(t)
	wantAll(t, "yarsEnter", jsFunc(t, keysJS(t, e), "function yarsEnter()", "\n}\n"), "if (!bs.length) return yarsEdit();")
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	wantAll(t, "the ? list", b, `<dt><kbd>Enter</kbd></dt><dd>The panel's button, else Edit</dd>`, `<h3 class="gh">Panels</h3>`)
}

// With no panel selected, j starts at the one on screen, not at the top.
func TestStepStartsOnScreen(t *testing.T) {
	e := setup(t)
	js := keysJS(t, e)
	wantAll(t, "yarsStep", jsFunc(t, js, "function yarsStep(d)", "\n}\n"), "if (i < 0) { yarsSelect(yarsPanelHere(list), true); return true; }")
	wantAll(t, "yarsPanelHere", jsFunc(t, js, "function yarsPanelHere(list)", "\n}\n"), "list.filter(yarsOnScreen)[0]", "|| list[0]")
}

// Esc from a search that / opened goes back to the row it was opened from.
func TestSearchGivesRowBack(t *testing.T) {
	e := setup(t)
	js := keysJS(t, e)
	wantAll(t, "yarsSlash", jsFunc(t, js, "function yarsSlash()", "\n}\n"), "yarsSlashRow = yarsRowOf(document.activeElement);")
	wantAll(t, "yarsRowBack", jsFunc(t, js, "function yarsRowBack()", "\n}\n"), "rows.indexOf(from) < 0", "r.getAttribute('href') === from.getAttribute('href')", "yarsRowTake(to, true)")
	wantAll(t, "yarsEscape", jsFunc(t, js, "function yarsEscape()", "\n}\n"), "yarsLeave(a)")
	wantAll(t, "yarsLeave", jsFunc(t, js, "function yarsLeave(a)", "\n}\n"), "a.blur();", "if (a.type === 'search') yarsRowBack();")
}

// Order of findings: Save stays on screen, and Ctrl+S saves from a move button
// or after a drag.
func TestOrderSaveInReach(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", "/e/acme/report", nil, nil).Body.String()
	wantAll(t, "the panel", between(b, `id="order"`, "</section>"), `name="op" value="save" aria-keyshortcuts="Control+S"`)
	styleSheet(t).want(t, ".orderpanel .pfoot", "position: sticky", "bottom: 0")
	wantAll(t, "yarsSave", jsFunc(t, keysJS(t, e), "function yarsSave()", "\n}\n"), "var order = document.querySelector('form[data-order][data-unsaved]');",
		"if (order && (!yarsTyping(a) || order.contains(a))) {")
}

// The tables of Admin and Export have the keys their like have: e edits a
// destination or a brand, r revokes a token, Ctrl+S saves the structure.
func TestAdminRowKeys(t *testing.T) {
	for f, id := range map[string]string{"export_setup.html": "row-dest-{{.ID}}", "brands.html": "row-brand-{{.ID}}"} {
		src := templateText(t, f)
		wantAll(t, f, src, `{{if .Editing}} class="editing"{{end}} data-rowkeys>`, `data-nav id="`+id+`" aria-keyshortcuts="E">Edit</a>`)
		// the page with the form of one that is edited opens in the form
		wantAll(t, f, src, `<input name="name" value="{{.Name}}" required{{if not .New}} autofocus{{end}}>`)
	}
	admin := templateText(t, "admin.html")
	wantAll(t, "Admin's tokens", between(admin, `{{define "admin_tokens"}}`, `{{define "admin_rules"}}`), `<table class="table stable tokentable" data-arrows="focus">`, "<tr data-rowkeys>",
		`tabindex="0" data-nav id="row-token-{{.ID}}"`, `aria-keyshortcuts="R">Revoke</button>`)
	wantAll(t, "Structure", admin, `<button class="btn save w128" name="op" value="save" aria-keyshortcuts="Control+S">Save</button>`)
}

// A save that runs into a conflict keeps the buttons that end it in view: the
// focus is on the first of them, which changes nothing, not in the text below.
func TestConflictFocus(t *testing.T) {
	e := setup(t)
	open := e.do(t, "bob", "GET", fpath+"/s/Impact/edit", nil, nil).Body.String()
	if !strings.Contains(between(open, "<textarea", ">"), "autofocus") {
		t.Fatalf("the open editor has no autofocus:\n%s", open)
	}
	b := e.do(t, "bob", "POST", fpath+"/s/Impact", url.Values{"base": {"0000000000000000"}, "body": {"mine"}}, nil).Body.String()
	if !strings.Contains(b, `class="cbar flush"`) {
		t.Fatalf("no conflict:\n%s", b)
	}
	if strings.Contains(between(b, "<textarea", ">"), "autofocus") || strings.Count(b, " autofocus") != 1 {
		t.Error("the text takes the focus")
	}
	wantAll(t, "the conflict", between(b, `class="cbar flush"`, "</div>\n    </div>"), ` autofocus>Show diff</button>`)
}

// c leaves the page where it is when the message field is on screen, and Edit
// all gives the focus once every editor is there: the selected panel's.
func TestFocusKeepsPlace(t *testing.T) {
	e := setup(t)
	app := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "yarsComment", jsFunc(t, app, "function yarsComment(section)", "\n}\n"), "txt.focus({preventScroll: true});", "scrollIntoView({block: 'nearest', behavior: 'smooth'})")
	wantAll(t, "Edit all", app, "yarsAllLeft++;", "if (--yarsAllLeft > 0) return;",
		// the editors above it open too: the selected panel stays in its place
		"window.scrollBy({top: sel.getBoundingClientRect().top - yarsAllTop, behavior: 'instant'});")
}

// The ? list says what Ctrl+S does on this page: Search only where one is.
func TestCtrlSHelp(t *testing.T) {
	e := setup(t)
	wantAll(t, "the ? list", e.do(t, "alice", "GET", fpath, nil, nil).Body.String(),
		`<div class="krow" data-keys-if="#fq, #sq, #tb-q, #tpl-q, #sc-q"><dt><kbd>Ctrl+S</kbd></dt><dd>Save the form, else Search</dd></div>`,
		`<div class="krow" data-keys-if="body:not(:has(#fq, #sq, #tb-q, #tpl-q, #sc-q))"><dt><kbd>Ctrl+S</kbd></dt><dd>Save the form</dd></div>`)
}
