package web

import (
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

// R2: the retest result radios save on a click, Space or Enter only, not
// when the arrow keys move the selection (as K10's selects).
func TestRetestRadiosActOnChoiceOnly(t *testing.T) {
	b, _ := os.ReadFile("templates/retest.html")
	form := regexp.MustCompile(`<form class="seg fill n5 result-seg"[^>]*>`).FindString(string(b))
	if form == "" || strings.Contains(form, `hx-trigger="change"`) || !strings.Contains(form, `hx-trigger="yars:choose"`) {
		t.Fatalf("result form: %s", form)
	}
	if !strings.Contains(string(b), `<input type="radio" data-choose name="result" value="{{.Code}}"`) {
		t.Fatal("result radios not marked data-choose")
	}
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	// P5: a keyboard save puts the focus back on the saved radio on the
	// page the save reloads (HX-Refresh)
	for _, want := range []string{"input[type=radio][data-choose]", "e.key === ' '", "defaultChecked", "ArrowDown", "yarsRadioFocus", "sessionStorage.setItem(yarsRadioFocus", "DOMContentLoaded"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	// the CVSS calculator buttons keep acting at once
	cv, _ := os.ReadFile("templates/cvss.html")
	if strings.Contains(string(cv), `type="radio" data-choose`) {
		t.Fatal("CVSS calculator radios changed")
	}
}

// K10: the engagement picker and the severity selects (CVSS panel, lead
// severity, admin role) do not act when the value changes: moving through
// the options with the keyboard would fire them. They act on an explicit
// choice (a click or Enter, app.js yarsChoose).
func TestSelectsActOnChoiceOnly(t *testing.T) {
	e := setup(t)
	page := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	pick := regexp.MustCompile(`<select name="eng"[^>]*>`).FindString(page)
	if pick == "" || strings.Contains(pick, "onchange") || !strings.Contains(pick, "data-choose") {
		t.Fatalf("engagement picker: %s", pick)
	}
	sev := regexp.MustCompile(`(?s)<form class="sevform"[^>]*>.*?<select name="severity"[^>]*>`).FindString(page)
	if sev == "" || strings.Contains(sev, `hx-trigger="change"`) || !strings.Contains(sev, `hx-trigger="yars:choose"`) || !strings.Contains(sev, "data-choose") {
		t.Fatalf("severity select: %s", sev)
	}
	users := e.do(t, "dora", "GET", "/admin/users", nil, nil).Body.String()
	if role := regexp.MustCompile(`<select name="role"[^>]*>`).FindString(users); strings.Contains(role, "onchange") || !strings.Contains(role, "data-choose") {
		t.Fatalf("role select: %s", role)
	}
	tb, _ := os.ReadFile("templates/team_board.html")
	if tbsev := regexp.MustCompile(`<form class="tbsev"[^>]*>`).FindString(string(tb)); !strings.Contains(tbsev, `hx-trigger="yars:choose"`) {
		t.Fatalf("lead severity: %s", tbsev)
	}
	// no select anywhere acts on change by itself (the rules bench's
	// engagement select only loads its finding list)
	ents, _ := os.ReadDir("templates")
	for _, en := range ents {
		b, _ := os.ReadFile("templates/" + en.Name())
		for _, sel := range regexp.MustCompile(`<select[^>]*>`).FindAllString(string(b), -1) {
			if strings.Contains(sel, "onchange") || (strings.Contains(sel, `hx-trigger="change"`) && !strings.Contains(sel, "/admin/rules/bench/findings")) {
				t.Errorf("%s: %s", en.Name(), sel)
			}
		}
	}
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	for _, want := range []string{"select[data-choose]", "e.key === 'Enter'", "data-keyed", "yars:choose", "e.altKey", "defaultSelected",
		"if (sel.hasAttribute('hx-post')) { htmx.trigger(sel, 'yars:choose'); return; }"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	// the CVSS editor's severity draws the editor again, in a form that Save
	// sends: the select asks for itself, not its form
	ed := e.do(t, "alice", "GET", fshort+"/cvss/edit", nil, nil).Body.String()
	if tag := tagOf(ed, "cvss-severity"); !strings.Contains(tag, " data-choose") || !strings.Contains(tag, ` hx-trigger="yars:choose"`) || !strings.Contains(tag, ` hx-post="`+fshort+`/cvss/calc"`) {
		t.Errorf("the editor's severity: %s", tag)
	}
	// so does the CVSS version on Structure
	st := e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String()
	if tag := tagOf(st, "cvss-version"); !strings.Contains(tag, " data-choose") || !strings.Contains(tag, ` hx-trigger="yars:choose"`) || !strings.Contains(tag, ` hx-post="/admin/structure"`) {
		t.Errorf("the CVSS version: %s", tag)
	}
	// the severity form still works when chosen
	if rec := e.do(t, "alice", "POST", fpath+"/severity", url.Values{"severity": {"high"}}, nil); rec.Code != 200 {
		t.Fatalf("severity save %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", "/go?eng=acme", nil, nil); rec.Code != 303 && rec.Code != 302 {
		t.Fatalf("picker target %d", rec.Code)
	}
}

// A pick in the CVSS calculator draws it again, with a reason row more or
// less under the metrics. The browser's scroll anchoring would hold the
// panels below and move the metrics on the screen, so it is off for that
// swap. Only the text is checked here; the scrolling runs in a browser.
func TestCalculatorStaysInPlace(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "the calculator's swap", jsFunc(t, js, "function yarsCalcHold(evt)", "\n}\n"),
		`/\/cvss\/calc$/.test(p.requestPath)`, "yarsNoAnchor();")
	wantAll(t, "the anchoring switch", jsFunc(t, js, "function yarsNoAnchor()", "\n}\n"), "overflowAnchor = 'none'", "overflowAnchor = ''")
	wantAll(t, "app.js", js, "document.addEventListener('htmx:beforeSwap', yarsCalcHold);")
}

// A panel's editor that is saved or cancelled from one of its text boxes
// leaves the panel on the screen, and a Save refused with its message out of
// view takes the focus to the editor's top. Only the text is checked here;
// the scrolling runs in a browser.
func TestAnsweredEditorStaysOnScreen(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "the swap of an open editor", jsFunc(t, js, "function yarsPanelHold(evt)", "\n}\n"),
		`t.matches('[data-kpanel].editing')`, `/\/cvss\/calc$/.test(p.requestPath)`, "t.classList.add('noanchor')", "x.yarsPanel = t.id")
	wantAll(t, "style.css", e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String(), ".panel.noanchor { overflow-anchor: none; }")
	wantAll(t, "the panel after it", jsFunc(t, js, "function yarsPanelSeen(evt)", "\n}\n"),
		"p.querySelector('p.error')", "!yarsOnScreen(err)", "yarsFirstField(p)", "p.scrollIntoView({block: 'nearest', behavior: 'instant'})")
	wantAll(t, "app.js", js, "document.addEventListener('htmx:beforeSwap', yarsPanelHold);", "document.addEventListener('htmx:afterSettle', yarsPanelSeen);")
}

// Ctrl+S and Ctrl+Shift+S save with the focus still on the select, and a
// draft is written meanwhile: a value only moved to with the keys is put
// back before a save reads the form, and no draft keeps it. The keys of a
// shortcut do not mark a value just picked as moved to. Only the text is
// checked here; the keys run in a browser.
func TestUnchosenSelectIsNotSaved(t *testing.T) {
	e := setup(t)
	app := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	keys := e.do(t, "alice", "GET", "/static/keys.js", nil, nil).Body.String()
	before := func(what, fn, first, then string) {
		t.Helper()
		if i, j := strings.Index(fn, first), strings.Index(fn, then); i < 0 || j < i {
			t.Errorf("%s: %q does not come before %q:\n%s", what, first, then, fn)
		}
	}
	before("Ctrl+S", jsFunc(t, keys, "function yarsSave()", "\n}\n"), "yarsUnkeyed(form);", "btn.click();")
	before("Save all", jsFunc(t, app, "if (!btn || btn.id !== 'save-all') return;", "\n});"), "yarsUnkeyed(form);", "new FormData(form)")
	wantAll(t, "yarsUnkeyed", jsFunc(t, app, "function yarsUnkeyed(scope)", "\n}\n"), "select[data-choose][data-keyed]", "removeAttribute('data-keyed')", "yarsSelectReset(s);")
	wantAll(t, "a draft's value", jsFunc(t, app, "function yarsDraftValue(el)", "\n}\n"), "el.hasAttribute('data-keyed') ? el.options[yarsSelectHeld(el)].value : el.value")
	wantAll(t, "yarsDraftWrite", jsFunc(t, app, "function yarsDraftWrite(form", "\n}\n"), "f[el.name] = yarsDraftValue(el);")
	wantAll(t, "app.js", app, "e.key !== 'Control' && e.key !== 'Meta' && !((e.ctrlKey || e.metaKey) && e.key.length === 1)")
}
