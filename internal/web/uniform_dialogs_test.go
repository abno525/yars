package web

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The button that confirms is red when something is lost by it: what a red
// button deletes, or text that is not saved. Any other question (Archive, Stop
// the upload, or a password or secret that a new one replaces) has a navy one.
func TestConfirmColour(t *testing.T) {
	app, keys := script(t, "app.js"), script(t, "keys.js")
	ask := jsFunc(t, app, "function yarsConfirm(text, ok, done, safe, no, calm) {", "\n}")
	wantAll(t, "yarsConfirm", ask, "b.className = 'btn ' + (calm ? 'save' : 'danger') + ' w128';")
	// a button asks in its own colour
	wantAll(t, "app.js", app,
		"function yarsCalm(el) {",
		"yarsConfirm(c.getAttribute('data-confirm'), c.textContent.trim(), function () { c.yarsConfirmed = true; c.click(); }, false, null, yarsCalm(c));",
		"yarsConfirm(q, ok, function () { if (sel) sel.value = chosen; evt.detail.issueRequest(true); }, typing, null, calm);")
	calm := jsFunc(t, app, "function yarsCalm(el) {", "\n}")
	wantAll(t, "yarsCalm", calm, "el.tagName === 'FORM' ? el.querySelector('button:not([type=button])') : el", "!b.classList.contains('danger')")
	stop := jsFunc(t, app, "yarsConfirm('Stop the upload?', 'Stop', function () {", ");\n    return;")
	if !strings.HasSuffix(stop, "}, true, function () { yarsChoiceBack(f); }, true") {
		t.Errorf("Stop the upload? is red:\n%s", stop)
	}
	// typed text is lost: red, wherever it is asked
	discard := regexp.MustCompile(`(?s)yarsConfirm\('Discard changes\?', 'Discard', .*?\);\n`)
	n := 0
	for _, js := range []string{app, keys} {
		for _, call := range discard.FindAllString(js, -1) {
			n++
			if strings.HasSuffix(call, ", true);\n") || strings.Contains(call, "yarsCalm") {
				t.Errorf("Discard changes? is not red:\n%s", call)
			}
		}
	}
	if n != 3 {
		t.Errorf("%d questions Discard changes?, want 3", n)
	}
	wantAll(t, "htmx:confirm", jsFunc(t, app, "document.addEventListener('htmx:confirm'", "\n});"),
		"var calm = yarsCalm(el) && q.indexOf('Discard') !== 0;")
}

// Cancel stands left of the action it cancels, on every page and in every
// dialog.
func TestCancelStandsLeft(t *testing.T) {
	cancel := regexp.MustCompile(`>Cancel</(?:a|button)>`)
	n := 0
	for _, f := range templateFiles(t) {
		src := templateText(t, f)
		for _, at := range cancel.FindAllStringIndex(src, -1) {
			if f == "checks.html" && strings.Contains(src[max(0, at[0]-200):at[0]], `id="checks-cancel"`) {
				continue // stops the run of the checks: it is the action
			}
			n++
			row := src[at[1]:]
			if end := strings.Index(row, "</div>"); end >= 0 {
				row = row[:end]
			}
			if !aButton.MatchString(row) {
				t.Errorf("%s: nothing stands right of Cancel: %s", f, src[max(0, at[0]-160):at[1]])
			}
		}
	}
	if n < 20 {
		t.Errorf("%d Cancel buttons: they are not found any more", n)
	}
}

// A page that makes something has Cancel and the button that makes it at the
// right of its title, both as wide.
func TestNewPagesHaveTheirButtonsInTheTitle(t *testing.T) {
	for f, action := range map[string]string{
		"new_engagement.html": "Create", "new_finding.html": "Create", "new_retest.html": "Create retest",
		"token_new.html": "Create token", "template_save.html": "Save template",
	} {
		src := templateText(t, f)
		// the title row's own box ends where the page's next part starts
		head := between(src, `<div class="titlerow">`, "\n</div>")
		if strings.Contains(src, "\n  <div class=\"titlerow\">") {
			head = between(src, `<div class="titlerow">`, "\n  </div>")
		}
		acts := between(head, `<div class="actions">`, "</div>")
		if acts == "" {
			t.Errorf("%s: no buttons in the title row:\n%s", f, head)
			continue
		}
		inOrder(t, f, acts, `<a class="btn secondary w128"`, ">Cancel</a>", ` w128"`, ">"+action+"</button>")
		if n := strings.Count(src, ">Cancel</a>"); n != 1 {
			t.Errorf("%s: Cancel is there %d times", f, n)
		}
	}
	if css := styleSheet(t); css.hasIn("", ".endrow") {
		t.Error("style.css: .endrow has no element any more")
	}
}

// Everything that opens under a button has one frame and one soft shadow,
// every dialog another, over one backdrop.
func TestOneFrameForMenusAndDialogs(t *testing.T) {
	css := styleSheet(t)
	for _, sel := range []string{".poplist", ".picker", ".bmenu", ".bdlg", ".tbmenu", ".tbdlg"} {
		css.want(t, sel, "border: 1px solid var(--ink)", "box-shadow: 0 6px 16px var(--menu-shadow)")
	}
	css.want(t, "dialog", "padding: 0", "border: 1px solid var(--ink)", "background: var(--surface)", "box-shadow: 0 16px 48px var(--dialog-shadow)")
	css.want(t, "dialog::backdrop", "background: var(--scrim)")
	for _, sel := range []string{"dialog.redact", "dialog.gotodlg", "dialog.keysdlg", "dialog.confirmdlg"} {
		css.never(t, sel, "border", "border-top", "box-shadow", "background")
		css.never(t, sel+"::backdrop", "background")
	}
	// the rows of a menu are as high in each
	for _, sel := range []string{".bmenu > button", ".tbmenu > button", ".poplist li", ".pop.more .poplist a", ".pop.more .poplist button"} {
		css.want(t, sel, "height: 36px")
	}
	for _, token := range []string{"--float-shadow", "--redact-scrim"} {
		if css.hasToken(token) {
			t.Errorf("style.css: %s is not used any more", token)
		}
	}
}

// hasToken reports whether a rule sets the custom property name.
func (c *cssSheet) hasToken(name string) bool {
	return slices.ContainsFunc(c.rules, func(r cssRule) bool {
		return slices.ContainsFunc(r.decls, func(d cssDecl) bool { return d.prop == name })
	})
}
