package web

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/chat"
)

// Confirmations are the page's own dialog, not the browser's: Discard
// changes?, hx-confirm (Clear vector, Take theirs) and data-confirm (Delete
// template, Archive) all open #confirm; the browser's is only the fallback
// of a page without it.
func TestConfirmIsInApp(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	d := between(b, `<dialog id="confirm"`, "</dialog>")
	for _, w := range []string{` class="confirmdlg" aria-labelledby="confirm-text">`, `<form method="dialog">`, `<p id="confirm-text" data-confirm-text></p>`,
		`<button value="cancel" class="btn secondary w128">Cancel</button>`, `<button value="ok" class="btn danger w128" data-confirm-ok>OK</button>`} {
		if !strings.Contains(d, w) {
			t.Errorf("the dialog lacks %s:\n%s", w, d)
		}
	}
	app := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	if n := strings.Count(app, "window.confirm("); n != 1 {
		t.Errorf("window.confirm used %d times", n)
	}
	for _, w := range []string{"function yarsConfirm(text, ok, done, safe, no)", "evt.detail.issueRequest(true); }, typing);",
		"q = 'Discard changes?'", "evt.detail.question", "yarsConfirm(c.getAttribute('data-confirm')"} {
		if !strings.Contains(app, w) {
			t.Errorf("app.js lacks %s", w)
		}
	}
	// a click outside does not close it (the second click of a double-click
	// on Archive would)
	if strings.Contains(app, "d.open && evt.target === d) d.close()") {
		t.Error("a click on the backdrop closes the dialog")
	}
	// a form's submit button asks with data-confirm (htmx reads hx-confirm
	// from the form only, and the dialog's focus would drop the button from
	// the request): Clear vector
	src, _ := templateFS.ReadFile("templates/cvss.html")
	if !strings.Contains(string(src), `value="clear" data-confirm="Remove the CVSS vector?">Clear vector</button>`) {
		t.Error("Clear vector does not ask")
	}
	if css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String(); !strings.Contains(css, "dialog.confirmdlg {") {
		t.Error("no style for the dialog")
	}
}

// Possible duplicates on the keyboard (the finding page's side column): the
// arrows step through its rows and the comments, top to bottom, and Enter on
// a picked duplicate opens its Merge; l still goes to the chat. The new
// finding page's list takes no keys.
func TestDupsKeys(t *testing.T) {
	e := setup(t)
	if _, err := e.srv.Store.CreateFinding("acme", "SQL injection", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "dora", "GET", fpath, nil, nil).Body.String()
	d := between(b, `<section class="panel compact dups" id="dups"`, "</section>")
	for _, w := range []string{` data-kpanel="side">`, `<tr id="dup-F-002" data-pick>`, `data-merge>Merge</a>`} {
		if !strings.Contains(d, w) {
			t.Errorf("the duplicates lack %s:\n%s", w, d)
		}
	}
	if nb := between(e.do(t, "alice", "GET", "/e/acme/findings/new?title=SQL+injection", nil, nil).Body.String(), "<main>", "</main>"); strings.Contains(nb, "data-kpanel") || strings.Contains(nb, "data-pick") {
		t.Error("the new finding page's duplicates take keys")
	}
	js := e.do(t, "alice", "GET", "/static/keys.js", nil, nil).Body.String()
	for _, w := range []string{"'#chat-list .thread[data-thread], #dups tr[data-pick]'", "var mg = t ? t.querySelector('[data-merge]') : null;",
		"document.querySelector('#chat[data-kpanel=\"side\"]')", "function yarsThreadPick(t)",
		// with nothing picked, the first step starts in the selected panel
		"var own = list.filter(function (x) { return s && s.contains(x); });",
		// l leaves a duplicate picked behind
		"if (t && !s.contains(t)) yarsThreadMark(null);"} {
		if !strings.Contains(js, w) {
			t.Errorf("keys.js lacks %s", w)
		}
	}
	if css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String(); !strings.Contains(css, "#dups tr[data-tsel] > td { background: var(--mark-bg); }") {
		t.Error("a picked duplicate is not tinted")
	}
	if !strings.Contains(b, `<div class="krow" data-keys-if="#dups [data-merge]"><dt><kbd>Enter</kbd></dt><dd>Merge into the picked duplicate</dd></div>`) {
		t.Error("the ? list lacks Enter on a duplicate")
	}
}

// The chat on the keyboard: with the chat selected, j k ↓ ↑ pick a comment
// (a thread, tinted as a list row), r resolves it, and any key no shortcut
// takes starts its reply (a new message with none picked); ↓ ↑ with nothing
// selected pick the first panel; Shift+L hides or shows the chat, and Ctrl+H
// is the browser's own again (its History).
func TestChatKeys(t *testing.T) {
	e := setup(t)
	m, err := e.srv.Store.PostChat("acme", fdir, chat.Message{Text: "why?"}, wBob)
	if err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	if !strings.Contains(b, `<div class="thread" id="t-`+m.ID+`" data-thread="`+m.ID+`">`) {
		t.Errorf("the thread is not marked:\n%s", between(b, `id="chat-list"`, "</form>"))
	}
	if !strings.Contains(b, `data-chat-toggle aria-controls="side" aria-expanded="true" aria-keyshortcuts="Shift+L">`) {
		t.Error("the chat toggle lacks Shift+L")
	}
	if strings.Contains(b, "Control+H") || strings.Contains(b, "Ctrl+H") {
		t.Error("the page still names Ctrl+H")
	}
	js := e.do(t, "alice", "GET", "/static/keys.js", nil, nil).Body.String()
	for _, w := range []string{"function yarsThreadStep(d)", "case 'J': return side ? yarsThreadStep(1) || true : yarsStep(1);", "case 'K': return side ? yarsThreadStep(-1) || true : yarsStep(-1);",
		"case 'ArrowDown': return side ? yarsThreadStep(1) : yarsArrowStep(1);", "case 'ArrowUp': return side ? yarsThreadStep(-1) : yarsArrowStep(-1);",
		// past the first or last panel ↓ ↑ scroll the page: the Overview tab
		// has one panel, which can be higher than the window
		"if (i >= 0 && (i + d < 0 || i + d >= list.length)) return false;",
		"function yarsResolveKey()", "if (key === 'R' && (yarsResolveKey() || yarsThread()))", "function yarsWrite(evt)", "yarsFire(key) || yarsBulkFire(key) || yarsWrite(evt)",
		// Shift+L is a single key as the others: after the guard (never in a
		// field or under a dialog), and hiding the selected chat goes back
		// to the panel it was entered from
		"function yarsChatKey()", "if (key === 'Shift+L' && yarsChatKey()) { evt.preventDefault(); return; }",
		// a hidden panel is not selected: keys never act in a hidden chat
		"return p && p.hasAttribute('data-kpanel') && p.getClientRects().length > 0 ? p : null;",
		// in the chat j k h are its own, even with nothing to step to
		"case 'H': return yarsChatTo(false) || yarsBack() || side;"} {
		if !strings.Contains(js, w) {
			t.Errorf("keys.js lacks %s", w)
		}
	}
	// nothing of YARS takes Ctrl+H from the browser
	if strings.Contains(js, "Control+H") {
		t.Error("keys.js still handles Control+H")
	}
	if i, j := strings.Index(js, "if (key === 'Shift+L' && yarsChatKey())"), strings.Index(js, "// single keys and Shift+key: never into a field"); i < j {
		t.Error("Shift+L is handled before the typing guard")
	}
	if css := e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String(); !strings.Contains(css, "#chat-list .thread[data-tsel] { background: var(--mark-bg); }") {
		t.Error("a picked comment is not tinted")
	}
	g := between(b, `data-keys-group="chat"`, "</section>")
	for _, w := range []string{`<div class="krow" data-keys-if="#chat-list .thread, #dups [data-pick]"><dt><kbd>j</kbd><kbd>k</kbd><kbd>↓</kbd><kbd>↑</kbd></dt><dd>Next or previous comment or duplicate</dd></div>`,
		`<div class="krow" data-keys-if="#chat-list .thread-tools [name=resolves]"><dt><kbd>r</kbd></dt><dd>Resolve the comment</dd></div>`,
		`<div class="krow" data-keys-if="#chat-text"><dt><kbd>Other keys</kbd></dt><dd>Write a reply</dd></div>`,
		`<div class="krow" data-keys-for="Shift+L"><dt><kbd>Shift+L</kbd></dt><dd>Hide or show the chat</dd></div>`} {
		if !strings.Contains(g, w) {
			t.Errorf("the Chat group lacks %s:\n%s", w, g)
		}
	}
}

// h and Ctrl+C hide the chat, s shows it. Ctrl+C works in an open editor's
// field too, so it is taken before the typing guard; with text selected it
// stays Copy. The ? list names the three, and ← alone as the way back from
// the chat to the panel.
func TestChatHideAndShowKeys(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	js := e.do(t, "alice", "GET", "/static/keys.js", nil, nil).Body.String()
	wantAll(t, "keys.js", js,
		"function yarsChatTo(show) { return yarsChatHidden() === show && yarsChatKey(); }",
		"case 'H': return yarsChatTo(false) || yarsBack() || side;",
		"case 'ArrowLeft': return side && yarsBack();",
		"if (key === 'S' && yarsChatTo(true)) { evt.preventDefault(); return; }",
		// a field in the hidden chat does not keep focus
		"if (a && a.closest && a.closest('#side')) a.blur();")
	guard := strings.Index(js, "// single keys and Shift+key: never into a field")
	i := strings.Index(js, "if (key === 'Control+C') {")
	if i < 0 || i > guard {
		t.Fatalf("Ctrl+C at %d, the typing guard at %d", i, guard)
	}
	wantAll(t, "the Ctrl+C branch", between(js[i:], "if (key === 'Control+C') {", "if (key === 'Control+Enter') {"),
		"if (yarsKeysOff() || evt.repeat || evt.isComposing || evt.defaultPrevented || document.querySelector('dialog[open]')) return;",
		"if (!yarsMarked() && yarsChatTo(false)) evt.preventDefault();")
	wantAll(t, "yarsMarked", jsFunc(t, js, "function yarsMarked()", "\n}\n"),
		"a.selectionStart !== a.selectionEnd", "!s.isCollapsed")
	// the panel typed in, else the selected one, stays where it is on the
	// screen (only the text is checked here; the scrolling runs in a browser)
	wantAll(t, "yarsChatKey", jsFunc(t, js, "function yarsChatKey()", "\n}\n"),
		"a.closest('.finding-main [data-kpanel]')", "if (held) yarsNoAnchor();",
		"window.scrollBy({top: held.getBoundingClientRect().top - at.top, behavior: 'instant'});")
	if s := strings.Index(js, "if (key === 'S' && yarsChatTo(true))"); s < guard || s > strings.Index(js, "yarsRowFire(key) || yarsFire(key)") {
		t.Error("s is not between the typing guard and the page's other keys")
	}
	wantAll(t, "the Chat group", between(b, `data-keys-group="chat"`, "</section>"),
		`<div class="krow" data-keys-if="[data-chat-toggle]"><dt><kbd>h</kbd></dt><dd>Hide the chat</dd></div>`,
		`<div class="krow" data-keys-if="[data-chat-toggle]"><dt><kbd>Ctrl+C</kbd></dt><dd>Copy, else hide the chat</dd></div>`,
		`<div class="krow" data-keys-if="[data-chat-toggle]"><dt><kbd>s</kbd></dt><dd>Show the chat</dd></div>`)
	wantAll(t, "the Finding page group", between(b, `data-keys-group="finding"`, "</section>"),
		`<div class="krow" data-keys-if="#chat"><dt><kbd>←</kbd></dt><dd>Back to the panel</dd></div>`)
}
