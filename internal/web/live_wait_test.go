package web

import (
	"strings"
	"testing"
)

// One function tells whether a part that refreshes itself is in use, and every
// hold asks it: the one before a request (the findings list, the Inbox) and the
// one before a swap. Text in a closed panel is no use of the part. No test runs
// the scripts: these are pins of their text.
func TestOnePlaceTellsWhatIsInUse(t *testing.T) {
	js := script(t, "app.js")
	busy := jsFunc(t, js, "function yarsBusy(t) {", "\n}\n")
	wantAll(t, "yarsBusy", busy,
		"if (t.contains(yarsComposing)) return true;", // whatever the part
		"case 'findings': return !yarsListIdle();", "case 'inbox-live': return !yarsInboxIdle();", "case 'board': return !yarsBoardIdle(t)",
		// a button whose request is out would not hear the answer once it is gone
		"case 'attachments': return yarsAsking || !!t.querySelector('.htmx-request');", "case 'chat-list': return yarsAsking || !!t.querySelector('.htmx-request')",
		"details[open], .wfpanel:not([hidden]), .htmx-request", "details[open] .dismissrow:not([hidden]), .htmx-request")
	wantAll(t, "yarsTypedIn", jsFunc(t, js, "function yarsTypedIn(t) {", "\n}\n"), "return !i.closest('[hidden]') && (i.value !== '' || i === document.activeElement);")
	if strings.Contains(js, "closest('.msg-edit[hidden]')") {
		t.Error("a closed reason panel with text counts as typed in")
	}
	ask := jsFunc(t, js, "// The findings list and the Inbox's queues are not even asked for while in use.", "\n});")
	inOrder(t, "before the request", ask, "el.id !== 'findings' && el.id !== 'inbox-live'", "!yarsLive(", "if (!yarsBusy(el)) return;", "evt.preventDefault();", "yarsWait(el.id);")
	hold := jsFunc(t, js, "// A part that fetched itself again is not swapped while in use.", "\n});")
	inOrder(t, "before the swap", hold, "if (cfg.elt === t && cfg.verb === 'get') {", "if (yarsBusy(t)) {", "evt.detail.shouldSwap = false;", "yarsWait(t.id);", "return;",
		// the user's own request brings what waited along
		"yarsWaiting = yarsWaiting.filter(")
	if n := strings.Count(js, "evt.detail.shouldSwap = false;"); n != 2 {
		t.Errorf("a swap is held in %d places, want the one hold (and its search box)", n)
	}
}

// What was held is asked for again when the part is not in use any more, once,
// and not between the press and the click of a mouse.
func TestWhatWaitedIsAskedForAgain(t *testing.T) {
	js := script(t, "app.js")
	again := jsFunc(t, js, "function yarsWaitingAgain() {", "\n}\n")
	inOrder(t, "yarsWaitingAgain", again, "if (yarsPressed || yarsLeaving) return;", "yarsWaiting.splice(0).forEach(", "if (yarsBusy(el)) yarsWait(id);", "else htmx.trigger(el, 'sse:resync');")
	wantAll(t, "app.js", js,
		"function yarsWaitingSoon() { if (yarsWaiting.length) setTimeout(yarsWaitingAgain, 0); }",
		"['focusout', 'input', 'click', 'compositionend', 'toggle'].forEach(function (n) { document.addEventListener(n, yarsWaitingSoon, true); });",
		"document.addEventListener('pointerdown', function (evt) { yarsPressed = evt.button === 0; }, true);", "yarsPressed = false; yarsWaitingSoon();")
	// each of these parts listens for it
	e := setup(t)
	e.rules(t, "rules: []\n", nil)
	for path, ids := range map[string][]string{fpath: {"workflow", "attachments", "checks", "chat-list"}, "/e/acme": {"findings"}, "/e/acme/board": {"board"}, "/inbox": {"inbox-live"}} {
		b := e.do(t, "alice", "GET", path, nil, nil).Body.String()
		for _, id := range ids {
			_, tag, _ := strings.Cut(b, ` id="`+id+`"`)
			if id == "inbox-live" || id == "board" || id == "chat-list" || id == "findings" {
				_, tag, _ = strings.Cut(b, `<div id="`+id+`"`)
			}
			if tag, _, _ = strings.Cut(tag, ">"); !strings.Contains(tag, "sse:resync") {
				t.Errorf("%s: #%s does not listen for a resync: %q", path, id, tag)
			}
		}
	}
}

// Nothing is swapped under a word an input method has not put in yet: a part
// waits, and a search box searches again for the word.
func TestNothingIsSwappedUnderAnInputMethod(t *testing.T) {
	js := script(t, "app.js")
	wantAll(t, "app.js", js, "document.addEventListener('compositionstart', function (evt) { yarsComposing = evt.target; });")
	inOrder(t, "the end", jsFunc(t, js, "document.addEventListener('compositionend', function (evt) {", "\n});"),
		"yarsComposing = null;", "if (!yarsUnswapped) return;", "yarsUnswapped = false;", "evt.target.dispatchEvent(new Event('search', {bubbles: true}));")
	hold := jsFunc(t, js, "// A part that fetched itself again is not swapped while in use.", "\n});")
	inOrder(t, "before the swap", hold, "t.contains(yarsComposing) && cfg.triggeringEvent && cfg.triggeringEvent.target === yarsComposing", "evt.detail.shouldSwap = false;", "yarsUnswapped = true;", "return;")
}

// The chat list is swapped while somebody types in it: the text goes back into
// its box, which stands where it stood. A list without that box waits.
func TestTheChatRefreshesWhileSomebodyTypes(t *testing.T) {
	js := script(t, "app.js")
	wantAll(t, "app.js", js, "(t.yarsBoxless || []).some(yarsReplyTyped);", "if (t.id === 'chat-list') t.yarsBoxless = yarsRepliesGone(evt.detail.serverResponse);",
		"function yarsReplyTyped(i) { return !i.closest('[hidden]') && yarsChanged(i); }")
	wantAll(t, "yarsRepliesGone", jsFunc(t, js, "function yarsRepliesGone(html) {", "\n}\n"), `#chat-list textarea[name=text]`, `yarsReplyTyped(i) && html.indexOf(' id="' + i.id + '"') < 0`)
	wantAll(t, "yarsRepliesKeep", jsFunc(t, js, "function yarsRepliesKeep(evt)", "\n}\n"), "if (form === t && (kept.focus || t.scrollTop > 0)) {",
		"var sent = form && form !== t && ") // the list itself sent no reply: its first box is kept too
	inOrder(t, "yarsRepliesBack", jsFunc(t, js, "function yarsRepliesBack()", "\n}\n"), "document.getElementById('chat-list').scrollTop += document.getElementById(at.id).getBoundingClientRect().top - at.top;", "f.focus({preventScroll: true});", "setSelectionRange(")
}
