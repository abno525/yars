package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/chat"
)

// A sent form stays sent until its answer is a page: Create that waits on a
// slow commit is not live again after a few seconds, to be sent a second
// time. Only a form that answers with a file comes back on a timer, since
// its page stays and no event tells the file came: the export page's
// Download buttons (name="download"; the PDF and the Word report answer with
// the page, so their timer is moot) and Download backup (data-file). The
// script half is a pin; the marks are read from the rendered pages.
func TestDoubleSubmitWaits(t *testing.T) {
	e := setupSerial(t)
	app := script(t, "app.js")
	for _, w := range []string{
		"function yarsSentFile(f, by) {\n  return f.hasAttribute('data-file') || !!(by && by.name === 'download');\n}",
		"  if (yarsSentFile(f, by)) setTimeout(function () { yarsSentClear(f); }, yarsSentMs);\n});",
	} {
		if !strings.Contains(app, w) {
			t.Errorf("app.js lacks %s", w)
		}
	}
	if strings.Contains(app, "\n  setTimeout(function () { yarsSentClear(f); }, yarsSentMs);") {
		t.Error("every sent form is live again on a timer")
	}
	// the forms that answer with a file say so
	rec := e.do(t, "dora", "POST", "/admin/system/backup", url.Values{}, nil)
	if rec.Code != 200 || rec.Header().Get("Content-Disposition") == "" {
		t.Fatalf("backup %d %v", rec.Code, rec.Header())
	}
	sys := e.do(t, "dora", "GET", "/admin/system", nil, nil).Body.String()
	if !strings.Contains(sys, `<form class="panel sys" id="backup" method="post" action="/admin/system/backup" data-file>`) {
		t.Errorf("Download backup is not marked as a file:\n%s", between(sys, `id="backup"`, "</h2>"))
	}
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	rec = e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"zip"}, "finding": {fdir}}, nil)
	if rec.Code != 200 || rec.Header().Get("Content-Disposition") == "" {
		t.Fatalf("zip %d %v", rec.Code, rec.Header())
	}
	// (the PDF and Word cards answer with the page, their job slot: a second
	// press while the first runs is refused, TestPDFJobOnePerAccount)
	if ex := e.do(t, "alice", "GET", "/e/acme/export", nil, nil).Body.String(); !strings.Contains(ex, `<button class="destcard" name="download" value="zip">`) || !strings.Contains(ex, `<button class="destcard" name="download" value="full">`) {
		t.Errorf("the ZIP cards are not sent as download:\n%s", between(ex, `<span class="dlabel">Download</span>`, "</div>"))
	}
	// a form that answers with a page has no mark: it waits for the page
	for _, p := range []string{"/e/acme/findings/new", "/e/acme/export", "/admin/system"} {
		user := "alice"
		if strings.HasPrefix(p, "/admin") {
			user = "dora"
		}
		if n := strings.Count(e.do(t, user, "GET", p, nil, nil).Body.String(), " data-file"); n != strings.Count(p, "/admin/system") {
			t.Errorf("%s has %d forms marked as a file", p, n)
		}
	}
}

// The fields the server caps say so to the browser: a finding's title (200,
// store.ValidTitle) and a workflow reason (4000, store.MaxReason). The
// server's own refusal stays the guard.
func TestTitleAndReasonMaxlength(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", "/e/acme/findings/new", nil, nil).Body.String()
	if !strings.Contains(b, `name="title" value="" required autofocus maxlength="200"`) {
		t.Errorf("the title has no maxlength:\n%s", between(b, `<label class="field">Title`, "</label>"))
	}
	if rec := e.do(t, "alice", "POST", "/e/acme/findings/new", url.Values{"title": {strings.Repeat("x", 201)}, "mode": {"blank"}}, nil); rec.Code == http.StatusSeeOther {
		t.Error("a title of 201 characters made a finding")
	}
	e.toVerification(t)
	w := e.do(t, "bob", "GET", fpath, nil, nil).Body.String()
	if !strings.Contains(w, `<textarea name="reason" required rows="4" maxlength="4000">`) {
		t.Errorf("the reason has no maxlength:\n%s", between(w, `<section class="wf"`, "</section>"))
	}
}

// A plain form pressed with unsaved text on the page asks in the page's own
// dialog before it is marked as sent: after Cancel its button works. Discard
// drops the text's draft and sends the form. Log out that was stopped there
// keeps the account's drafts. A pin: no click is run here.
func TestStayKeepsTheFormUsable(t *testing.T) {
	app := script(t, "app.js")
	at := 0
	for _, w := range []string{
		"if (f.hasAttribute('data-sent')) { evt.preventDefault(); return; }",
		"if (!yarsLeaving && !yarsSentFile(f, by) && yarsDirtyBeside(f)) {",
		"evt.preventDefault();",
		"if (!f.isConnected) return;",
		"yarsLeaving = true;",
		"if (yarsDirty(g)) yarsDraftDrop(g);",
		"f.requestSubmit(by);",
		// the focus is on Cancel: a second Enter discards nothing
		"}, true, function () { yarsChoiceBack(f); });",
		"f.setAttribute('data-sent', '');",
		// Log out's listener comes after the one above: only then it sees that
		// the event was stopped
		"if (evt.defaultPrevented || !evt.target.matches || !evt.target.matches('form[action=\"/logout\"]')) return;",
		"yarsForget('yars-draft:' + yarsUser() + ':');",
	} {
		i := strings.Index(app[at:], w)
		if i < 0 {
			t.Fatalf("app.js lacks %s, or has it in another place", w)
		}
		at += i + len(w)
	}
}

// While the page's dialog asks, the pressed button stays in the page: a live
// refresh of the workflow bar, the attachments or the chat waits and comes once
// the dialog closed, unless the page is left. That of the attachments waits for
// the answer to Delete too: from a button that is gone, the page would not hear
// that the file is. A press in the dialog does not close the reviewer picker
// under it. A pin: no click is run here.
func TestTheRefreshWaitsForTheDialog(t *testing.T) {
	app := script(t, "app.js")
	wantAll(t, "app.js", app,
		"  yarsAsking = true;\n  d.querySelector('[data-confirm-text]').textContent = text;",
		"var yarsAsks = ['workflow', 'attachments', 'chat-list'];",
		"  if (yarsAsks.indexOf(t.id) >= 0 && (yarsAsking || t.id === 'attachments' && t.querySelector('.htmx-request'))) {\n    busy = true;\n    if (yarsWaiting.indexOf(t.id) < 0) yarsWaiting.push(t.id);\n  }\n  if (busy) evt.detail.shouldSwap = false;",
		"  if (evt.target.id !== 'confirm') return;\n  yarsAsking = false;\n  setTimeout(yarsWaitingAgain, 0);",
		"    if (el && !yarsLeaving) htmx.trigger(el, 'sse:resync');",
		"  if (!yarsAsking && evt.detail.requestConfig && evt.detail.requestConfig.verb !== 'get') yarsWaitingAgain();",
		"  if (evt.target.closest('dialog')) return;\n  var inPop = evt.target.closest('details.pop');")
	e := setup(t)
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	for _, id := range []string{"workflow", "attachments", "chat-list"} {
		_, tag, _ := strings.Cut(b, ` id="`+id+`"`)
		if tag, _, _ = strings.Cut(tag, ">"); !strings.Contains(tag, "sse:resync") {
			t.Errorf("#%s does not listen for a resync: %s", id, tag)
		}
	}
}

// A double click sends one request. Plain forms: app.js marks a sent form,
// stops its second submit, and disables its buttons only after the first
// went (a disabled button is left out of the form's data); the mark goes on
// pageshow (TestDoubleSubmitWaits has the forms that stay on the page).
// The chat's htmx forms disable their button while the request is out, as
// the bulk bar does. The script half is a pin: no click is run here.
func TestDoubleSubmit(t *testing.T) {
	e := setup(t)
	if _, err := e.srv.Store.PostChat("acme", fdir, chat.Message{Text: "why?"}, wBob); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	for _, w := range []string{`<form class="composer" hx-post="` + fshort + `/chat" hx-target="#chat" hx-swap="outerHTML" hx-disabled-elt="find button" data-guard data-nodraft>`,
		`<form class="reply-form" hx-post="` + fshort + `/chat" hx-target="#chat-list" hx-swap="outerHTML" hx-disabled-elt="find button" data-guard data-nodraft>`} {
		if !strings.Contains(b, w) {
			t.Errorf("the chat lacks %s:\n%s", w, between(b, `id="chat"`, "</aside>"))
		}
	}
	app := script(t, "app.js")
	for _, w := range []string{
		"if (method !== 'post' || f.hasAttribute('hx-post')) return;",
		"if (f.hasAttribute('data-sent')) { evt.preventDefault(); return; }",
		"f.setAttribute('data-sent', '');",
		// the buttons go grey after the event, so the pressed one is sent
		"yarsSentButtons(f).forEach(function (b) { if (!b.disabled) { b.disabled = true; b.yarsSent = true; b.yarsSentFocus = b === a; } });\n  }, 0);",
		// only the buttons it disabled come back (a locked-out login's stay)
		"if (!b.yarsSent) return;",
		"window.addEventListener('pageshow', function () { document.querySelectorAll('form[data-sent]').forEach(yarsSentClear); });",
	} {
		if !strings.Contains(app, w) {
			t.Errorf("app.js lacks %s", w)
		}
	}
}
