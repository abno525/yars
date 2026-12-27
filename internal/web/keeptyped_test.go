package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/export"
)

// A page of the engagement's Settings opened before a colleague changed the
// name, the client or a date does not put the old ones back: a save takes only
// the fields that differ from what its form was made with. A refused save draws
// what was typed, and what the others are now.
func TestTypedEngagementSettingsOldPageKeepsNewer(t *testing.T) {
	e := setup(t)
	was := []string{"name_was", "ACME Web", "client_was", "ACME", "start_was", "2026-01-05", "end_was", "2026-01-09"}
	old := append([]string{"client", "ACME", "start", "2026-01-05", "end", "2026-01-09"}, was...)
	e.saveSettings(t, "dora", http.StatusSeeOther, old[:6]...)
	b := e.do(t, "dora", "GET", settingsPath, nil, nil).Body.String()
	wantAll(t, "the General form", b, `<input type="hidden" name="name_was" value="ACME Web">`, `<input type="hidden" name="client_was" value="ACME">`,
		`<input type="hidden" name="start_was" value="2026-01-05">`, `<input type="hidden" name="end_was" value="2026-01-09">`)
	e.saveSettings(t, "dora", http.StatusSeeOther, "name", "ACME Portal", "name_was", "ACME Web", "client", "ACME Holding", "client_was", "ACME",
		"start", "2026-02-02", "start_was", "2026-01-05", "end", "2026-02-20", "end_was", "2026-01-09")

	e.saveSettings(t, "dora", http.StatusSeeOther, append(old, "testers", "Eve", "testers_was", "")...)
	got, err := e.srv.Store.Engagement("acme")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "ACME Portal" || got.Client != "ACME Holding" || got.Start != "2026-02-02" || got.End != "2026-02-20" || got.TypedTesters() != "Eve" {
		t.Errorf("the older page put back name %q, client %q, %s to %s (testers %q)", got.Name, got.Client, got.Start, got.End, got.TypedTesters())
	}

	b = e.saveSettings(t, "dora", http.StatusBadRequest, append(old, "end", "2026-13-40")...)
	wantAll(t, "the refused form", b, `name="client_was" value="ACME Holding"`, `name="client" value="ACME Holding"`,
		`name="end_was" value="2026-01-09"`, `value="2026-13-40"`)
}

// Enter in New finding's Search templates searches; it does not create the
// finding.
func TestTypedNewFindingEnterSearches(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", "/e/acme/findings/new", nil, nil).Body.String()
	box := between(b, `<input type="search" class="grow" name="q"`, ">")
	wantAll(t, "the search box "+box, box, " data-enter", "yars:enter")
}

// Delete of a rule asks first.
func TestTypedRuleDeleteAsks(t *testing.T) {
	e := setup(t)
	e.rules(t, "- id: title-word\n  target: title\n  regex_forbid: 'x'\n  message: No\n", nil)
	b := e.do(t, "dora", "GET", "/admin/rules?edit=title-word", nil, nil).Body.String()
	wantAll(t, "the rule's Delete", b, `form="rule-delete" data-confirm="Delete the rule title-word?">Delete</button>`)
}

// What is typed in the chat counts as unsaved: the page asks before it is
// left. A refused message comes back as unsaved too. No draft of it is kept.
func TestTypedChatTextIsUnsaved(t *testing.T) {
	e := setup(t)
	if _, err := e.srv.Store.PostChat("acme", fdir, chat.Message{Text: "why?"}, wAlice); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	for _, class := range []string{"composer", "reply-form", "msg-edit"} {
		tag := between(b, `<form class="`+class+`"`, ">")
		wantAll(t, "the form "+tag, tag, " data-guard data-nodraft")
	}
	if strings.Contains(between(b, `id="chat-text"`, ">"), "data-dirty") {
		t.Error("the empty composer is marked unsaved")
	}
	long := strings.Repeat("x", 70_000)
	b = e.do(t, "alice", "POST", fpath+"/chat", url.Values{"text": {long}}, map[string]string{"HX-Request": "true"}).Body.String()
	if tag := between(b, `<textarea name="text" rows="3"`, ">"); !strings.Contains(tag, " data-dirty") {
		t.Errorf("the refused message is not marked unsaved: %s", tag)
	}
	root := between(b, `data-thread="`, `">`)[len(`data-thread="`):]
	b = e.do(t, "alice", "POST", fpath+"/chat", url.Values{"text": {long}, "reply": {root}}, map[string]string{"HX-Request": "true"}).Body.String()
	if tag := between(b, `<textarea name="text" id="reply-`+root, ">"); !strings.Contains(tag, " data-dirty") {
		t.Errorf("the refused reply is not marked unsaved: %s", tag)
	}
}

// A select or a radio that sends its plain form at once goes through the
// page's question about unsaved text, and shows the saved choice again when
// the person stays. The guarded form's own Save asks nothing. Pins: no browser
// runs here.
func TestTypedChosenFormAsks(t *testing.T) {
	app := script(t, "app.js")
	if fn := jsFunc(t, app, "function yarsChoose(sel)", "\n}\n"); !strings.Contains(fn, "form.requestSubmit();") || strings.Contains(fn, "form.submit()") {
		t.Errorf("a choice passes the question by:\n%s", fn)
	}
	send := jsFunc(t, app, "document.addEventListener('submit', function (evt) {\n  var f = evt.target, by = evt.submitter;", "\n});")
	wantAll(t, "the submit handler", send, "yarsDirtyBeside(f)", "if (f.hasAttribute('data-guard')) yarsLeaving = true;")
	if n := strings.Count(send, "}, true, function () { yarsChoiceBack(f); }"); n != 2 {
		t.Errorf("%d of the 2 questions put the choice back", n)
	}
	wantAll(t, "yarsDirty", jsFunc(t, app, "function yarsDirty(scope)", "\n}\n"), "form[data-guard] input[type=date]")
}

// The General form of an engagement's Settings counts as unsaved while it
// differs: the other forms of the page ask first.
func TestTypedEngagementSettingsIsGuarded(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", settingsPath, nil, nil).Body.String()
	form := `<form class="panel" method="post" action="/e/acme/settings" data-guard data-nodraft`
	wantAll(t, "the General form", b, form+">", `<select name="brand" data-draft>`, `<select name="risk" data-draft>`)
	wantAll(t, "a refused one", e.saveSettings(t, "dora", http.StatusBadRequest, "name", ""), form+" data-unsaved>")
}

// The other forms that hold more than a word or two ask before they are left
// too, and come back as unsaved when they are refused.
func TestTypedPlainFormsAreGuarded(t *testing.T) {
	e := setup(t)
	e.rules(t, "- id: title-word\n  target: title\n  regex_forbid: 'x'\n  message: No\n", nil)
	e.srv.Export = &export.Runner{Dir: t.TempDir()}
	if rec := e.do(t, "dora", "POST", "/templates/new", url.Values{"title": {"Missing HSTS"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("the template: %d", rec.Code)
	}
	for _, c := range []struct {
		page, form string
		to         string // where it is sent, when not to the page
		bad        url.Values
	}{
		{page: "/admin/rules", form: `<form class="panel compact ruleform"`, to: "/admin/rules/save", bad: url.Values{"kind": {"ai"}, "ai": {"typed"}}},
		{page: "/admin/webhooks", form: `<form class="hookform flush"`, bad: url.Values{"url": {"ftp://x"}, "event": {"chat.posted"}}},
		{page: "/e/acme/export/setup", form: `<form class="panel compact destform"`, bad: url.Values{"new": {"1"}, "id": {"../x"}, "name": {"x"}, "type": {"pandoc"}, "format": {"docx"}}},
		{page: brandsPath, form: `<form class="panel compact destform"`, bad: url.Values{"new": {"1"}, "id": {"../x"}, "name": {"typed"}}},
		{page: "/templates/missing-hsts", form: `<form class="panel" method="post" action="/templates/missing-hsts"`, bad: url.Values{"title": {""}}},
	} {
		tag := between(e.do(t, "dora", "GET", c.page, nil, nil).Body.String(), c.form, ">")
		if !strings.HasSuffix(tag+">", " data-guard data-nodraft>") {
			t.Errorf("%s: %s", c.page, tag)
		}
		if c.to == "" {
			c.to = c.page
		}
		rec := e.do(t, "dora", "POST", c.to, c.bad, nil)
		if tag := between(rec.Body.String(), c.form, ">"); rec.Code != http.StatusBadRequest || !strings.HasSuffix(tag+">", " data-guard data-nodraft data-unsaved>") {
			t.Errorf("%s refused: %d %s", c.page, rec.Code, tag)
		}
	}

	// Structure is drawn anew at every button, and its CVSS panel alone at a
	// pick of the version: the count of changes says what is unsaved
	b := e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String()
	wantAll(t, "Structure", b, `<form class="structform" method="post" action="/admin/structure" data-guard data-nodraft>`, `<span class="mono chgslot" id="struct-changes"></span>`)
	v := e.structForm()
	v.Set("new_detail", "Affected users")
	v.Set("op", "add:detail")
	wantAll(t, "after Add", e.do(t, "dora", "POST", "/admin/structure", v, nil).Body.String(), `<span class="mono chgslot" id="struct-changes" data-unsaved>1 change</span>`)
	wantAll(t, "a picked version", e.do(t, "dora", "POST", "/admin/structure", with(e.structForm(), "version", "4.0"), hxReq).Body.String(), `id="struct-changes" data-unsaved>`)

	// what no text box holds counts in a plain form: nothing there is drawn anew
	// when it is picked
	app := script(t, "app.js")
	wantAll(t, "yarsDirty", jsFunc(t, app, "function yarsDirty(scope)", "\n}\n"), "scope.querySelector('form[data-guard][data-unsaved], form[data-guard] [data-unsaved]')",
		"scope.querySelectorAll('form[data-guard][method=post] input, form[data-guard][method=post] select'), yarsMoved)")
	wantAll(t, "yarsMoved", jsFunc(t, app, "function yarsMoved(i)", "\n}\n"), "if (i.tagName === 'SELECT') return yarsPicked(i);",
		"if (i.type === 'radio' || i.type === 'checkbox') return i.checked !== i.defaultChecked;", "return i.type === 'file' ? i.files.length > 0 : yarsChanged(i);")
}

// A name typed in a New box of Admin › Structure is not lost: Save adds it,
// and a button of another row leaves it in its box, unsaved.
func TestTypedStructureNewNameIsKept(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	v.Set("new_detail", " Affected users ")
	v.Set("new_section", "Extra")
	v.Set("op", "add:section")
	b := e.do(t, "dora", "POST", "/admin/structure", v, nil).Body.String()
	wantAll(t, "after Add", b, `name="section" value="Extra"`)
	if tag := between(b, `<input class="grow" name="new_detail"`, ">"); !strings.Contains(tag, ` value="Affected users"`) || !strings.HasSuffix(tag, " data-dirty") {
		t.Errorf("the other box lost its name, or it does not count as unsaved: %s", tag)
	}
	if tag := between(b, `<input class="grow" name="new_section"`, ">"); strings.Contains(tag, "Extra") || strings.Contains(tag, "data-dirty") {
		t.Errorf("the added name is still in its box: %s", tag)
	}

	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d", rec.Code)
	}
	if c := e.srv.conf(); !slices.Contains(c.Sections, "Extra") || !slices.Contains(c.DetailsRows, "Affected users") {
		t.Errorf("Save left the typed names out: %q, %q", c.Sections, c.DetailsRows)
	}

	// one that is there already is refused, not dropped
	v = e.structForm()
	v.Set("new_section", "Extra")
	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("a second Extra: %d", rec.Code)
	}

	js := script(t, "app.js")
	wantAll(t, "app.js", js, "evt.target.matches('.sadd input')")
}

// An e-mail address that is refused stays in its box.
func TestTypedRefusedEmailStays(t *testing.T) {
	e := setup(t)
	rec := e.do(t, "alice", "POST", "/settings/account", url.Values{"email": {"not-an-address"}}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d", rec.Code)
	}
	wantAll(t, "the refused page", rec.Body.String(), `<input name="email" type="email" value="not-an-address"`)
	b := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String()
	if strings.Contains(b, "not-an-address") {
		t.Error("the refused address was stored")
	}
}

// New finding of an archived engagement has the archive's bar and no Create. A
// form that was open when it was archived comes back with what was typed.
func TestTypedNewFindingWhenArchived(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", "/e/acme/findings/new", nil, nil).Body.String()
	if strings.Contains(b, `class="archbar"`) || !strings.Contains(b, `<button class="btn primary w128">Create</button>`) {
		t.Fatal("the open engagement's form")
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	const off = `<button class="btn primary w128" disabled>Create</button>`
	b = e.do(t, "alice", "GET", "/e/acme/findings/new", nil, nil).Body.String()
	wantAll(t, "the form", b, `class="archbar"`, off)
	rec := e.do(t, "alice", "POST", "/e/acme/findings/new", url.Values{"title": {"Typed words"}, "mode": {"blank"}, "host": {"api.example"}}, nil)
	if rec.Code != http.StatusForbidden {
		t.Errorf("status %d", rec.Code)
	}
	wantAll(t, "the refused form", rec.Body.String(), `name="title" value="Typed words"`, `name="host" value="api.example"`, `<div class="errslot"><p class="error"`, off)
}

// "Session expired" and "Connection lost" are said once for the requests the
// page sends by itself (a live event's, a poll's), until one is answered. A
// request of the person's own says it again. Pins: no browser runs here.
func TestTypedBackgroundErrorsAreSaidOnce(t *testing.T) {
	app := script(t, "app.js")
	wantAll(t, "yarsLive", app, "function yarsLive(ev) { return !!ev && String(ev.type).indexOf('sse:') === 0; }")
	if n := strings.Count(app, "indexOf('sse:')"); n != 1 {
		t.Errorf("a live event is told from the user's own in %d places, want yarsLive only", n)
	}
	wantAll(t, "yarsOwn", jsFunc(t, app, "function yarsOwn(detail)", "\n}\n"), "return !!ev && !yarsLive(ev);")
	wantAll(t, "yarsSayOnce", jsFunc(t, app, "function yarsSayOnce(say, own, text)", "\n}\n"),
		"if (own ? say.toast && say.toast.isConnected : say.said) return;", "say.said = true;", "say.toast = yarsToast(text, true);")
	wantAll(t, "app.js", app, "if (xhr && xhr.status === 401) { yarsExpired(yarsOwn(evt.detail)); return; }",
		"document.addEventListener('htmx:sendError', function (evt) { yarsLost(yarsOwn(evt.detail)); });",
		"if (x && x.status) yarsLostSay.said = false;", "var own = yarsOwn(evt.detail);",
		"function yarsLost(own) { yarsSayOnce(yarsLostSay, own, 'Connection lost'); }")
}
