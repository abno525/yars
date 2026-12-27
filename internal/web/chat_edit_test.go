package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// chatRow is the stored message id of the test finding.
func (e *env) chatRow(t *testing.T, id string) chat.Message {
	t.Helper()
	msgs, err := e.srv.Store.DB().Messages("acme", "F-001")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("no message %s", id)
	return chat.Message{}
}

// reply posts a reply to thread as user and returns its id.
func (e *env) reply(t *testing.T, user, thread, text string) string {
	t.Helper()
	if rec := e.do(t, user, "POST", fpath+"/chat", url.Values{"reply": {thread}, "text": {text}}, hxReq); rec.Code != 200 {
		t.Fatalf("reply %q: %d", text, rec.Code)
	}
	msgs, _ := e.srv.Store.DB().Messages("acme", "F-001")
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Reply == thread && msgs[i].Text == text {
			return msgs[i].ID
		}
	}
	t.Fatalf("reply %q not stored", text)
	return ""
}

var sinceRe = regexp.MustCompile(`/chat\?since=([0-9.]+)"`)

// The writer of a message edits and deletes it on the page: Edit and Delete
// stand under their own messages only, an edit shows as edited, a deleted
// message keeps its place with its replies under it, and every other open
// page draws the list again (the chat's stamp moved).
func TestChatEditAndDeleteOwnMessage(t *testing.T) {
	e := setup(t)
	root := e.thread(t, "bob", "the password is MARKER-ONE")
	r1 := e.reply(t, "alice", root, "first reply")
	r2 := e.reply(t, "carol", root, "second reply")
	base := fshort + "/chat/"
	bl := e.do(t, "bob", "GET", fpath+"/chat", nil, hxReq).Body.String()
	for _, want := range []string{
		`<button type="button" class="btn ghost sm w80" data-msg-edit="` + root + `" aria-controls="editf-` + root + `">Edit</button>`,
		`<form hx-post="` + base + root + `/delete" hx-target="#chat-list" hx-swap="outerHTML" hx-confirm="Delete this message?" hx-disabled-elt="find button">`,
		`<button class="btn danger sm w80">Delete</button>`,
		`<form class="msg-edit" id="editf-` + root + `" hidden hx-post="` + base + root + `/edit" hx-target="#chat-list" hx-swap="outerHTML" hx-disabled-elt="find button:not([type=button])" data-guard data-nodraft>`,
		`<textarea name="text" id="edit-` + root + `" aria-label="Edit message">the password is MARKER-ONE</textarea>`,
	} {
		if !strings.Contains(bl, want) {
			t.Fatalf("bob's list lacks %s:\n%s", want, bl)
		}
	}
	// only the own ones: bob has no control on a reply, alice none on the root
	if strings.Contains(bl, base+r1+"/") || strings.Contains(bl, base+r2+"/") {
		t.Fatalf("bob can change a reply of another account:\n%s", bl)
	}
	al := e.do(t, "alice", "GET", fpath+"/chat", nil, hxReq).Body.String()
	if strings.Contains(al, base+root+"/") || !strings.Contains(al, base+r1+"/edit") || strings.Contains(al, base+r2+"/") {
		t.Fatalf("alice's controls:\n%s", al)
	}
	// every head has the slot of the edited mark, empty so far
	if n := strings.Count(al, `<span class="muted edmark"></span>`); n != 3 || strings.Contains(al, ">edited<") {
		t.Fatalf("%d empty edited slots, want 3:\n%s", n, al)
	}
	stamp := sinceRe.FindStringSubmatch(al)
	if stamp == nil {
		t.Fatalf("no stamp in the list's address:\n%s", al)
	}
	rec := e.do(t, "bob", "POST", base+root+"/edit", url.Values{"text": {"the password is in the vault"}}, hxReq)
	if b := rec.Body.String(); rec.Code != 200 || !strings.Contains(b, `id="chat-list"`) || !strings.Contains(b, "the password is in the vault") ||
		strings.Contains(b, "MARKER-ONE") || strings.Count(b, `<span class="muted edmark">edited</span>`) != 1 {
		t.Fatalf("edit: %d\n%s", rec.Code, rec.Body.String())
	}
	// alice's open page asks with the stamp it has: the list, not 204
	rec = e.do(t, "alice", "GET", fpath+"/chat?since="+stamp[1], nil, hxReq)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "the password is in the vault") {
		t.Fatalf("another page after the edit: %d\n%s", rec.Code, rec.Body.String())
	}
	stamp = sinceRe.FindStringSubmatch(rec.Body.String())
	if rec := e.do(t, "alice", "GET", fpath+"/chat?since="+stamp[1], nil, hxReq); rec.Code != http.StatusNoContent {
		t.Fatalf("an unchanged chat: %d", rec.Code)
	}
	// an edit to nothing is refused, with words, and is no delete
	rec = e.do(t, "bob", "POST", base+root+"/edit", url.Values{"text": {"  "}}, hxReq)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `<p class="error">message is empty</p>`) || e.chatRow(t, root).Text != "the password is in the vault" {
		t.Fatalf("empty edit: %d\n%s", rec.Code, rec.Body.String())
	}
	rec = e.do(t, "bob", "POST", base+root+"/delete", url.Values{}, hxReq)
	b := rec.Body.String()
	if rec.Code != 200 || strings.Contains(b, "the password") || strings.Contains(b, base+root+"/") {
		t.Fatalf("delete: %d\n%s", rec.Code, b)
	}
	// the thread keeps its id and its replies their order under the tombstone
	th, gone, i1, i2 := strings.Index(b, `<div class="thread" id="t-`+root+`"`), strings.Index(b, `<div class="md gone">Deleted</div>`), strings.Index(b, "first reply"), strings.Index(b, "second reply")
	if th < 0 || gone < th || i1 < gone || i2 < i1 || !strings.Contains(b, `id="reply-`+root+`"`) {
		t.Fatalf("the thread after the delete (%d %d %d %d):\n%s", th, gone, i1, i2, b)
	}
	if rec := e.do(t, "alice", "GET", fpath+"/chat?since="+stamp[1], nil, hxReq); rec.Code != 200 || !strings.Contains(rec.Body.String(), `<div class="md gone">Deleted</div>`) {
		t.Fatalf("another page after the delete: %d", rec.Code)
	}
	if m := e.chatRow(t, root); !m.Deleted || m.Text != "" {
		t.Fatalf("the stored row: %+v", m)
	}
	// the finding page draws the tombstone too
	if page := e.do(t, "alice", "GET", fshort, nil, nil).Body.String(); !strings.Contains(page, `<div class="md gone">Deleted</div>`) || strings.Contains(page, "the password") {
		t.Fatal("the finding page after the delete")
	}
	// a resolved thread: its writer's Edit is there and disabled, Delete works
	e.reply(t, "bob", root, "bob's own reply")
	if rec := e.do(t, "bob", "POST", fpath+"/chat", url.Values{"resolves": {root}}, hxReq); rec.Code != 200 {
		t.Fatalf("resolve: %d", rec.Code)
	}
	if rl := e.do(t, "bob", "GET", fpath+"/chat", nil, hxReq).Body.String(); !strings.Contains(rl, `<button type="button" class="btn ghost sm w80" disabled>Edit</button>`) || strings.Contains(rl, `class="msg-edit"`) {
		t.Fatalf("a resolved thread's controls:\n%s", rl)
	}
}

// An edit that comes after its thread was resolved, or after the message was
// deleted, is refused with a message and no list: the list as it is now has no
// box for the text. A 422 leaves the open one.
func TestRefusedChatEditKeepsItsText(t *testing.T) {
	e := setup(t)
	resolved, deleted := e.thread(t, "bob", "first"), e.thread(t, "bob", "second")
	if rec := e.do(t, "alice", "POST", fpath+"/chat", url.Values{"resolves": {resolved}}, hxReq); rec.Code != 200 {
		t.Fatalf("resolve: %d", rec.Code)
	}
	if err := e.srv.Store.DeleteChat("acme", fdir, deleted, wDora); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{
		resolved: "not saved: the thread is resolved; reopen it first",
		deleted:  "not saved: the message was deleted",
	} {
		rec := e.do(t, "bob", "POST", fshort+"/chat/"+id+"/edit", url.Values{"text": {"rewritten by bob"}}, hxReq)
		if b := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusUnprocessableEntity || b != want {
			t.Errorf("%d %.90q, want 422 %q", rec.Code, b, want)
		}
	}
	if m := e.chatRow(t, resolved); m.Text != "first" {
		t.Errorf("the refused edit was stored: %+v", m)
	}
	// so is a text that is too long: the list would have the stored text
	open := e.thread(t, "bob", "third")
	rec := e.do(t, "bob", "POST", fshort+"/chat/"+open+"/edit", url.Values{"text": {strings.Repeat("a", 10001)}}, hxReq)
	if b := rec.Body.String(); rec.Code != http.StatusUnprocessableEntity || !strings.HasPrefix(b, "not saved: ") || !strings.Contains(b, "longer than 10000") {
		t.Errorf("a long edit: %d %.90q", rec.Code, b)
	}
}

// A director and a lead have Delete, without Edit, under another account's
// message, and everybody reads who deleted it.
func TestChatDeleteByAManager(t *testing.T) {
	e := setup(t)
	e.teamRole(t, "acme", "carol", store.MemberLead)
	for _, u := range []string{"dora", "carol"} {
		id := e.thread(t, "bob", "the password is MARKER")
		list := e.do(t, u, "GET", fpath+"/chat", nil, hxReq).Body.String()
		del := `<form hx-post="` + fshort + "/chat/" + id + `/delete" hx-target="#chat-list" hx-swap="outerHTML" hx-confirm="Delete the message of bob?" hx-disabled-elt="find button">`
		if !strings.Contains(list, del) || strings.Contains(list, ">Edit</button>") || strings.Contains(list, "msg-edit") {
			t.Fatalf("%s's list:\n%s", u, list)
		}
		if a := e.do(t, "alice", "GET", fpath+"/chat", nil, hxReq).Body.String(); strings.Contains(a, "/delete") {
			t.Fatalf("a pentester has Delete:\n%s", a)
		}
		if rec := e.do(t, u, "POST", fshort+"/chat/"+id+"/delete", url.Values{}, hxReq); rec.Code != 200 {
			t.Fatalf("%s: %d\n%s", u, rec.Code, rec.Body.String())
		}
		if a := e.do(t, "alice", "GET", fpath+"/chat", nil, hxReq).Body.String(); !strings.Contains(a, `<div class="md gone">Deleted by `+u+`</div>`) || strings.Contains(a, "MARKER") {
			t.Fatalf("after %s's delete:\n%s", u, a)
		}
	}
}

// The rights are the server's: another account on the team is refused (403),
// an account off the team gets the 404 of any address there, a token is no
// session, an archived engagement takes no change, and a workflow event is
// nobody's message. The stored row is the same after each.
func TestChatEditRightsOnTheServer(t *testing.T) {
	e := setup(t)
	root := e.thread(t, "bob", "bob's question")
	e.toVerification(t) // a submit event by alice in the chat
	var event string
	msgs, _ := e.srv.Store.DB().Messages("acme", "F-001")
	for _, m := range msgs {
		if m.Event == "submit" {
			event = m.ID
		}
	}
	if event == "" {
		t.Fatal("no submit event")
	}
	same := func(what string) {
		t.Helper()
		if m := e.chatRow(t, root); m.Text != "bob's question" || m.Deleted || !m.Edited.IsZero() {
			t.Fatalf("%s changed the message: %+v", what, m)
		}
		if m := e.chatRow(t, event); m.Deleted || !m.Edited.IsZero() || m.Text != "" {
			t.Fatalf("%s changed the event: %+v", what, m)
		}
	}
	base := fshort + "/chat/"
	post := func(user, id, act string, hdr map[string]string) int {
		t.Helper()
		h := map[string]string{"HX-Request": "true"}
		for k, v := range hdr {
			h[k] = v
		}
		return e.do(t, user, "POST", base+id+"/"+act, url.Values{"text": {"rewritten"}}, h).Code
	}
	// a refused edit leaves the typed text in its box (TestRefusedChatEditKeepsItsText)
	for act, refused := range map[string]int{"edit": http.StatusUnprocessableEntity, "delete": http.StatusBadRequest} {
		for _, u := range []string{"alice", "carol", "dora"} {
			if u == "dora" && act == "delete" {
				continue // a director may (TestChatDeleteByAManager)
			}
			if c := post(u, root, act, nil); c != http.StatusForbidden {
				t.Errorf("%s by %s: %d", act, u, c)
			}
		}
		// the event is alice's by name, and no message
		if c := post("alice", event, act, nil); c != http.StatusForbidden {
			t.Errorf("%s of a workflow event: %d", act, c)
		}
		if c := post("bob", "nosuchid", act, nil); c != refused {
			t.Errorf("%s of an unknown id: %d", act, c)
		}
		same(act)
	}
	// off the team
	e.addUser(t, config.User{Username: "pen9", Role: "pentester"})
	for _, act := range []string{"edit", "delete"} {
		if c := post("pen9", root, act, nil); c != http.StatusNotFound {
			t.Errorf("%s off the team: %d", act, c)
		}
	}
	same("an account off the team")
	// bob's API token, as a bearer and as the cookie's value: no session
	tok, err := auth.NewTokens(e.srv.Store.DB()).Add("bob")
	if err != nil {
		t.Fatal(err)
	}
	e.toks["bobtoken"] = tok
	for _, act := range []string{"edit", "delete"} {
		if c := post("", root, act, map[string]string{"Authorization": "Bearer " + tok}); c == 200 {
			t.Errorf("%s with a bearer token: %d", act, c)
		}
		if c := post("bobtoken", root, act, nil); c == 200 {
			t.Errorf("%s with the token as the session: %d", act, c)
		}
	}
	same("a token")
	// archived: the writer too
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	for _, act := range []string{"edit", "delete"} {
		if c := post("bob", root, act, nil); c != http.StatusForbidden {
			t.Errorf("%s on an archived engagement: %d", act, c)
		}
	}
	same("an archived engagement")
	if l := e.do(t, "bob", "GET", fpath+"/chat", nil, hxReq).Body.String(); strings.Contains(l, "data-msg-edit") || strings.Contains(l, "/delete") {
		t.Fatalf("an archived engagement offers Edit or Delete:\n%s", l)
	}
}

// The reply box is a textarea of a fixed height under the id the page keeps
// half-typed replies by; the script's parts for it and for the edit box are
// there. The toggling and the keeping run in a browser only.
func TestChatReplyTextareaAndEditScript(t *testing.T) {
	e := setup(t)
	a := e.thread(t, "bob", "thread A")
	l := e.do(t, "alice", "GET", fpath+"/chat", nil, hxReq).Body.String()
	if !strings.Contains(l, `<textarea name="text" id="reply-`+a+`" rows="2" placeholder="Reply" aria-label="Reply"></textarea>`) || strings.Contains(l, `<input name="text"`) {
		t.Fatalf("the reply box:\n%s", l)
	}
	css := styleSheet(t)
	css.want(t, ".reply-form textarea", "flex: 1", "min-width: 0", "height: 56px", "min-height: 0", "resize: none")
	css.want(t, ".msg-head .edmark", "flex: none", "width: 48px")
	css.want(t, ".msg-edit[hidden]", "display: none")
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	toggle := jsFunc(t, js, "function yarsMsgEdit(evt)", "\n}\n")
	for _, want := range []string{"'[data-msg-edit]'", "document.getElementById('editf-'", ".hidden = ", ".defaultValue", ".focus()"} {
		if !strings.Contains(toggle, want) {
			t.Errorf("yarsMsgEdit lacks %q:\n%s", want, toggle)
		}
	}
	if strings.Contains(toggle, "innerHTML") || strings.Contains(toggle, "fetch(") {
		t.Errorf("yarsMsgEdit writes markup or sends a request:\n%s", toggle)
	}
	keep := jsFunc(t, js, "function yarsRepliesKeep(evt)", "\n}\n")
	for _, want := range []string{`#chat-list textarea[name=text][id^="reply-"]`, `#chat-list .msg-edit:not([hidden]) textarea[id^="edit-"]`} {
		if !strings.Contains(keep, want) {
			t.Errorf("yarsRepliesKeep lacks %q:\n%s", want, keep)
		}
	}
	// a closed edit box holds the stored text: it must not hold a live refresh
	wantAll(t, "app.js", js, "function yarsReplyTyped(i) { return !i.closest('[hidden]') && yarsChanged(i); }")
	keys := e.do(t, "alice", "GET", "/static/keys.js", nil, nil).Body.String()
	if strings.Contains(keys, "querySelector('input[name=text]')") || strings.Count(keys, "querySelector('.reply-form [name=text]')") != 2 {
		t.Error("keys.js does not find the reply box of a picked comment")
	}
}
