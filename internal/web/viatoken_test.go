package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/mcp"
)

// lastTrailer is the Via trailer of the engagement's newest commit ("" for
// none).
func (e *env) lastTrailer(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "-C", filepath.Join(e.dir, "engagements", "acme"), "log", "-1", "--format=%(trailers:key=Via,valueonly)").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// part is the piece of html that holds marker: from a start to the first end
// after it; "" when no piece holds it.
func part(html, start, end, marker string) string {
	for _, p := range strings.Split(html, start)[1:] {
		if p, _, _ = strings.Cut(p, end); strings.Contains(p, marker) {
			return p
		}
	}
	return ""
}

// The notices of an agent's write name its token where the website names who
// did it: the Notifications page's By cell, the Inbox's Notifications rows and
// list_notifications; the same notices of the website's writes do not.
func TestNoticesNameTheToken(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	id, err := d.CreateToken("alice", "hash-of-the-agent-token", "abcd", db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	info := db.TokenInfo{ID: id, User: "alice", Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}}
	agent := &mcp.Server{Store: e.srv.Store, Index: e.srv.Index, Cfg: e.srv.Cfg}
	call := func(ctx context.Context, u config.User, tool string, args map[string]any) string {
		t.Helper()
		msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
		var resp struct {
			Result struct {
				Content []struct{ Text string }
				IsError bool
			}
		}
		if err := json.Unmarshal(agent.Handle(ctx, u, msg), &resp); err != nil || resp.Result.IsError || len(resp.Result.Content) == 0 {
			t.Fatalf("%s: %v %+v", tool, err, resp)
		}
		return resp.Result.Content[0].Text
	}
	alice := config.User{Username: "alice", Role: "pentester"}
	asAgent := mcp.WithToken(context.Background(), info)
	e.do(t, "alice", "POST", fpath+"/reviewers", url.Values{"reviewer": {"bob"}}, nil)
	e.do(t, "alice", "POST", fpath+"/severity", url.Values{"severity": {"high"}}, nil)

	// the same two writes each way: a submit (Review requested) and a mention
	if rec := e.do(t, "alice", "POST", fpath+"/action/submit", url.Values{}, nil); rec.Code != 303 {
		t.Fatalf("web submit %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", fpath+"/chat", url.Values{"text": {"@bob from the website"}}, nil); rec.Code != 200 {
		t.Fatalf("web chat %d", rec.Code)
	}
	call(asAgent, alice, "transition", map[string]any{"engagement": "acme", "finding": "F-001", "action": "take_back"})
	call(asAgent, alice, "transition", map[string]any{"engagement": "acme", "finding": "F-001", "action": "submit"})
	call(asAgent, alice, "add_chat_message", map[string]any{"engagement": "acme", "finding": "F-001", "text": "@bob from the agent"})

	tag := fmt.Sprintf(`>#%d</span>`, id)
	page := e.do(t, "bob", "GET", "/notifications", nil, nil).Body.String()
	row := func(html, marker string) string { return part(html, "<tr", "</tr>", marker) }
	if p := row(page, "from the agent"); !strings.Contains(p, tag) {
		t.Fatalf("the agent's mention on Notifications has no token tag:\n%s", p)
	}
	if p := row(page, "from the website"); p == "" || strings.Contains(p, tag) {
		t.Fatalf("the website's mention on Notifications: %q", p)
	}
	var reviews []string
	for _, p := range strings.Split(page, "<tr")[1:] {
		if strings.Contains(p, ">Review requested<") {
			reviews = append(reviews, p)
		}
	}
	// newest first: the agent's submit, then the website's
	if len(reviews) != 2 || !strings.Contains(reviews[0], tag) || strings.Contains(reviews[1], tag) {
		t.Fatalf("Review requested rows:\n%s", strings.Join(reviews, "\n----\n"))
	}
	inbox := e.do(t, "bob", "GET", "/inbox", nil, nil).Body.String()
	if p := row(inbox, "from the agent"); !strings.Contains(p, tag) {
		t.Fatalf("the agent's mention in the Inbox has no token tag:\n%s", p)
	}
	if p := row(inbox, "from the website"); p == "" || strings.Contains(p, tag) {
		t.Fatalf("the website's mention in the Inbox: %q", p)
	}
	bob := config.User{Username: "bob", Role: "reviewer"}
	var notes struct {
		Items []struct {
			Event string
			Token int64
		}
	}
	if err := json.Unmarshal([]byte(call(context.Background(), bob, "list_notifications", map[string]any{})), &notes); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range notes.Items {
		got = append(got, fmt.Sprintf("%s %d", n.Event, n.Token))
	}
	if want := fmt.Sprintf("mentioned %d|review %d|taken_back %d|mentioned 0|review 0", id, id, id); strings.Join(got, "|") != want {
		t.Fatalf("list_notifications %s, want %s", strings.Join(got, "|"), want)
	}
}

// An agent's write over MCP and the same write on the website, side by side:
// only the agent's carries its token's number, in the commit's trailer, in
// the chat's row (a message and a workflow event), in an audit row, and on the
// History page and in the chat where the website names who did it.
func TestAgentWritesNameTheirToken(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	id, err := d.CreateToken("alice", "hash-of-the-agent-token", "abcd", db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	info := db.TokenInfo{ID: id, User: "alice", Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}}
	agent := &mcp.Server{Store: e.srv.Store, Index: e.srv.Index, Cfg: e.srv.Cfg}
	alice := config.User{Username: "alice", Role: "pentester"}
	call := func(tool string, args map[string]any) {
		t.Helper()
		msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
		var resp struct {
			Result struct {
				Content []struct{ Text string }
				IsError bool
			}
		}
		if err := json.Unmarshal(agent.Handle(mcp.WithToken(context.Background(), info), alice, msg), &resp); err != nil || resp.Result.IsError {
			t.Fatalf("%s: %v %+v", tool, err, resp)
		}
	}
	mark := fmt.Sprintf("token #%d", id)
	audits := func() []db.AuditEntry {
		t.Helper()
		l, err := d.AuditLog(1000)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	// what a submit needs, before anything is compared
	e.do(t, "alice", "POST", fpath+"/reviewers", url.Values{"reviewer": {"bob"}}, nil)
	e.do(t, "alice", "POST", fpath+"/severity", url.Values{"severity": {"high"}}, nil)
	before := len(audits())

	// the website: a section, a chat message, a submit
	if rec := e.do(t, "alice", "POST", fpath+"/s/Impact", url.Values{"body": {"Written on the website."}}, nil); rec.Code != 200 {
		t.Fatalf("web edit %d", rec.Code)
	}
	if got := e.lastTrailer(t); got != "" {
		t.Fatalf("a website commit has a trailer: %q", got)
	}
	if rec := e.do(t, "alice", "POST", fpath+"/chat", url.Values{"text": {"Posted on the website."}}, nil); rec.Code != 200 {
		t.Fatalf("web chat %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", fpath+"/action/submit", url.Values{}, nil); rec.Code != 303 || e.status(t) != "verification" {
		t.Fatalf("web submit %d %s", rec.Code, e.status(t))
	}
	if n := len(audits()); n != before {
		t.Fatalf("the website's writes left %d audit rows", n-before)
	}

	// the agent: the same three, then take back over the website's submit
	call("transition", map[string]any{"engagement": "acme", "finding": "F-001", "action": "take_back"})
	call("update_section", map[string]any{"engagement": "acme", "finding": "F-001", "section": "Description", "body": "Written by the agent."})
	if got := e.lastTrailer(t); got != mark {
		t.Fatalf("the agent's commit: trailer %q, want %q", got, mark)
	}
	call("add_chat_message", map[string]any{"engagement": "acme", "finding": "F-001", "text": "Posted by the agent."})

	l := audits()
	var mine []string
	for _, a := range l[:len(l)-before] {
		mine = append(mine, a.Actor+" "+a.Action+" "+a.Target+" "+a.Detail)
	}
	want := []string{"alice mcp.add_chat_message acme/F-001 " + mark, "alice mcp.update_section acme/F-001 " + mark, "alice mcp.transition acme/F-001 " + mark}
	if strings.Join(mine, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit rows:\n%s\nwant:\n%s", strings.Join(mine, "\n"), strings.Join(want, "\n"))
	}

	// where the website names who did it
	tag := fmt.Sprintf(`>#%d</span>`, id)
	chatHTML := e.do(t, "bob", "GET", fpath+"/chat", nil, nil).Body.String()
	msg := func(marker string) string { return part(chatHTML, `<div class="msg">`, `class="muted edmark"`, marker) }
	ev := func(marker string) string { return part(chatHTML, `<div class="chatev`, `</div>`, marker) }
	if p := msg("Posted by the agent."); !strings.Contains(p, tag) {
		t.Fatalf("the agent's message has no token tag:\n%s", p)
	}
	if p := msg("Posted on the website."); p == "" || strings.Contains(p, tag) {
		t.Fatalf("the website's message: %q", p)
	}
	if p := ev("took it back"); !strings.Contains(p, tag) {
		t.Fatalf("the agent's event has no token tag:\n%s", p)
	}
	if p := ev("submitted it"); p == "" || strings.Contains(p, tag) {
		t.Fatalf("the website's event: %q", p)
	}
	hist := e.do(t, "bob", "GET", fpath+"/history", nil, nil).Body.String()
	row := func(marker string) string { return part(hist, `<a class="ev`, `</a>`, marker) }
	if p := row("edited Description"); !strings.Contains(p, tag) {
		t.Fatalf("the agent's commit has no token tag on History:\n%s", p)
	}
	if p := row("edited Impact"); p == "" || strings.Contains(p, tag) {
		t.Fatalf("the website's commit on History: %q", p)
	}
	if p := row("took back"); !strings.Contains(p, tag) {
		t.Fatalf("the agent's event has no token tag on History:\n%s", p)
	}
	if p := row("submitted"); p == "" || strings.Contains(p, tag) {
		t.Fatalf("the website's event on History: %q", p)
	}
	// and in the stored chat rows
	msgs, err := d.Messages("acme", "F-001")
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, m := range msgs {
		rows = append(rows, fmt.Sprintf("%s%s %d", m.Event, m.Text, m.Token))
	}
	if got, want := strings.Join(rows, "|"), fmt.Sprintf("Posted on the website. 0|submit 0|take_back %d|Posted by the agent. %d", id, id); got != want {
		t.Fatalf("chat rows %s, want %s", got, want)
	}
}
