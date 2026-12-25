package mcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

var carol = config.User{Username: "carol", Role: "reviewer"}

// withCarol puts a second reviewer on acme's team.
func withCarol(t *testing.T, f *fx) {
	t.Helper()
	users := append(slices.Clone(f.s.Users()), carol)
	f.s.Users = func() []config.User { return users }
	if err := f.s.Store.DB().AddMembers("acme", "carol"); err != nil {
		t.Fatal(err)
	}
}

// mcpToken is token 7 of an account, with the given actions.
func mcpToken(scopes ...string) db.TokenInfo {
	return db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: scopes}
}

// add_reviewer adds one name to the list as it is: nobody on it is dropped,
// and the caller needs neither the list nor a base.
func TestAddReviewerKeepsTheList(t *testing.T) {
	f := newFx(t)
	withCarol(t, f)
	f.ok(alice, "set_field", f001("field", "reviewers", "value", "bob"))
	if text := f.ok(alice, "add_reviewer", f001("reviewer", " carol ")); text != `{"ok":true,"reviewers":["bob","carol"]}` {
		t.Fatalf("%s", text)
	}
	// a name on the list already is no error
	if text := f.ok(bob, "add_reviewer", f001("reviewer", "bob")); text != `{"ok":true,"reviewers":["bob","carol"]}` {
		t.Fatalf("again: %s", text)
	}
	// also when that account may review no more
	if err := f.s.Store.DB().RemoveMember("acme", "carol"); err != nil {
		t.Fatal(err)
	}
	if text := f.ok(alice, "add_reviewer", f001("reviewer", "carol")); text != `{"ok":true,"reviewers":["bob","carol"]}` {
		t.Fatalf("off the team: %s", text)
	}
	// and a whole list keeps them, but does not bring them back
	f.ok(alice, "set_field", f001("field", "reviewers", "value", "bob, carol, dora"))
	f.ok(alice, "set_field", f001("field", "reviewers", "value", "bob, dora"))
	text, isErr := f.call(alice, "set_field", f001("field", "reviewers", "value", "bob, carol"))
	refused(t, "taken off before", text, isErr, "invalid", "carol is not a reviewer")
	if ref, _ := f.s.Store.Finding("acme", "001"); !slices.Equal(ref.F.Meta.Reviewers, []string{"bob", "dora"}) {
		t.Fatalf("reviewers %v", ref.F.Meta.Reviewers)
	}
}

func TestAddReviewerRefusals(t *testing.T) {
	f := newFx(t)
	withCarol(t, f)
	const noReviewer = " is not a reviewer or director account on the engagement's team (or is an author of the finding)"
	for _, c := range []struct {
		what       string
		u          config.User
		reviewer   string
		code, says string
	}{
		{"a pentester", alice, "pen2", "invalid", "pen2" + noReviewer},
		{"the author", alice, "alice", "invalid", "alice" + noReviewer},
		{"an unknown name", alice, "zed", "invalid", "zed" + noReviewer},
		{"two names", alice, "bob,carol", "invalid", "bob,carol" + noReviewer},
		{"no name", alice, " ", "invalid", `missing argument "reviewer"`},
		{"by a pentester who is not the author", pen2, "carol", "not_allowed", "only a reviewer, the author, a director or a lead can assign reviewers"},
		{"a reviewer themselves", bob, "bob", "not_allowed", "only the author, a director or a lead can make you a reviewer"},
	} {
		text, isErr := f.call(c.u, "add_reviewer", f001("reviewer", c.reviewer))
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	// a reviewer adds someone else
	f.ok(bob, "add_reviewer", f001("reviewer", "dora"))
	if err := f.s.Store.DB().RemoveMember("acme", "carol"); err != nil {
		t.Fatal(err)
	}
	text, isErr := f.call(alice, "add_reviewer", f001("reviewer", "carol"))
	refused(t, "off the team", text, isErr, "invalid", "carol"+noReviewer)
	if ref, _ := f.s.Store.Finding("acme", "001"); !slices.Equal(ref.F.Meta.Reviewers, []string{"dora"}) {
		t.Fatalf("reviewers %v", ref.F.Meta.Reviewers)
	}

	done := stateFx(t, "complete")
	withCarol(t, done)
	text, isErr = done.call(dora, "add_reviewer", f001("reviewer", "carol"))
	refused(t, "a complete finding", text, isErr, "not_allowed", "reviewers can only change in draft or verification")

	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	text, isErr = f.call(alice, "add_reviewer", f001("reviewer", "bob"))
	refused(t, "an archived engagement", text, isErr, "archived", "archived")
}

// The simple workflow has no reviewers: the store refuses, whatever the name.
func TestAddReviewerSimple(t *testing.T) {
	f := newSimpleFx(t)
	for _, name := range []string{"ben", "nobody"} {
		text, isErr := f.call(anna, "add_reviewer", f001("reviewer", name))
		refused(t, name, text, isErr, "not_allowed", "not allowed: the simple workflow has no reviewers")
	}
}

// merge_finding moves one finding into another as the website's Merge does:
// directors only, the source withdrawn with where it went.
func TestMergeFindingTool(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "create_finding", map[string]any{"engagement": "acme", "title": "SQL injection in search"})
	f.ok(alice, "update_section", map[string]any{"engagement": "acme", "finding": "F-002", "section": "Impact", "body": "Reads every order."})
	merge := func(from, into string) map[string]any {
		return map[string]any{"engagement": "acme", "finding": from, "into": into}
	}
	for _, c := range []struct {
		what       string
		u          config.User
		args       map[string]any
		code, says string
	}{
		{"a pentester", alice, merge("F-002", "F-001"), "not_allowed", "only a director or a lead can merge findings"},
		{"a reviewer", bob, merge("F-002", "F-001"), "not_allowed", "only a director or a lead can merge findings"},
		{"into itself", dora, merge("F-001", "1"), "invalid", "a finding can't be merged into itself"},
		{"no target", dora, merge("F-002", " "), "invalid", `missing argument "into"`},
		{"an unknown target", dora, merge("F-002", "F-009"), "not_found", `unknown finding "F-009"`},
		{"an unknown source", dora, merge("F-009", "F-001"), "not_found", "not found"},
	} {
		text, isErr := f.call(c.u, "merge_finding", c.args)
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	if m := message(t, f.ok(dora, "merge_finding", merge("F-002", "F-001"))); m != "merged F-002 into F-001; F-002 is withdrawn" {
		t.Fatalf("%s", m)
	}
	text, _ := f.wire(alice, "read_finding", map[string]any{"engagement": "acme", "finding": "F-002"})
	st, _ := object(t, "F-002", text)["state"].(map[string]any)
	w, _ := st["withdrawn"].(map[string]any)
	theirs, _ := w["untrusted"].(map[string]any)
	if st["status"] != "withdrawn" || w["by"] != "dora" || theirs["reason"] != "merged into F-001" {
		t.Fatalf("the source's state: %v", st)
	}
	ref, err := f.s.Store.Finding("acme", "001")
	if err != nil {
		t.Fatal(err)
	}
	if impact, _ := ref.F.Section("Impact"); !strings.Contains(impact, "### Merged from F-002\n\nReads every order.") {
		t.Fatalf("the target's Impact: %q", impact)
	}
	if got := f.lastCommit(); got != "dora|F-001: merge F-002" {
		t.Fatalf("commit %q", got)
	}

	f.ok(alice, "create_finding", map[string]any{"engagement": "acme", "title": "XSS"})
	text, isErr := f.call(dora, "merge_finding", merge("F-003", "F-002"))
	refused(t, "into a withdrawn finding", text, isErr, "not_allowed", "F-002 is withdrawn")
	text, isErr = f.call(dora, "merge_finding", merge("F-002", "F-001"))
	refused(t, "a withdrawn finding", text, isErr, "not_allowed", "withdrawn")
	addTemplate(t, f, "sqli", "SQL injection")
	saveTpl(t, f, "sqli", "Reads {{host}}.")
	f.ok(alice, "create_finding", map[string]any{"engagement": "acme", "title": "SQLi", "template": "sqli"})
	text, isErr = f.call(dora, "merge_finding", merge("F-004", "F-001"))
	refused(t, "a placeholder", text, isErr, "not_allowed", "cannot merge F-004: fill {{host}} in Impact")
	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	text, isErr = f.call(dora, "merge_finding", merge("F-003", "F-001"))
	refused(t, "an archived engagement", text, isErr, "archived", "archived")
}

// A merge withdraws one finding and writes into another: a token needs both
// actions. Its rows name the token.
func TestMergeFindingToken(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "create_finding", map[string]any{"engagement": "acme", "title": "XSS"})
	f.ok(alice, "update_section", map[string]any{"engagement": "acme", "finding": "F-002", "section": "Impact", "body": "Runs a script."})
	args := map[string]any{"engagement": "acme", "finding": "F-002", "into": "F-001"}
	text, isErr := f.callTok(dora, mcpToken("status"), "merge_finding", args)
	refused(t, "status only", text, isErr, "not_allowed", "not allowed: this token may not edit findings")
	text, isErr = f.callTok(dora, mcpToken("edit"), "merge_finding", args)
	refused(t, "edit only", text, isErr, "not_allowed", "not allowed: this token may not change status")
	if text, isErr := f.callTok(dora, mcpToken("status", "edit"), "merge_finding", args); isErr {
		t.Fatalf("with both: %s", text)
	}
	if got := f.auditRows()[0]; got != "dora mcp.merge_finding acme/F-002 token #7" {
		t.Fatalf("audit row %q", got)
	}
	if got := f.trailer(); got != "token #7" {
		t.Fatalf("trailer %q", got)
	}
}

// In the simple workflow every account merges.
func TestMergeFindingSimple(t *testing.T) {
	f := newSimpleFx(t)
	f.ok(anna, "create_finding", map[string]any{"engagement": "acme", "title": "XSS"})
	if m := message(t, f.ok(ben, "merge_finding", map[string]any{"engagement": "acme", "finding": "F-002", "into": "F-001"})); m != "merged F-002 into F-001; F-002 is withdrawn" {
		t.Fatalf("%s", m)
	}
}

// reopen_thread opens a resolved thread without a message; an open one is
// refused, so a retry leaves no second marker.
func TestReopenThreadTool(t *testing.T) {
	f := newFx(t)
	id, _ := object(t, "chat", f.ok(alice, "add_chat_message", f001("text", "why admins only?")))["id"].(string)
	open := func() bool { return strings.Contains(f.ok(alice, "read_finding", f001()), id) }
	f.ok(alice, "resolve_thread", f001("thread", id))
	if open() {
		t.Fatal("the resolved thread is listed as open")
	}
	if m := message(t, f.ok(bob, "reopen_thread", f001("thread", id))); m != "reopened" || !open() {
		t.Fatalf("%s, open %v", m, open())
	}
	for _, c := range []struct{ what, thread, says string }{
		{"again", id, "thread is not resolved"},
		{"no such thread", "nope", "unknown thread nope"},
		{"no thread", " ", `missing argument "thread"`},
	} {
		text, isErr := f.call(bob, "reopen_thread", f001("thread", c.thread))
		refused(t, c.what, text, isErr, "invalid", c.says)
	}
	if msgs, _ := f.s.Store.Chat("acme", "001"); len(msgs) != 3 || msgs[2].Reopens != id || msgs[2].User != "bob" {
		t.Fatalf("chat %+v", msgs)
	}
	text, isErr := f.callTok(bob, mcpToken("edit"), "reopen_thread", f001("thread", id))
	refused(t, "edit only", text, isErr, "not_allowed", "not allowed: this token may not comment or resolve")
	f.ok(alice, "resolve_thread", f001("thread", id))
	if text, isErr := f.callTok(bob, mcpToken("comment"), "reopen_thread", f001("thread", id)); isErr {
		t.Fatalf("with comment: %s", text)
	}
	f.ok(alice, "resolve_thread", f001("thread", id))
	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	text, isErr = f.call(alice, "reopen_thread", f001("thread", id))
	refused(t, "an archived engagement", text, isErr, "archived", "archived")
}

func TestAddReviewerToken(t *testing.T) {
	f := newFx(t)
	text, isErr := f.callTok(alice, mcpToken("edit"), "add_reviewer", f001("reviewer", "bob"))
	refused(t, "edit only", text, isErr, "not_allowed", "not allowed: this token may not assign reviewers")
	if text, isErr := f.callTok(alice, mcpToken("reviewers"), "add_reviewer", f001("reviewer", "bob")); isErr {
		t.Fatalf("with reviewers: %s", text)
	}
	if got := f.auditRows()[0]; got != "alice mcp.add_reviewer acme/F-001 token #7" {
		t.Fatalf("audit row %q", got)
	}
}
