package mcp

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// trailer is the Via trailer of the engagement's newest commit.
func (f *fx) trailer() string {
	out, _ := exec.Command("git", "-C", filepath.Join(f.dir, "engagements", "acme"), "log", "-1", "--format=%(trailers:key=Via,valueonly)").Output()
	return strings.TrimSpace(string(out))
}

// auditRows are the audit rows, newest first, as "actor action target detail".
func (f *fx) auditRows() []string {
	f.t.Helper()
	l, err := f.s.Store.DB().AuditLog(1000)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, a := range l {
		out = append(out, a.Actor+" "+a.Action+" "+a.Target+" "+a.Detail)
	}
	return out
}

// A write through a token is marked with the token's number (the commit's
// trailer, the audit row, read_chat and list_history); a read, a refused
// call and a call without a token are not.
func TestTokenWritesAreMarked(t *testing.T) {
	f := newFx(t)
	tk := db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}}
	before := len(f.auditRows())
	if _, isErr := f.callTok(alice, tk, "read_finding", map[string]any{"engagement": "acme", "finding": "F-001"}); isErr {
		t.Fatal("read")
	}
	if _, isErr := f.callTok(alice, tk, "update_section", map[string]any{"engagement": "acme", "finding": "F-001", "section": "Nope", "body": "x"}); !isErr {
		t.Fatal("an unknown section was taken")
	}
	if n := len(f.auditRows()); n != before {
		t.Fatalf("a read and a refused call left %d audit rows", n-before)
	}
	// without a token (yars mcp over stdio): no mark
	f.ok(alice, "update_section", map[string]any{"engagement": "acme", "finding": "F-001", "section": "Impact", "body": "by hand"})
	if got := f.trailer(); got != "" {
		t.Fatalf("a call without a token has a trailer %q", got)
	}
	if n := len(f.auditRows()); n != before {
		t.Fatal("a call without a token was audited")
	}
	if out, isErr := f.callTok(alice, tk, "create_finding", map[string]any{"engagement": "acme", "title": "XSS"}); isErr {
		t.Fatal(out)
	}
	if got := f.trailer(); got != "token #7" {
		t.Fatalf("trailer %q", got)
	}
	if _, isErr := f.callTok(alice, tk, "add_chat_message", map[string]any{"engagement": "acme", "finding": "F-002", "text": "which page?"}); isErr {
		t.Fatal("chat")
	}
	rows := f.auditRows()
	if got := strings.Join(rows[:len(rows)-before], "\n"); got != "alice mcp.add_chat_message acme/F-002 token #7\nalice mcp.create_finding acme/F-002 token #7" {
		t.Fatalf("audit rows:\n%s", got)
	}
	if out, _ := f.callTok(alice, tk, "list_history", map[string]any{"engagement": "acme", "finding": "F-002"}); !strings.Contains(out, `"token":7`) {
		t.Fatalf("list_history %s", out)
	}
	if out, _ := f.callTok(alice, tk, "list_history", map[string]any{"engagement": "acme", "finding": "F-001"}); strings.Contains(out, `"token"`) {
		t.Fatalf("list_history of commits made without a token %s", out)
	}
	if out, _ := f.callTok(alice, tk, "read_chat", map[string]any{"engagement": "acme", "finding": "F-002"}); !strings.Contains(out, `"token":7`) {
		t.Fatalf("read_chat %s", out)
	}
}
