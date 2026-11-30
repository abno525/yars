package mcp

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// keyFx is f with alice's two tokens stored (the keys of a call belong to
// the token, which the database must know).
func keyFx(t *testing.T) (*fx, db.TokenInfo, db.TokenInfo) {
	t.Helper()
	f := newFx(t)
	d := f.s.Store.DB()
	if err := d.AddUser(config.User{Username: "alice", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	var toks []db.TokenInfo
	for _, h := range []string{"one", "two"} {
		id, err := d.CreateToken("alice", "hash-"+h, "abcd", db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
		if err != nil {
			t.Fatal(err)
		}
		toks = append(toks, db.TokenInfo{ID: id, User: "alice", Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	}
	return f, toks[0], toks[1]
}

func (f *fx) findingCount() int {
	f.t.Helper()
	dirs, err := f.s.Store.FindingDirs("acme")
	if err != nil {
		f.t.Fatal(err)
	}
	return len(dirs)
}

func (f *fx) messageCount() int {
	f.t.Helper()
	msgs, err := f.s.Store.DB().Messages("acme", "F-001")
	if err != nil {
		f.t.Fatal(err)
	}
	return len(msgs)
}

// wireTok is callTok with the answer as the server sent it.
func (f *fx) wireTok(u config.User, tk db.TokenInfo, tool string, args map[string]any) (string, bool) {
	f.t.Helper()
	return f.callTok(u, tk, tool, args)
}

// A key whose call has not answered refuses a second call as busy; a call
// refused first (an archived engagement) keeps nothing, so its retry runs;
// a replay writes no second audit row; a key needs a token and the server's
// database; a key must be printable ASCII without spaces.
func TestIdempotencyKeyEdges(t *testing.T) {
	f, one, _ := keyFx(t)
	d := f.s.Store.DB()
	create := map[string]any{"engagement": "acme", "title": "XSS", "idempotency_key": "k-1"}
	sum, err := argsHash("create_finding", create)
	if err != nil {
		t.Fatal(err)
	}
	// another call holds k-1 and has not answered (a request still running)
	if _, _, err := d.KeyBegin(one.ID, "k-1", "create_finding", sum); err != nil {
		t.Fatal(err)
	}
	if out, isErr := f.wireTok(alice, one, "create_finding", create); !isErr || !strings.Contains(out, `"code":"busy"`) || f.findingCount() != 1 {
		t.Fatalf("a second call while the first runs: %s", out)
	}
	// refused first: nothing kept
	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	create["idempotency_key"] = "k-2"
	if out, isErr := f.wireTok(alice, one, "create_finding", create); !isErr || !strings.Contains(out, "archived") {
		t.Fatalf("archived: %s", out)
	}
	if err := f.s.Store.Unarchive("acme", dora); err != nil {
		t.Fatal(err)
	}
	audits := len(f.auditRows())
	first, isErr := f.wireTok(alice, one, "create_finding", create)
	if isErr || f.findingCount() != 2 {
		t.Fatalf("the retry after the refusal: %s", first)
	}
	if again, _ := f.wireTok(alice, one, "create_finding", create); again != first || len(f.auditRows()) != audits+1 {
		t.Fatalf("a replay: %s, %d audit rows (want %d)", again, len(f.auditRows()), audits+1)
	}
	for _, bad := range []string{"has space", "", strings.Repeat("k", 129), "tab\there", "é"} {
		create["idempotency_key"] = bad
		out, isErr := f.wireTok(alice, one, "create_finding", create)
		if bad == "" {
			if isErr {
				t.Errorf("an empty key is no key: %s", out)
			}
			continue
		}
		if !isErr || !strings.Contains(out, `"code":"invalid"`) {
			t.Errorf("key %q: %s", bad, out)
		}
	}
	n := f.findingCount()
	// no token (the server's own stdio) and no database (a clone)
	create["idempotency_key"] = "k-3"
	if out, isErr := f.call(alice, "create_finding", create); !isErr || !strings.Contains(out, `"code":"invalid"`) {
		t.Errorf("without a token: %s", out)
	}
	if out, isErr := cloneOf(t, f).call(alice, "create_finding", create); !isErr || !strings.Contains(out, `"code":"no_database"`) {
		t.Errorf("on a clone: %s", out)
	}
	if f.findingCount() != n {
		t.Fatal("a refused key wrote")
	}
}

// A retry of create_finding or add_chat_message with the same
// idempotency_key gets the first answer again, word for word, and writes
// nothing more; the key with other arguments or another tool is refused; a
// key is the token's own.
func TestIdempotencyKey(t *testing.T) {
	f, one, two := keyFx(t)
	create := map[string]any{"engagement": "acme", "title": "XSS in search", "idempotency_key": "create-1"}
	first, isErr := f.wireTok(alice, one, "create_finding", create)
	if isErr {
		t.Fatal(first)
	}
	again, isErr := f.wireTok(alice, one, "create_finding", create)
	if isErr || again != first || f.findingCount() != 2 {
		t.Fatalf("a retry: %s (first %s), %d findings", again, first, f.findingCount())
	}
	// other arguments or another tool with the same key: refused, nothing written
	other := map[string]any{"engagement": "acme", "title": "XSS in login", "idempotency_key": "create-1"}
	if out, isErr := f.wireTok(alice, one, "create_finding", other); !isErr || !strings.Contains(out, `"code":"invalid"`) || f.findingCount() != 2 {
		t.Fatalf("the key with another title: %s, %d findings", out, f.findingCount())
	}
	msg := map[string]any{"engagement": "acme", "finding": "F-001", "text": "which page?", "idempotency_key": "create-1"}
	if out, isErr := f.wireTok(alice, one, "add_chat_message", msg); !isErr || !strings.Contains(out, `"code":"invalid"`) || f.messageCount() != 0 {
		t.Fatalf("the key with another tool: %s", out)
	}
	// another token's key of the same name is another key
	if out, isErr := f.wireTok(alice, two, "create_finding", create); isErr || out == first || f.findingCount() != 3 {
		t.Fatalf("the other token: %s, %d findings", out, f.findingCount())
	}
	// a chat message the same way
	msg["idempotency_key"] = "msg-1"
	m1, isErr := f.wireTok(alice, one, "add_chat_message", msg)
	if isErr {
		t.Fatal(m1)
	}
	if m2, isErr := f.wireTok(alice, one, "add_chat_message", msg); isErr || m2 != m1 || f.messageCount() != 1 {
		t.Fatalf("a retried message: %s (first %s), %d messages", m2, m1, f.messageCount())
	}
	// without a key every call writes, as before
	plain := map[string]any{"engagement": "acme", "finding": "F-001", "text": "which page?"}
	f.wireTok(alice, one, "add_chat_message", plain)
	f.wireTok(alice, one, "add_chat_message", plain)
	if n := f.messageCount(); n != 3 {
		t.Fatalf("%d messages", n)
	}
}
