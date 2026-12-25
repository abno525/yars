package mcp

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// credits are the author, co-authors and finders list_findings gives for
// finding id of acme.
func credits(t *testing.T, f *fx, u config.User, id string) (author string, co, found []string) {
	t.Helper()
	var rows []struct {
		ID, Author string
		CoAuthors  []string `json:"co_authors"`
		FoundBy    []string `json:"found_by"`
	}
	itemsOf(t, f.ok(u, "list_findings", map[string]any{"engagement": "acme"}), &rows)
	for _, r := range rows {
		if r.ID == id {
			return r.Author, r.CoAuthors, r.FoundBy
		}
	}
	t.Fatalf("no %s in %+v", id, rows)
	return
}

// set_field sets who found it by the website's rules, both readers name them,
// and list_findings filters by them.
func TestSetFieldFoundBy(t *testing.T) {
	f := newFx(t)
	f.accounts(alice, pen2, bob, dora)
	_, set := fieldFx(t, f, "acme")
	read := func() (found []string, base string) {
		var rd struct {
			FoundBy []string          `json:"found_by"`
			Bases   map[string]string `json:"field_bases"`
		}
		json.Unmarshal([]byte(f.ok(alice, "read_finding", f001())), &rd)
		return rd.FoundBy, rd.Bases["found_by"]
	}
	none, base := read()
	if len(none) != 0 || base == "" {
		t.Fatalf("before: %q, base %q", none, base)
	}
	m, isErr := set(alice, "found_by", " bob ", base)
	got, now := read()
	if isErr || m["base"] != now || !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("the answer %v, read_finding %q with base %q", m, got, now)
	}
	if _, _, found := credits(t, f, alice, "F-001"); !slices.Equal(found, []string{"bob"}) {
		t.Errorf("list_findings: %q", found)
	}
	if m, isErr := set(alice, "found_by", "dora", base); !isErr || m["code"] != "conflict" || m["message"] != stale {
		t.Errorf("the base of before: %v", m)
	}
	if m, isErr := set(pen2, "found_by", "pen2", now); !isErr || m["code"] != "not_allowed" {
		t.Errorf("a colleague: %v", m)
	}
	if m, isErr := set(alice, "found_by", "bob,zed", now); !isErr || m["message"] != "not allowed: zed is not an enabled account" {
		t.Errorf("no account: %v", m)
	}
	if m, isErr := set(alice, "found_by", "dora,dora", now); !isErr || m["code"] != "invalid" {
		t.Errorf("twice: %v", m)
	}
	for name, want := range map[string]string{"bob": `"id":"F-001"`, "alice": `"items":[]`} {
		if out := f.ok(alice, "list_findings", map[string]any{"engagement": "acme", "found_by": name}); !strings.Contains(out, want) {
			t.Errorf("found by %s: %s", name, out)
		}
	}
}

// create_finding takes who found it.
func TestCreateFindingFoundBy(t *testing.T) {
	f := newFx(t)
	f.accounts(alice, bob, dora)
	args := map[string]any{"engagement": "acme", "title": "Open bucket", "found_by": "bob"}
	f.ok(alice, "create_finding", args)
	if author, _, found := credits(t, f, alice, "F-002"); author != "alice" || !slices.Equal(found, []string{"bob"}) {
		t.Errorf("author %q, found by %q", author, found)
	}
	args["found_by"] = "zed"
	text, isErr := f.call(alice, "create_finding", args)
	refused(t, "no account", text, isErr, "not_allowed", "zed is not an enabled account")
}

// make_finding names a writer; whoever wrote the lead found it.
func TestMakeFindingWriter(t *testing.T) {
	f := newFx(t)
	f.accounts(alice, bob, dora)
	f.ok(alice, "create_lead", newLead("state", "info"))
	text, isErr := f.call(alice, "make_finding", l001("writer", "zed"))
	refused(t, "no account", text, isErr, "invalid", "zed is not an enabled account on this engagement's team")
	f.ok(alice, "make_finding", l001("writer", "bob"))
	if author, _, found := credits(t, f, alice, "F-002"); author != "bob" || !slices.Equal(found, []string{"alice"}) {
		t.Errorf("author %q, found by %q", author, found)
	}
}

// hand_over makes somebody else the author; the old one found it, and stays a
// co-author when asked to.
func TestHandOverTool(t *testing.T) {
	f := newFx(t)
	f.accounts(alice, pen2, bob, dora)
	for _, c := range []struct {
		what       string
		u          config.User
		args       map[string]any
		code, says string
	}{
		{"nobody named", alice, f001(), "invalid", `missing argument "to"`},
		{"a colleague", pen2, f001("to", "pen2"), "not_allowed", "only the author, a director or a lead can hand the finding over"},
		{"no account", alice, f001("to", "zed"), "not_allowed", "zed is not an enabled account on this engagement's team"},
		{"the author", alice, f001("to", "alice"), "not_allowed", "alice is the author already"},
		{"another author than the one read", alice, f001("to", "bob", "from", "pen2"), "conflict", "the finding changed since you read it"},
	} {
		text, isErr := f.call(c.u, "hand_over", c.args)
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	text, isErr := f.callTok(alice, mcpToken("create"), "hand_over", f001("to", "bob"))
	refused(t, "a token without edit", text, isErr, "not_allowed", "this token may not")
	args := f001("to", "bob", "from", "alice")
	args["stay"] = true
	text, isErr = f.callTok(alice, db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: []string{db.ScopeRead, "edit"}}, "hand_over", args)
	if isErr || message(t, text) != "handed F-001 over to bob" {
		t.Fatalf("%s", text)
	}
	if author, co, found := credits(t, f, alice, "F-001"); author != "bob" || !slices.Equal(co, []string{"alice"}) || !slices.Equal(found, []string{"alice"}) {
		t.Errorf("author %q, co-authors %q, found by %q", author, co, found)
	}
	if got := f.auditRows()[0]; got != "alice mcp.hand_over acme/F-001 token #7" {
		t.Errorf("audit row %q", got)
	}
}
