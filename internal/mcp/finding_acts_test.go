package mcp

import (
	"slices"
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
}

func TestAddReviewerRefusals(t *testing.T) {
	f := newFx(t)
	withCarol(t, f)
	const noReviewer = " is not a reviewer or director account on the engagement's team (or is the author)"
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
		{"by a pentester who is not the author", pen2, "carol", "not_allowed", "only a reviewer, the author or a director can assign reviewers"},
		{"a reviewer themselves", bob, "bob", "not_allowed", "only the author or a director can make you a reviewer"},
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
