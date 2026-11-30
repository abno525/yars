package db

import (
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// A token stored with "status" before submit, sign-off and approve were
// actions of their own keeps every step it could take: the upgrade adds the
// three to its list, once, and leaves every other list as it is.
func TestTokenScopeSplitMigration(t *testing.T) {
	d, _ := open(t)
	if err := d.AddUser(config.User{Username: "bob", Role: "reviewer"}); err != nil {
		t.Fatal(err)
	}
	put := func(hash, scopes string) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO tokens(hash, username, name, kind, scopes, engagements, expires, last4, created)
			VALUES (?, 'bob', '', 'mcp', ?, '[]', '', '', '2026-01-01T00:00:00Z')`, hash, scopes); err != nil {
			t.Fatal(err)
		}
	}
	put("old-status", `["comment","status"]`)
	put("old-edit", `["edit"]`)
	put("old-all", `"all"`)
	put("old-read", `"read"`)
	scopes := func(hash string) []string {
		t.Helper()
		ti, ok, err := d.TokenByHash(hash)
		if err != nil || !ok {
			t.Fatal(hash, err)
		}
		return ti.Scopes
	}
	for range 2 {
		rerun(t, d, "035-token-scope-split")
		if got := scopes("old-status"); !slices.Equal(got, []string{"comment", "status", "submit", "sign_off", "approve"}) {
			t.Fatalf("a status token after the upgrade: %v", got)
		}
		for hash, want := range map[string][]string{"old-edit": {"edit"}, "old-all": {ScopeAll}, "old-read": {ScopeRead}} {
			if got := scopes(hash); !slices.Equal(got, want) {
				t.Fatalf("%s after the upgrade: %v", hash, got)
			}
		}
	}
	ti, _, _ := d.TokenByHash("old-status")
	for _, act := range []string{"submit", "sign_off", "approve", "status", "comment"} {
		if !ti.Allows(act) {
			t.Errorf("the old status token may not %s", act)
		}
	}
	// a new token takes the actions one by one; unknown names stay refused
	if _, err := d.CreateToken("bob", "new", "abcd", TokenSpec{Kind: TokenMCP, Scopes: []string{"submit"}}); err != nil {
		t.Fatal(err)
	}
	if nt, _, _ := d.TokenByHash("new"); !nt.Allows("submit") || nt.Allows("approve") || nt.Allows("status") {
		t.Fatalf("a submit token %+v", nt)
	}
	if _, err := d.CreateToken("bob", "bad", "abcd", TokenSpec{Kind: TokenMCP, Scopes: []string{"sign-off"}}); err == nil {
		t.Fatal("an unknown action was stored")
	}
}
