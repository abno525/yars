package auth

import (
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// An MCP account works by its tokens, from the first one on. No password logs
// it in, and a try is answered and counted as one of a name nobody has.
func TestMCPAccountTokensOnly(t *testing.T) {
	d := newDB(t)
	if err := d.AddUser(config.User{Username: "bot", Role: "pentester", MCP: true}); err != nil {
		t.Fatal(err)
	}
	tk, a := NewTokens(d), New(d)
	for _, kind := range []string{db.TokenMCP, db.TokenGit} {
		tok, _, err := tk.Create("dora", "bot", db.TokenSpec{Kind: kind, Scopes: []string{db.ScopeRead}})
		if err != nil {
			t.Fatal(err)
		}
		if u, _, ok := tk.Verify(tok, kind); !ok || u.Username != "bot" || !u.MCP {
			t.Errorf("a new %s token: %v %+v", kind, ok, u)
		}
	}
	// "dummy" is the password of the hash a name without an account is held to
	for _, pw := range []string{"", "dummy", "password-1"} {
		if tok, ok := a.Login("bot", pw); ok || tok != "" {
			t.Errorf("logs in with %q", pw)
		}
		if _, err := a.CheckErr("bot", pw); err != ErrRefused {
			t.Errorf("git with %q: %v", pw, err)
		}
		if a.Confirm("bot", pw) || a.Verify("bot", pw) {
			t.Errorf("%q confirms", pw)
		}
	}
	if _, locked := a.LockedUntil("bot"); !locked {
		t.Error("the wrong passwords are not counted")
	}
}
