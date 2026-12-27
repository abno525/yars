package auth

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// An MCP account works by its tokens, from the first one on. No password logs
// it in, and a try is answered and counted as one of a name nobody has.
func TestMCPAccountTokensOnly(t *testing.T) {
	d := dbWithBot(t)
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
		if err := a.Confirm(by("bot"), pw); err != ErrRefused || a.Verify("bot", pw) {
			t.Errorf("%q confirms: %v", pw, err)
		}
	}
	if _, locked := a.LockedUntil("bot"); !locked {
		t.Error("the wrong passwords are not counted")
	}
}

// A try of an MCP account takes as long as one of a name nobody has, or the
// time would tell the two apart. Without a hash to compare it would be over a
// thousand times faster, so a tenth is a wide margin for a busy machine.
func TestMCPAccountLoginTakesAsLong(t *testing.T) {
	a := New(dbWithBot(t))
	hash, err := bcrypt.GenerateFromPassword([]byte("dummy"), 10)
	if err != nil {
		t.Fatal(err)
	}
	a.dummy = hash // of the cost of a real one, about; the tests' own is quick
	try := func(name string) time.Duration {
		start := time.Now()
		if _, ok := a.Login(name, "password-1"); ok {
			t.Fatalf("%s logs in", name)
		}
		return time.Since(start)
	}
	if nobody, bot := try("nobody"), try("bot"); bot < nobody/10 {
		t.Errorf("a try of the MCP account takes %v, of a name nobody has %v", bot, nobody)
	}
}

// Nobody makes a token for another person, whose name would stand on what it
// writes: only an MCP account gets its tokens from somebody else. The command
// line makes them for all.
func TestTokenForAnother(t *testing.T) {
	d := dbWithBot(t)
	if err := d.AddUser(config.User{Username: "alice", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	tk := NewTokens(d)
	spec := db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeRead}}
	for _, c := range []struct {
		actor, user string
		refused     bool
	}{{"dora", "alice", true}, {"dora", "bot", false}, {"dora", "dora", false}, {"cli", "alice", false}} {
		_, _, err := tk.Create(c.actor, c.user, spec)
		if errors.Is(err, ErrNotOwn) != c.refused || !c.refused && err != nil {
			t.Errorf("%s makes one for %s: %v", c.actor, c.user, err)
		}
		if l, err := tk.ListFor(c.user); err != nil || (len(l) == 0) != c.refused {
			t.Errorf("%s for %s: %d tokens, %v", c.actor, c.user, len(l), err)
		}
	}
}

// dbWithBot is a database with dora, a director, and the MCP account bot.
func dbWithBot(t *testing.T) *db.DB {
	t.Helper()
	d := newDB(t)
	for _, u := range []config.User{{Username: "dora", Role: "director"}, {Username: "bot", Role: "pentester", MCP: true}} {
		if err := d.AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	return d
}
