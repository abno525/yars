package main

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
)

// yars useradd --mcp makes an account without a password: none is asked, and
// the token yars token add makes for it works at once.
func TestCLIMCPAccount(t *testing.T) {
	dir := accounts(t, false, "--role director --admin ann")
	d := openDB(t, dir)
	code, out, errOut := yars(t, "", "useradd", "--data", dir, "--mcp", "--role", "reviewer", "bot")
	if code != 0 || out != "" || errOut != "added bot as reviewer (MCP account)\nyars token add makes its token\n" {
		t.Fatalf("useradd --mcp: %d %q %q", code, out, errOut)
	}
	u, _, _ := d.User("bot")
	if !u.MCP || u.Role != "reviewer" || u.PasswordHash != "" || u.MustChange || u.IsAdmin {
		t.Fatalf("%+v", u)
	}
	if l, _ := d.AuditLog(1); l[0].Action != "user.add" || l[0].Detail != "role reviewer, MCP account" {
		t.Errorf("audit %+v", l[0])
	}
	code, out, errOut = yars(t, "", "token", "add", "--data", dir, "--scopes", "read", "bot")
	if code != 0 {
		t.Fatalf("token add: %d %s", code, errOut)
	}
	i := strings.Index(out, "yars_")
	if i < 0 {
		t.Fatalf("token add: %q", out)
	}
	if got, _, ok := auth.NewTokens(d).Verify(strings.Fields(out[i:])[0], db.TokenMCP); !ok || got.Username != "bot" {
		t.Errorf("the token: %v %+v", ok, got)
	}
	// it is told apart in the list
	if _, out, _ := yars(t, "", "users", "--data", dir); !strings.Contains(out, "\t-\t-\nbot\treviewer\t-\tenabled\t") || !strings.HasSuffix(out, "\t-\tmcp\n") {
		t.Errorf("yars users: %q", out)
	}
	// neither a password nor the admin flag, now or later
	const no = "an MCP account has no password and no admin flag\n"
	for _, args := range [][]string{
		{"useradd", "--data", dir, "--mcp", "--admin", "bot2"},
		{"passwd", "--data", dir, "bot"},
		{"admin", "--data", dir, "bot", "on"},
	} {
		if code, out, e := yars(t, "password-1\n", args...); code != 1 || out != "" || !strings.HasSuffix(e, no) {
			t.Errorf("%v: %d %q %q", args, code, out, e)
		}
	}
	if _, ok, _ := d.User("bot2"); ok {
		t.Error("the refused account was made")
	}
}

// It is not the first account: /setup is for a server without one, and nobody
// could sign in then.
func TestCLIMCPAccountNotFirst(t *testing.T) {
	dir := accounts(t, false)
	code, out, e := yars(t, "", "useradd", "--data", dir, "--mcp", "bot")
	if code != 1 || out != "" || !strings.HasSuffix(e, "an MCP account cannot be the first one: make that of an admin before it (yars useradd --admin)\n") {
		t.Errorf("useradd --mcp: %d %q %q", code, out, e)
	}
	if n, err := openDB(t, dir).UserCount(); err != nil || n != 0 {
		t.Errorf("%d accounts %v", n, err)
	}
}

// In the simple workflow it has no role to name either.
func TestCLIMCPAccountSimple(t *testing.T) {
	dir := accounts(t, true, "--admin anna")
	if code, out, e := yars(t, "", "useradd", "--data", dir, "--mcp", "bot"); code != 0 || out != "" || e != "added bot (MCP account)\nyars token add makes its token\n" {
		t.Fatalf("useradd --mcp: %d %q %q", code, out, e)
	}
	d := openDB(t, dir)
	if u, _, _ := d.User("bot"); !u.MCP || u.Role != "director" {
		t.Errorf("%+v", u)
	}
	if l, _ := d.AuditLog(1); l[0].Detail != "MCP account" {
		t.Errorf("audit %+v", l[0])
	}
}
