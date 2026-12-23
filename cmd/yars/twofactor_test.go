package main

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/secret"
)

// yars 2fa <user> off is the way back for the only admin who lost the phone:
// the password alone logs in again. It only turns off.
func TestTwoFactorOffCommand(t *testing.T) {
	dir := accounts(t, false, "--role director --admin ann", "--role pentester bob")
	d := openDB(t, dir)
	a := auth.New(d)
	a.Box = func() (*secret.Box, error) { return secret.Open(dir) }
	sec, err := auth.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.TurnOn("ann", sec, 0, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateSession("s-ann", "ann"); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Login("ann", "password-1"); ok {
		t.Fatal("the password alone logs in while it is on")
	}
	if _, out, _ := yars(t, "", "users", "--data", dir); !strings.Contains(out, "\t2fa\nbob\t") {
		t.Errorf("yars users: %q", out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"ann", "on"}, "yars: usage: yars 2fa --data <dir> <user> off\n"},
		{[]string{"ann"}, "yars: wrong arguments; see yars help\n"},
		{[]string{"ghost", "off"}, "yars: no user ghost\n"},
	} {
		if code, out, e := yars(t, "", append([]string{"2fa", "--data", dir}, c.args...)...); code != 1 || out != "" || e != c.want {
			t.Errorf("%v: %d %q %q", c.args, code, out, e)
		}
	}
	if n, _ := d.TwoFactorCount(); n != 1 {
		t.Fatal("a refused command turned it off")
	}
	if code, out, e := yars(t, "", "2fa", "--data", dir, "ann", "off"); code != 0 || out != "two-factor login of ann is off (their sessions ended)\n" || e != "" {
		t.Fatalf("off: %d %q %q", code, out, e)
	}
	if _, ok, _ := d.SessionUser("s-ann"); ok {
		t.Error("the session is still there")
	}
	l, _ := d.AuditLog(1)
	if len(l) != 1 || l[0].Actor != "cli" || l[0].Action != "user.2fa" || l[0].Target != "ann" || l[0].Detail != "off" {
		t.Errorf("audit %+v", l)
	}
	if _, ok := a.Login("ann", "password-1"); !ok {
		t.Error("the password alone does not log in")
	}
	before, _ := d.AuditLog(50)
	if code, out, e := yars(t, "", "2fa", "--data", dir, "bob", "off"); code != 0 || out != "bob has no two-factor login\n" || e != "" {
		t.Errorf("bob: %d %q %q", code, out, e)
	}
	if after, _ := d.AuditLog(50); len(after) != len(before) {
		t.Error("an audit row for nothing")
	}
}
