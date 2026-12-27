package db

import (
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// A change of an account and its line in the audit log are stored together or
// not at all.
func TestAccountChangeTakesItsLine(t *testing.T) {
	line := Line{Actor: "dora", Action: "user.test", Target: "bob", Detail: "why"}
	add := func(name string) config.User {
		return config.User{Username: name, Role: "pentester", PasswordHash: "h"}
	}
	drop := func(_ bool, err error) error { return err }
	for name, change := range map[string]func(d *DB) error{
		"add":            func(d *DB) error { return d.AddUser(add("new"), line) },
		"email":          func(d *DB) error { return d.SetEmail("bob", "b@example.test", line) },
		"password":       func(d *DB) error { return d.SetPassword("bob", "h2", line) },
		"reset":          func(d *DB) error { return d.ResetPassword("bob", "h2", line) },
		"own password":   func(d *DB) error { return d.ChangePassword(add("bob"), "h2", line) },
		"role":           func(d *DB) error { return d.SetRole("bob", "reviewer", line) },
		"admin":          func(d *DB) error { return d.SetAdmin("bob", true, line) },
		"disabled":       func(d *DB) error { return d.SetDisabled("bob", true, line) },
		"two-factor on":  func(d *DB) error { return d.SetTwoFactor(add("bob"), "enc", 0, nil, "", line) },
		"two-factor off": func(d *DB) error { return drop(d.DropTwoFactor("ann", "", line)) },
		"own factor off": func(d *DB) error { return drop(d.DropOwnTwoFactor(add("ann"), "", line)) },
		"delete":         func(d *DB) error { _, err := d.DeleteUserReport("bob", line); return err },
	} {
		t.Run(name, func(t *testing.T) {
			d, _ := open(t)
			for _, u := range []string{"ann", "bob"} {
				if err := d.AddUser(add(u)); err != nil {
					t.Fatal(err)
				}
			}
			if err := d.SetTwoFactor(add("ann"), "enc", 0, nil, ""); err != nil {
				t.Fatal(err)
			}
			was, err := d.Users()
			if err != nil {
				t.Fatal(err)
			}
			failAudit(t, d)
			if err := change(d); err == nil || !strings.Contains(err.Error(), "no audit") {
				t.Errorf("without a line: %v", err)
			}
			if now, err := d.Users(); err != nil || !slices.Equal(now, was) {
				t.Errorf("accounts %+v, were %+v (%v)", now, was, err)
			}
			if _, err := d.Exec("DROP TRIGGER t_audit"); err != nil {
				t.Fatal(err)
			}
			if err := change(d); err != nil {
				t.Fatal(err)
			}
			if now, err := d.Users(); err != nil || slices.Equal(now, was) {
				t.Errorf("nothing changed (%v)", err)
			}
			l, err := d.AuditLog(5)
			if err != nil || len(l) != 1 || l[0].Actor != "dora" || l[0].Action != "user.test" || l[0].Target != "bob" {
				t.Errorf("audit %+v %v", l, err)
			}
		})
	}
}

// The first account is not made without its line either.
func TestFirstAccountTakesItsLine(t *testing.T) {
	d, _ := open(t)
	failAudit(t, d)
	u := config.User{Username: "ann", Role: "director", PasswordHash: "h", IsAdmin: true}
	if err := d.AddFirstUser(u, Line{Actor: "ann", Action: "user.add", Target: "ann"}); err == nil {
		t.Error("made without its line")
	}
	if n, err := d.UserCount(); err != nil || n != 0 {
		t.Errorf("%d accounts, %v", n, err)
	}
}

// Recovery codes stay as they were when the line of the new ones is not
// written: the page shows none, and the old ones still open the account.
func TestNewRecoveryCodesTakeTheirLine(t *testing.T) {
	d, _ := open(t)
	u := config.User{Username: "ann", Role: "pentester", PasswordHash: "h"}
	if err := d.AddUser(u); err != nil {
		t.Fatal(err)
	}
	if err := d.SetTwoFactor(u, "enc", 0, []string{"old"}, ""); err != nil {
		t.Fatal(err)
	}
	failAudit(t, d)
	if err := d.SetRecovery(u, []string{"new"}, Line{Actor: "ann", Action: "user.2fa", Target: "ann"}); err == nil {
		t.Error("replaced without a line")
	}
	if ok, _, err := d.UseRecovery("ann", "old"); !ok || err != nil {
		t.Errorf("the old code: %v %v", ok, err)
	}
}
