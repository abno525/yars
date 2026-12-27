package db

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

// bobUser is withAccounts' bob as he was when he was checked.
var bobUser = config.User{Username: "bob", Role: "pentester", PasswordHash: "pb"}

// withAccounts is a database with ann (an admin) and bob.
func withAccounts(t *testing.T) *DB {
	t.Helper()
	d := openTest(t)
	for _, u := range []config.User{{Username: "ann", Role: "director", IsAdmin: true, PasswordHash: "pa"}, bobUser} {
		if err := d.AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// alive are the sessions of hashes that hold.
func alive(t *testing.T, d *DB, hashes ...string) string {
	t.Helper()
	out := ""
	for _, h := range hashes {
		if _, ok, err := d.SessionAlive(h); err != nil {
			t.Fatal(err)
		} else if ok {
			out += h + " "
		}
	}
	return out
}

// The second factor on, read and off: the account says so, the sessions but
// the kept one end each time, and the rows go with the account.
func TestTwoFactorTables(t *testing.T) {
	d := withAccounts(t)
	for _, s := range []string{"b1", "b2"} {
		d.CreateSession(s, "bob")
	}
	d.CreateSession("a1", "ann")
	if u, _, _ := d.User("bob"); u.TwoFactor {
		t.Fatal("on for a new account")
	}
	if _, ok, err := d.TwoFactor("bob"); ok || err != nil {
		t.Fatalf("read before it is on: %v %v", ok, err)
	}
	if err := d.SetTwoFactor(bobUser, "enc", 7, []string{"h1", "h2", "h3"}, "b1"); err != nil {
		t.Fatal(err)
	}
	if got := alive(t, d, "a1", "b1", "b2"); got != "a1 b1 " {
		t.Errorf("sessions after on: %s", got)
	}
	if u, _, _ := d.User("bob"); !u.TwoFactor {
		t.Error("User does not say it is on")
	}
	us, err := d.Users()
	if err != nil || len(us) != 2 || us[0].TwoFactor || !us[1].TwoFactor {
		t.Errorf("Users: %+v %v", us, err)
	}
	if f, ok, err := d.TwoFactor("bob"); err != nil || !ok || f.Secret != "enc" || f.Last != 7 || f.Created == "" {
		t.Errorf("read: %+v %v %v", f, ok, err)
	}
	if n, err := d.RecoveryLeft("bob"); err != nil || n != 3 {
		t.Errorf("%d codes left, %v", n, err)
	}
	if err := d.SetRecovery(bobUser, []string{"n1", "n2"}); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := d.UseRecovery("bob", "h1"); ok {
		t.Error("a replaced code is good")
	}
	if ok, left, err := d.UseRecovery("bob", "n1"); !ok || left != 1 || err != nil {
		t.Errorf("a new code: %v, %d left, %v", ok, left, err)
	}
	d.CreateSession("b3", "bob")
	if was, err := d.DropTwoFactor("bob", "b3"); !was || err != nil {
		t.Fatalf("off: %v %v", was, err)
	}
	if got := alive(t, d, "a1", "b1", "b3"); got != "a1 b3 " {
		t.Errorf("sessions after off: %s", got)
	}
	if was, err := d.DropTwoFactor("bob", ""); was || err != nil {
		t.Errorf("off a second time: %v %v", was, err)
	}
	if got := alive(t, d, "b3"); got != "b3 " {
		t.Error("turning off what is off ended a session")
	}
	if u, _, _ := d.User("bob"); u.TwoFactor || count(t, d, "recovery_codes") != 0 {
		t.Error("something is left after off")
	}
	if err := d.SetRecovery(bobUser, []string{"x"}); err == nil {
		t.Error("recovery codes without a second factor")
	}
	if err := d.SetTwoFactor(bobUser, "enc", 1, []string{"h1"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	if a, b := count(t, d, "two_factor"), count(t, d, "recovery_codes"); a+b != 0 {
		t.Errorf("a deleted account leaves %d and %d rows", a, b)
	}
}

// atOnce runs f in 20 goroutines and counts how often it says yes.
func atOnce(t *testing.T, f func(i int) (bool, error)) int {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := 0
	for i := range 20 {
		wg.Go(func() {
			ok, err := f(i)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			if ok {
				n++
			}
		})
	}
	wg.Wait()
	return n
}

func TestUseStepOnce(t *testing.T) {
	d := withAccounts(t)
	if err := d.SetTwoFactor(bobUser, "enc", 10, nil, ""); err != nil {
		t.Fatal(err)
	}
	if n := atOnce(t, func(int) (bool, error) { return d.UseStep("bob", 12) }); n != 1 {
		t.Errorf("one code was good %d times", n)
	}
	for step, want := range map[int64]bool{11: false, 12: false} {
		if ok, _ := d.UseStep("bob", step); ok != want {
			t.Errorf("step %d after 12: %v", step, ok)
		}
	}
	if ok, _ := d.UseStep("bob", 13); !ok {
		t.Error("the next step is refused")
	}
	if ok, _ := d.UseStep("ann", 13); ok {
		t.Error("a step of an account without a second factor")
	}
}

func TestUseRecoveryOnce(t *testing.T) {
	d := withAccounts(t)
	if err := d.SetTwoFactor(bobUser, "enc", 0, []string{"h1", "h2"}, ""); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := d.UseRecovery("ann", "h1"); ok {
		t.Error("another account's code is good")
	}
	if n := atOnce(t, func(int) (bool, error) { ok, _, err := d.UseRecovery("bob", "h1"); return ok, err }); n != 1 {
		t.Errorf("one code was good %d times", n)
	}
	if n, _ := d.RecoveryLeft("bob"); n != 1 {
		t.Errorf("%d left", n)
	}
}

// A right password that waits for its code gives back its own try, never
// the failures before it.
func TestLoginHalfKeepsFailures(t *testing.T) {
	d := withAccounts(t)
	for range LoginTries - 1 {
		d.LoginAttempt("bob")
		d.LoginDone("bob", false)
	}
	for range 3 {
		if ok, _, _, err := d.LoginAttempt("bob"); !ok || err != nil {
			t.Fatalf("a right password is refused: %v", err)
		}
		if err := d.LoginHalf("bob"); err != nil {
			t.Fatal(err)
		}
	}
	d.LoginAttempt("bob")
	if locked, _, _ := d.LoginDone("bob", false); !locked {
		t.Fatal("the fifth failure does not lock")
	}
	if err := d.LoginHalf("bob"); err != nil {
		t.Fatal(err)
	}
	if _, locked, _ := d.LockedUntil("bob"); !locked {
		t.Fatal("a half login ended the lockout")
	}
}

// A second factor that is on is replaced by nobody.
func TestSetTwoFactorTwice(t *testing.T) {
	d := withAccounts(t)
	if err := d.SetTwoFactor(bobUser, "first", 3, []string{"h1"}, ""); err != nil {
		t.Fatal(err)
	}
	d.CreateSession("b1", "bob")
	if err := d.SetTwoFactor(bobUser, "second", 9, []string{"x1", "x2"}, ""); !errors.Is(err, ErrTwoFactorOn) {
		t.Fatalf("a second one: %v", err)
	}
	if f, _, _ := d.TwoFactor("bob"); f.Secret != "first" || f.Last != 3 {
		t.Errorf("now %+v", f)
	}
	if n, _ := d.RecoveryLeft("bob"); n != 1 || alive(t, d, "b1") == "" {
		t.Errorf("%d codes left, or the session ended", n)
	}
	d.DropTwoFactor("bob", "")
	n := atOnce(t, func(i int) (bool, error) {
		err := d.SetTwoFactor(bobUser, fmt.Sprint("key", i), 0, []string{fmt.Sprint("c", i)}, "")
		if errors.Is(err, ErrTwoFactorOn) {
			return false, nil
		}
		return err == nil, err
	})
	if left, _ := d.RecoveryLeft("bob"); n != 1 || left != 1 {
		t.Errorf("%d of 20 won, %d codes", n, left)
	}
}

// The second factor is stored only while the account is as it was when its
// password was checked: whoever a reset shut out leaves no key behind.
func TestSetTwoFactorOnlyAsChecked(t *testing.T) {
	for name, change := range map[string]func(d *DB) error{
		"password": func(d *DB) error { return d.ResetPassword("bob", "new") },
		"disabled": func(d *DB) error { return d.SetDisabled("bob", true) },
		"deleted":  func(d *DB) error { return d.DeleteUser("bob") },
	} {
		t.Run(name, func(t *testing.T) {
			d := withAccounts(t)
			if err := change(d); err != nil {
				t.Fatal(err)
			}
			if err := d.SetTwoFactor(bobUser, "enc", 0, []string{"h1"}, ""); !errors.Is(err, ErrAccountChanged) {
				t.Errorf("got %v", err)
			}
			if a, b := count(t, d, "two_factor"), count(t, d, "recovery_codes"); a+b != 0 {
				t.Errorf("%d and %d rows", a, b)
			}
		})
	}
}

// What an account changes of its own login is stored only while it has the
// password that was checked: one that was set since stands, with the second
// factor as it was.
func TestOwnChangeOnlyAsChecked(t *testing.T) {
	for name, set := range map[string]func(d *DB) error{
		"an admin's reset": func(d *DB) error { return d.ResetPassword("bob", "new") },
		"yars passwd":      func(d *DB) error { return d.SetPassword("bob", "new") },
		"deleted":          func(d *DB) error { return d.DeleteUser("bob") },
	} {
		t.Run(name, func(t *testing.T) {
			d := withAccounts(t)
			if err := d.SetTwoFactor(bobUser, "enc", 0, []string{"h1"}, ""); err != nil {
				t.Fatal(err)
			}
			if err := set(d); err != nil {
				t.Fatal(err)
			}
			was, there, err := d.User("bob")
			if err != nil {
				t.Fatal(err)
			}
			_, off := d.DropOwnTwoFactor(bobUser, "")
			for what, err := range map[string]error{"the password": d.ChangePassword(bobUser, "own"), "the recovery codes": d.SetRecovery(bobUser, []string{"x"}), "2FA off": off} {
				if !errors.Is(err, ErrAccountChanged) {
					t.Errorf("%s: %v", what, err)
				}
			}
			if u, _, err := d.User("bob"); err != nil || u != was {
				t.Errorf("%+v, was %+v (%v)", u, was, err)
			}
			if ok, _, _ := d.UseRecovery("bob", "h1"); ok != there {
				t.Errorf("the old recovery code: %v", ok)
			}
		})
	}
}

// A session is stored only while the account is as it was when it was
// checked.
func TestStartSessionOnlyAsChecked(t *testing.T) {
	on := func(d *DB) error { return d.SetTwoFactor(bobUser, "enc", 0, nil, "") }
	for name, c := range map[string]struct {
		before, change func(d *DB) error
		want           bool
	}{
		"unchanged":           {want: true},
		"unchanged, with 2FA": {before: on, want: true},
		"another role":        {change: func(d *DB) error { return d.SetRole("bob", "reviewer") }, want: true},
		"password":            {change: func(d *DB) error { return d.SetPassword("bob", "new") }},
		"disabled":            {change: func(d *DB) error { return d.SetDisabled("bob", true) }},
		"2FA on":              {change: on},
		"2FA off":             {before: on, change: func(d *DB) error { _, err := d.DropTwoFactor("bob", ""); return err }},
		"deleted":             {change: func(d *DB) error { return d.DeleteUser("bob") }},
	} {
		t.Run(name, func(t *testing.T) {
			d := withAccounts(t)
			if c.before != nil {
				if err := c.before(d); err != nil {
					t.Fatal(err)
				}
			}
			u, _, err := d.User("bob")
			if err != nil {
				t.Fatal(err)
			}
			if c.change != nil {
				if err := c.change(d); err != nil {
					t.Fatal(err)
				}
			}
			ok, err := d.StartSession("s", u)
			if err != nil || ok != c.want || (count(t, d, "sessions") == 1) != c.want {
				t.Errorf("%v %v, %d rows", ok, err, count(t, d, "sessions"))
			}
			if ok && alive(t, d, "s") == "" {
				t.Error("the session does not hold")
			}
		})
	}
}

// A wrong code after a right password has a row of its own, counted as
// failed logins are.
func TestAuditLoginFailActions(t *testing.T) {
	d := withAccounts(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	for range 2 {
		d.AuditLoginFail(LoginCodeFail, "bob")
		d.AuditLoginFail(LoginFail, "bob")
	}
	l, _ := d.AuditLog(10)
	if len(l) != 2 || l[0].Action != "login.fail" || l[1].Action != "login.code.fail" || l[0].Detail != "2 attempts" || l[1].Detail != "2 attempts" ||
		l[1].Actor != FailedLoginActor || l[1].Target != "bob" {
		t.Fatalf("audit %+v", l)
	}
	// a long name is cut between two letters, and its repeats are one row
	for range 2 {
		d.AuditLoginFail(LoginFail, "a"+strings.Repeat("ä", 100))
	}
	if l, _ := d.AuditLog(1); l[0].Target != "a"+strings.Repeat("ä", 63)+"…" || l[0].Detail != "2 attempts" {
		t.Errorf("a long name: %q, %s", l[0].Target, l[0].Detail)
	}
}
