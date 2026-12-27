package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/secret"
)

// factor is an Auth whose account alice has a second factor, on a clock the
// test moves.
type factor struct {
	*Auth
	d        *db.DB
	secret   string
	recovery []string
	at       time.Time
}

// Start, Finish and Waiting are Auth's with a yes or no; no is ErrRefused, on a
// database that works.
func (f *factor) Start(username, pw string) (token, pending string, ok bool) {
	token, pending, err := f.Auth.Start(username, pw)
	return token, pending, yes(err)
}

func (f *factor) Finish(pending, code string) (token, username string, ok bool) {
	token, username, err := f.Auth.Finish(pending, code)
	return token, username, yes(err)
}

func (f *factor) Waiting(pending string) (string, bool) {
	name, err := f.Auth.Waiting(pending)
	return name, yes(err)
}

func yes(err error) bool {
	if err != nil && err != ErrRefused {
		panic(err)
	}
	return err == nil
}

func newBox(t *testing.T, b byte) func() (*secret.Box, error) {
	t.Helper()
	box, err := secret.New([]byte(strings.Repeat(string(rune(b)), 32)))
	if err != nil {
		t.Fatal(err)
	}
	return func() (*secret.Box, error) { return box, nil }
}

func newFactor(t *testing.T) *factor {
	t.Helper()
	a, d := newAuth(t)
	f := &factor{Auth: a, d: d, at: time.Now()}
	a.now = func() time.Time { return f.at }
	a.Box = newBox(t, 'k')
	sec, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	f.secret = sec
	u, _ := a.Lookup("alice")
	if f.recovery, err = a.TurnOn(u, sec, 0, ""); err != nil {
		t.Fatal(err)
	}
	return f
}

// by is a request that name is signed in on.
func by(name string) *http.Request {
	r := httptest.NewRequest("POST", "/settings", nil)
	return r.WithContext(context.WithValue(r.Context(), ctxKey{}, config.User{Username: name}))
}

// code is what the app shows now, or n steps away.
func (f *factor) code(t *testing.T, n int) string {
	t.Helper()
	c, err := CodeAt(f.secret, f.at.Add(time.Duration(n)*totpStep*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// wrong is a code that is none of those that are good now.
func (f *factor) wrong(t *testing.T) string {
	t.Helper()
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if c != f.code(t, -1) && c != f.code(t, 0) && c != f.code(t, 1) {
			return c
		}
	}
	return ""
}

func (f *factor) start(t *testing.T) string {
	t.Helper()
	tok, pending, ok := f.Start("alice", "secret")
	if !ok || tok != "" || pending == "" {
		t.Fatalf("a right password: session %v, pending %v, %v", tok != "", pending != "", ok)
	}
	return pending
}

func (f *factor) sessions(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.d.QueryRow("SELECT count(*) FROM sessions").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// actions are the audit log's actions, the oldest first.
func (f *factor) actions(t *testing.T) string {
	t.Helper()
	l, err := f.d.AuditLog(50)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range l {
		out = append([]string{e.Action}, out...)
	}
	return strings.Join(out, " ")
}

// A login takes two steps: the password alone opens nothing, a good code
// makes the session and ends the wait. The login is in the audit log once
// there is a session.
func TestStartAndFinish(t *testing.T) {
	f := newFactor(t)
	p := f.start(t)
	if f.sessions(t) != 0 || f.actions(t) != "" {
		t.Fatalf("after the password: %d sessions, audit %q", f.sessions(t), f.actions(t))
	}
	if name, ok := f.Waiting(p); !ok || name != "alice" {
		t.Fatalf("waiting: %q %v", name, ok)
	}
	if tok, _, ok := f.Finish(p, f.wrong(t)); ok || tok != "" {
		t.Fatal("a wrong code logs in")
	}
	if _, ok := f.Waiting(p); !ok {
		t.Fatal("a wrong code ended the login")
	}
	c := f.code(t, 0)
	tok, name, ok := f.Finish(p, " "+c[:3]+" "+c[3:])
	if !ok || name != "alice" || len(tok) != 64 || f.sessions(t) != 1 {
		t.Fatalf("a good code: %v %q, %d sessions", ok, name, f.sessions(t))
	}
	if _, ok := f.Waiting(p); ok {
		t.Error("the login still waits")
	}
	if got := f.actions(t); got != "login.code.fail login" {
		t.Errorf("audit %q", got)
	}
	// without a second factor the first step is all
	u, _ := f.Lookup("alice")
	if _, err := f.TurnOff(u, tok); err != nil {
		t.Fatal(err)
	}
	if f.sessions(t) != 1 {
		t.Error("TurnOff ended the session it was to keep")
	}
	if tok, pending, ok := f.Start("alice", "secret"); !ok || tok == "" || pending != "" {
		t.Errorf("without a second factor: %v %v %v", tok != "", pending != "", ok)
	}
	if _, _, ok := f.Start("alice", "wrong"); ok {
		t.Error("a wrong password")
	}
	if _, _, ok := f.Finish("", f.code(t, 1)); ok {
		t.Error("a code without a login")
	}
}

func TestCodeOnlyOnce(t *testing.T) {
	f := newFactor(t)
	c := f.code(t, 0)
	if _, _, ok := f.Finish(f.start(t), c); !ok {
		t.Fatal("the first login")
	}
	p := f.start(t)
	if _, _, ok := f.Finish(p, c); ok {
		t.Fatal("a code was good twice")
	}
	if _, _, ok := f.Finish(p, f.code(t, 1)); !ok {
		t.Fatal("the next code is refused")
	}
}

// Whoever knows the password cannot clear the count of wrong codes with it.
func TestRightPasswordNeverClearsCount(t *testing.T) {
	f := newFactor(t)
	p := f.start(t)
	for range db.LoginTries - 1 {
		f.Finish(p, f.wrong(t))
	}
	f.start(t)
	if _, err := f.CheckErr("alice", "secret"); err != ErrTwoFactor {
		t.Errorf("git with the password: %v", err)
	}
	if err := f.Confirm(by("alice"), "secret"); err != nil {
		t.Errorf("the own password is not confirmed: %v", err)
	}
	if _, locked := f.LockedUntil("alice"); locked {
		t.Fatal("locked too early")
	}
	f.Finish(p, f.wrong(t))
	if _, locked := f.LockedUntil("alice"); !locked {
		t.Fatal("the fifth wrong code does not lock")
	}
	if !strings.Contains(f.actions(t), "login.lockout") {
		t.Errorf("audit %q", f.actions(t))
	}
}

// While the name is locked no code is tried, so none is used up.
func TestLockedNoCode(t *testing.T) {
	f := newFactor(t)
	p := f.start(t)
	for range db.LoginTries {
		f.Finish(p, f.wrong(t))
	}
	c := f.code(t, 0)
	if _, _, ok := f.Finish(p, c); ok {
		t.Fatal("a code while locked")
	}
	if _, _, ok := f.Finish(p, f.recovery[0]); ok {
		t.Fatal("a recovery code while locked")
	}
	f.d.ClearLockout("alice")
	if _, _, ok := f.Finish(p, c); !ok {
		t.Error("the refused code was used up")
	}
	if n, _ := f.d.RecoveryLeft("alice"); n != RecoveryCodes {
		t.Errorf("%d recovery codes left", n)
	}
}

// A login that waits for its code ends after five minutes, and with every
// change of what was checked.
func TestPendingEnds(t *testing.T) {
	for name, change := range map[string]func(f *factor) error{
		"time": func(f *factor) error { f.at = f.at.Add(6 * time.Minute); return nil },
		"another password": func(f *factor) error {
			h, err := HashPassword("another one")
			if err != nil {
				return err
			}
			return f.d.SetPassword("alice", h)
		},
		"disabled":  func(f *factor) error { return f.d.SetDisabled("alice", true) },
		"2FA reset": func(f *factor) error { _, err := f.d.DropTwoFactor("alice", ""); return err },
		"deleted":   func(f *factor) error { return f.d.DeleteUser("alice") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFactor(t)
			p := f.start(t)
			if err := change(f); err != nil {
				t.Fatal(err)
			}
			if _, _, ok := f.Finish(p, f.code(t, 0)); ok || f.sessions(t) != 0 {
				t.Error("logged in")
			}
			if _, ok := f.Waiting(p); ok {
				t.Error("still waits")
			}
		})
	}
	// ten at a time for one account: the oldest goes
	f := newFactor(t)
	first := f.start(t)
	f.at = f.at.Add(time.Second)
	second := f.start(t)
	for range maxPending - 1 {
		f.at = f.at.Add(time.Second)
		f.start(t)
	}
	if _, ok := f.Waiting(first); ok {
		t.Error("the oldest still waits")
	}
	if _, ok := f.Waiting(second); !ok || len(f.pending) != maxPending {
		t.Errorf("the second is gone, or %d wait", len(f.pending))
	}
	// what ended is swept with the next one
	f.at = f.at.Add(time.Hour)
	f.start(t)
	if len(f.pending) != 1 {
		t.Errorf("%d wait after an hour", len(f.pending))
	}
}

// A lockout lasts longer than a login waits: one whose page shows it waits
// until after its end, or the page would open a form that cannot work.
func TestPendingOutlastsLockout(t *testing.T) {
	f := newFactor(t)
	p, other := f.start(t), f.start(t)
	if left := f.Hold(p); left != 0 {
		t.Errorf("held without a lockout: %v", left)
	}
	f.at = f.at.Add(4 * time.Minute)
	for range db.LoginTries {
		f.Finish(p, f.wrong(t))
	}
	until, locked := f.LockedUntil("alice")
	if !locked {
		t.Fatal("not locked")
	}
	if left := f.Hold(p); !f.at.Add(left).Equal(until.Add(PendingFor)) {
		t.Errorf("held for %v, the lockout ends %v", left, until)
	}
	f.at = until.Add(PendingFor - time.Second)
	f.d.ClearLockout("alice") // the database has a clock of its own
	if _, ok := f.Waiting(other); ok {
		t.Error("a login nobody held still waits")
	}
	if _, _, ok := f.Finish(p, f.code(t, 0)); !ok {
		t.Fatal("a good code after the lockout is refused")
	}
	if f.Hold(p) != 0 || f.Hold("") != 0 {
		t.Error("a login that is over is held")
	}
	// it does not wait for ever
	f.at = time.Now()
	p = f.start(t)
	for range db.LoginTries {
		f.Finish(p, f.wrong(t))
	}
	f.at = f.at.Add(f.Hold(p) + time.Second)
	if _, ok := f.Waiting(p); ok {
		t.Error("still waits")
	}
}

// A key copied to another account opens nothing.
func TestSecretOfAnotherAccount(t *testing.T) {
	f := newFactor(t)
	h, _ := HashPassword("secret")
	if err := f.d.AddUser(config.User{Username: "bob", Role: "pentester", PasswordHash: h}); err != nil {
		t.Fatal(err)
	}
	row, _, err := f.d.TwoFactor("alice")
	if err != nil {
		t.Fatal(err)
	}
	bob, _ := f.Lookup("bob")
	if err := f.d.SetTwoFactor(bob, row.Secret, 0, nil, ""); err != nil {
		t.Fatal(err)
	}
	if f.Readable("bob") || !f.Readable("alice") {
		t.Error("Readable")
	}
	_, p, ok := f.Start("bob", "secret")
	if !ok {
		t.Fatal("bob's password")
	}
	if _, _, ok := f.Finish(p, f.code(t, 0)); ok {
		t.Fatal("alice's app logs bob in")
	}
}

// Without the server's old key (a backup without it) the codes of the app
// are refused, and the log says why; the recovery codes work.
func TestUnreadableSecretRecoveryWorks(t *testing.T) {
	f := newFactor(t)
	lg, rec := logs.NewRecorder()
	f.Logger = lg
	f.Box = newBox(t, 'x')
	if f.Readable("alice") {
		t.Error("readable with another key")
	}
	p := f.start(t)
	if _, _, ok := f.Finish(p, f.code(t, 0)); ok {
		t.Fatal("a code of a key that cannot be read")
	}
	if l := rec.With("two-factor key not readable"); len(l) != 1 || l[0].Str("user") != "alice" {
		t.Errorf("log %s", rec.Text())
	}
	if _, _, ok := f.Finish(p, strings.ToUpper(strings.ReplaceAll(f.recovery[3], "-", " "))); !ok {
		t.Fatal("a recovery code is refused")
	}
	l, _ := f.d.AuditLog(2)
	if l[1].Action != "login.recovery" || l[1].Actor != "alice" || l[1].Target != "alice" || l[1].Detail != "9 left" {
		t.Errorf("audit %+v", l)
	}
	if _, _, ok := f.Finish(f.start(t), f.recovery[3]); ok {
		t.Error("a recovery code was good twice")
	}
	// new ones replace all the old ones
	u, _ := f.Lookup("alice")
	codes, err := f.NewCodes(u)
	if err != nil {
		t.Fatal(err)
	}
	if f.Code("alice", f.recovery[4]) != ErrRefused || f.Code("alice", codes[0]) != nil {
		t.Error("the old codes work, or the new ones do not")
	}
}

func TestLoginRefusesWithTwoFactor(t *testing.T) {
	f := newFactor(t)
	if tok, ok := f.Login("alice", "secret"); ok || tok != "" || f.sessions(t) != 0 {
		t.Fatal("Login needs no code")
	}
	if _, ok := f.Check("alice", "secret"); ok {
		t.Fatal("Check needs no code")
	}
	// a temporary password says so first, and is confirmed for nothing
	h, _ := HashPassword("temporary1")
	if err := f.d.ResetPassword("alice", h); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CheckErr("alice", "temporary1"); err != ErrMustChange {
		t.Errorf("a temporary password: %v", err)
	}
	if err := f.Confirm(by("alice"), "temporary1"); err != ErrMustChange {
		t.Errorf("a temporary password is confirmed: %v", err)
	}
}

// A login that began before the second factor was on makes no session after
// it.
func TestLoginBegunBefore(t *testing.T) {
	f := newFactor(t)
	u, _ := f.Lookup("alice")
	if _, err := f.TurnOff(u, ""); err != nil {
		t.Fatal(err)
	}
	u, _ = f.Lookup("alice")
	if _, err := f.TurnOn(u, f.secret, 0, ""); err != nil {
		t.Fatal(err)
	}
	if tok, err := f.StartSession(u); err == nil || tok != "" || f.sessions(t) != 0 {
		t.Fatal("the password alone made a session")
	}
	if u, _ = f.Lookup("alice"); !u.TwoFactor {
		t.Fatal("not on")
	}
	if tok, err := f.StartSession(u); err != nil || tok == "" {
		t.Fatalf("the account as it is: %v", err)
	}
}
