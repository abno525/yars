package web

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// D27: 5 failed logins lock the username for 15 minutes: the login page
// shows "Too many attempts" with a countdown in the alert box, even the
// right password is refused, git password auth too; it is written to the
// audit log and an admin can clear it from Admin › Users.
func TestLoginLockout(t *testing.T) {
	e := setup(t)
	try := func(pw string) *http.Response {
		return e.do(t, "", "POST", "/login", url.Values{"username": {"alice"}, "password": {pw}}, nil).Result()
	}
	for i := 0; i < 4; i++ {
		if res := try("wrong"); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("failure %d: %d", i+1, res.StatusCode)
		}
	}
	rec := e.do(t, "", "POST", "/login", url.Values{"username": {"alice"}, "password": {"wrong"}}, nil)
	b := rec.Body.String()
	if !regexp.MustCompile(`<div class="barealert" role="alert" data-lock-secs="(8\d\d|900)" data-lock-name="alice"><span>Too many attempts</span><span>Try again in <span class="mono" data-lock-left>1[45]:\d\d</span></span></div>`).MatchString(b) {
		t.Fatalf("5th failure:\n%s", b)
	}
	if !strings.Contains(b, `value="alice"`) || !strings.Contains(b, `<button class="btn primary barebtn" disabled>Log in</button>`) {
		t.Fatalf("form during the lockout:\n%s", b)
	}
	// the right password does not get through, nor git auth
	if res := try("pw"); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("right password while locked: %d", res.StatusCode)
	}
	if _, ok := e.srv.Auth.Check("alice", "pw"); ok {
		t.Fatal("git auth while locked")
	}
	// another name is not affected
	if res := e.do(t, "", "POST", "/login", url.Values{"username": {"bob"}, "password": {"pw"}}, nil).Result(); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("bob: %d", res.StatusCode)
	}
	if acts := e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String(); !strings.Contains(acts, "login.lockout") {
		t.Fatal("no audit entry for the lockout")
	}
	// Admin › Users: Clear on alice's row only
	users := e.do(t, "dora", "GET", "/admin/users", nil, nil).Body.String()
	if strings.Count(users, `action="/admin/users/alice/unlock"`) != 1 || strings.Contains(users, `/admin/users/bob/unlock`) {
		t.Fatalf("users page:\n%s", users)
	}
	if rec := e.do(t, "alice", "POST", "/admin/users/alice/unlock", nil, nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("a non-admin cleared it: %d", rec.Code)
	}
	if rec := e.do(t, "dora", "POST", "/admin/users/alice/unlock", nil, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("clear %d", rec.Code)
	}
	if res := try("pw"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("login after the clear: %d", res.StatusCode)
	}
	if acts := e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String(); !strings.Contains(acts, "login.unlock") {
		t.Fatal("no audit entry for the clear")
	}
}

// A name without an account is locked out the same way: the alert proves
// nothing about whether an account exists.
func TestLockoutUnknownName(t *testing.T) {
	e := setup(t)
	var b string
	for i := 0; i < 5; i++ {
		b = e.do(t, "", "POST", "/login", url.Values{"username": {"nobody"}, "password": {"x"}}, nil).Body.String()
	}
	if !strings.Contains(b, "Too many attempts") {
		t.Fatalf("unknown name not locked:\n%s", b)
	}
}

// Of logins that come at once the first over the limit starts the lockout,
// while the others are still being checked. It is one row and one line as well.
func TestLockoutOfLoginsAtOnce(t *testing.T) {
	const name = "mallory" // no account: checked against the slow hash of the server's own
	e := setupSerial(t)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			e.do(t, "", "POST", "/login", url.Values{"username": {name}, "password": {"wrong"}}, nil)
		})
	}
	wg.Wait()
	if _, locked := e.srv.Auth.LockedUntil(name); !locked {
		t.Fatal("not locked out")
	}
	if rows := e.auditOf(t, db.LoginLocked); len(rows) != 1 || rows[0].Actor != db.FailedLoginActor || rows[0].Target != name {
		t.Errorf("rows of the lockout: %+v", rows)
	}
	if l := e.log.With("login locked"); len(l) != 1 || l[0].Str("user") != name || !l[0].Has("until") {
		t.Errorf("%d lines of the lockout:\n%s", len(l), e.log.Text())
	}
}

// auditOf are the rows of the audit log with this action.
func (e *env) auditOf(t *testing.T, action string) []db.AuditEntry {
	t.Helper()
	l, err := e.srv.Store.DB().AuditLog(200)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(l, func(a db.AuditEntry) bool { return a.Action != action })
}

// ownChecks are the forms that ask a signed-in account for its password, filled
// in for alice with pw and code; those of her second factor when it is on.
func ownChecks(factor bool, setup, setupCode, pw, code string) map[string]url.Values {
	if factor {
		f := url.Values{"password": {pw}, "code": {code}}
		return map[string]url.Values{"/settings/two-factor/codes": f, "/settings/two-factor/off": f}
	}
	return map[string]url.Values{
		"/settings/password":   {"current": {pw}, "new": {"a-new-password"}, "repeat": {"a-new-password"}},
		"/settings/tokens/new": {"name": {"x"}, "kind": {"mcp"}, "access": {"read"}, "engs": {"all"}, "expires": {"30"}, "password": {pw}},
		"/settings/two-factor": {"setup": {setup}, "code": {setupCode}, "password": {pw}},
	}
}

// A wrong password or code in Settings is in Activity and in the log as one at
// the login is, under words of its own: the filter of the guide does not take
// it for a failed login.
func TestWrongPasswordInSettingsIsLogged(t *testing.T) {
	for _, factor := range []bool{false, true} {
		e := setupSerial(t)
		var sec, setup, setupCode, wrong string
		if factor {
			sec, _ = e.factorOn(t, "alice")
			wrong = notCode(t, sec)
		} else {
			sec, setup = e.setUpPage(t, "alice")
			setupCode = e.code(t, sec)
		}
		check := func(path string, f url.Values, action, msg string) {
			t.Helper()
			before := len(e.auditOf(t, action))
			if err := e.srv.Store.DB().ClearLockout("alice"); err != nil {
				t.Fatal(err)
			}
			e.log.Reset()
			if rec := e.do(t, "alice", "POST", path, f, nil); rec.Code != http.StatusBadRequest {
				t.Errorf("%s: %d", path, rec.Code)
			}
			rows := e.auditOf(t, action)
			if len(rows) == 0 || rows[0].Actor != db.FailedLoginActor || rows[0].Target != "alice" || before > 0 && rows[0].Detail == "1 attempt" {
				t.Errorf("%s: rows %+v", path, rows)
			}
			if l := e.log.With(msg); len(l) != 1 || l[0].Str("user") != "alice" || l[0].Str("remote") != "192.0.2.1:1234" || !l[0].Has("req") {
				t.Errorf("%s: the log:\n%s", path, e.log.Text())
			}
			if strings.Contains(e.log.Text(), "login failed") || strings.Contains(e.log.Text(), "not-the-password") {
				t.Errorf("%s: a line of a failed login, or the password:\n%s", path, e.log.Text())
			}
		}
		for path, f := range ownChecks(factor, setup, setupCode, "not-the-password", "") {
			check(path, f, db.LoginFail, "wrong password of a signed-in account")
		}
		if !factor {
			continue
		}
		for path, f := range ownChecks(factor, "", "", "pw", wrong) {
			check(path, f, db.LoginCodeFail, "wrong code of a signed-in account")
		}
	}
}

// While the name is locked out Settings says so, whatever the password is, and
// for how long.
func TestSettingsWhileLockedOut(t *testing.T) {
	for _, factor := range []bool{false, true} {
		e := setup(t)
		var sec, setup, code string
		if factor {
			_, codes := e.factorOn(t, "alice")
			code = codes[0]
		} else {
			sec, setup = e.setUpPage(t, "alice")
		}
		for range db.LoginTries {
			e.do(t, "", "POST", "/login", url.Values{"username": {"alice"}, "password": {"wrong"}}, nil)
		}
		setupCode := ""
		if sec != "" {
			setupCode = e.code(t, sec)
		}
		for path, f := range ownChecks(factor, setup, setupCode, "pw", code) {
			rec := e.do(t, "alice", "POST", path, f, nil)
			b := rec.Body.String()
			if rec.Code != http.StatusBadRequest || !regexp.MustCompile(`title="Too many attempts, try again in 1[45]:\d\d">Too many attempts, try again in 1[45]:\d\d<`).MatchString(b) || strings.Contains(b, "is wrong") {
				t.Errorf("%s: %d, a wrong password: %v", path, rec.Code, strings.Contains(b, "is wrong"))
			}
		}
	}
}

// A name of any length, in the form or in the address, gets the answers of an
// unknown name. The database keeps it cut, and Activity shows it as a target,
// not as somebody to pick.
func TestLongNameAtTheLogin(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	const typed = "dora approved this"
	name := typed + strings.Repeat(" ", 1<<19)
	was, err := d.Size()
	if err != nil {
		t.Fatal(err)
	}
	for i := range db.LoginTries {
		path, f := "/login", url.Values{"username": {name}, "password": {"x"}}
		if i%2 == 1 {
			path, f = "/login?username="+url.QueryEscape(name), url.Values{"password": {"x"}}
		}
		rec := e.do(t, "", "POST", path, f, nil)
		if locked := strings.Contains(rec.Body.String(), "Too many attempts"); rec.Code != http.StatusUnauthorized || locked != (i == db.LoginTries-1) {
			t.Errorf("try %d: %d, locked %v", i+1, rec.Code, locked)
		}
	}
	if now, err := d.Size(); err != nil || now-was > 100<<10 {
		t.Errorf("the database grew by %d bytes, %v", now-was, err)
	}
	b := e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String()
	if n := strings.Count(b, `title="`+config.CutName(name)+`"`); n != 2 || len(b) > 100<<10 {
		t.Errorf("Activity: %d rows with the name, %d bytes", n, len(b))
	}
	if strings.Contains(b, `value="`+typed) {
		t.Error("the Person filter lists the name")
	}
}
