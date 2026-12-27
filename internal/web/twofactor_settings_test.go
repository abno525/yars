package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/secret"
)

var (
	keyRe      = regexp.MustCompile(`<code id="two-factor-key" class="keygroups">(.*?)</code>`)
	setupRe    = regexp.MustCompile(`name="setup" value="([^"]+)"`)
	recoveryRe = regexp.MustCompile(`<code id="recovery-codes">([^<]+)</code>`)
)

// setUpPage opens the Set up page: the new key and the form's sealed copy.
func (e *env) setUpPage(t *testing.T, user string) (sec, setup string) {
	t.Helper()
	rec := e.do(t, user, "GET", "/settings/two-factor", nil, nil)
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the Set up page: %d %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	return formKey(t, rec.Body.String())
}

func formKey(t *testing.T, b string) (sec, setup string) {
	t.Helper()
	k, s := keyRe.FindStringSubmatch(b), setupRe.FindStringSubmatch(b)
	if k == nil || s == nil {
		t.Fatalf("no key on the page:\n%s", b)
	}
	return strings.NewReplacer("<span>", "", "</span>", "").Replace(k[1]), strings.ReplaceAll(s[1], "&#43;", "+")
}

func (e *env) post(t *testing.T, user, path string, kv ...string) *httptest.ResponseRecorder {
	t.Helper()
	f := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	return e.do(t, user, "POST", path, f, nil)
}

// refused is a form shown again with msg.
func refused(t *testing.T, what, msg string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `title="`+msg+`">`+msg+`</span>`) || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%s: %d, no %q\n%s", what, rec.Code, msg, rec.Body.String())
	}
}

// factorRow is the panel's row on Settings: its three values.
func (e *env) factorRow(t *testing.T, user string) string {
	t.Helper()
	b := e.do(t, user, "GET", "/settings", nil, nil).Body.String()
	panel := between(b, `<section class="panel" id="two-factor"`, "</section>")
	return strings.Join(strings.Fields(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(panel[strings.Index(panel, `<div class="fgrid`):], " ")), " ")
}

func (e *env) factorAudit(t *testing.T) []string {
	t.Helper()
	l, err := e.srv.Store.DB().AuditLog(200)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range slices.Backward(l) {
		if a.Action == "user.2fa" {
			out = append(out, a.Actor+" "+a.Target+" "+a.Detail)
		}
	}
	return out
}

func (e *env) hasFactor(t *testing.T, user string) bool {
	t.Helper()
	_, on, err := e.srv.Store.DB().TwoFactor(user)
	if err != nil {
		t.Fatal(err)
	}
	return on
}

// The whole way: the page, a code of the new key and the password, the
// recovery codes once, the panel. The account's other browser is signed out.
func TestTwoFactorSetUp(t *testing.T) {
	e := setup(t)
	if got := e.factorRow(t, "alice"); got != "Status Off Since — Recovery codes —" {
		t.Errorf("the panel before: %q", got)
	}
	b := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String()
	if !strings.Contains(b, `<a href="#two-factor">Two-factor login</a>`) || !strings.Contains(b, `href="/settings/two-factor">Set up</a>`) {
		t.Error("no way to the Set up page")
	}
	other := e.toks["alice"] // the login below is this browser's
	if res := e.loginAs(t, "alice", "pw"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("a second browser: %d", res.StatusCode)
	}
	if other == e.toks["alice"] {
		t.Fatal("no second session")
	}
	page := e.do(t, "alice", "GET", "/settings/two-factor", nil, nil).Body.String()
	for _, want := range []string{`action="/settings/two-factor" data-nosave>`, `title="alice">alice</span>`, `data-copy="two-factor-key">Copy</button>`, ">Turn on</button>"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if !regexp.MustCompile(`Server time</span><span class="fvalue mono">\d\d:\d\d:\d\d UTC</span>`).MatchString(page) {
		t.Error("no server time")
	}
	sec, setup := formKey(t, page)
	if e.hasFactor(t, "alice") {
		t.Fatal("on after opening the page")
	}
	rec := e.post(t, "alice", "/settings/two-factor", "setup", setup, "code", e.code(t, sec), "password", "pw")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/settings#two-factor" {
		t.Fatalf("turn on: %d %q\n%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	b = e.follow(t, "alice", rec)
	m := recoveryRe.FindStringSubmatch(b)
	if m == nil || !strings.Contains(b, "Shown once") {
		t.Fatalf("no recovery codes:\n%s", b)
	}
	if codes := strings.Split(m[1], "\n"); len(codes) != auth.RecoveryCodes || len(slices.Compact(slices.Sorted(slices.Values(codes)))) != auth.RecoveryCodes {
		t.Errorf("codes: %q", codes)
	}
	if b := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String(); recoveryRe.MatchString(b) || strings.Contains(b, "Shown once") {
		t.Error("the codes are shown again")
	}
	if got, want := e.factorRow(t, "alice"), "Status On Since "+time.Now().UTC().Format("2006-01-02")+" Recovery codes 10 of 10"; got != want {
		t.Errorf("the panel: %q, want %q", got, want)
	}
	if rec := e.do(t, "", "GET", "/settings", nil, map[string]string{"Cookie": auth.CookieName + "=" + other}); rec.Code != http.StatusSeeOther {
		t.Errorf("the other browser: %d", rec.Code)
	}
	if got := e.factorAudit(t); !slices.Equal(got, []string{"alice alice on"}) {
		t.Errorf("audit %q", got)
	}
	// the code it was set up with is no login after it
	f, _, err := e.srv.Store.DB().TwoFactor("alice")
	if err != nil || f.Last < time.Now().Unix()/30-3 {
		t.Errorf("last step %d %v", f.Last, err)
	}
}

func TestTwoFactorSetUpRefuses(t *testing.T) {
	e := setup(t)
	sec, setup := e.setUpPage(t, "alice")
	rec := e.post(t, "alice", "/settings/two-factor", "setup", setup, "code", notCode(t, sec), "password", "pw")
	refused(t, "a wrong code", "Wrong code", rec)
	if again, s := formKey(t, rec.Body.String()); again != sec || s != setup {
		t.Error("a wrong code gives another key")
	}
	rec = e.post(t, "alice", "/settings/two-factor", "setup", setup, "code", e.code(t, sec), "password", "nope")
	refused(t, "a wrong password", "Password is wrong", rec)
	if strings.Contains(rec.Body.String(), "nope") {
		t.Error("the password is back in the form")
	}
	seal := func(user string, age time.Duration) string {
		s, err := e.srv.sealSetup(user, sec, time.Now().Add(-age))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	box, err := e.srv.secrets()
	if err != nil {
		t.Fatal(err)
	}
	stored, err := box.Encrypt("2fa\nalice\n" + sec)
	if err != nil {
		t.Fatal(err)
	}
	changed := []byte(setup)
	if changed[len(changed)/2]++; changed[len(changed)/2] == ':' {
		changed[len(changed)/2] = 'A'
	}
	for name, s := range map[string]string{"another account's": seal("bob", 0), "an old one": seal("alice", 16*time.Minute),
		"a changed one": string(changed), "a stored key": stored, "none": ""} {
		rec := e.post(t, "alice", "/settings/two-factor", "setup", s, "code", e.code(t, sec), "password", "pw")
		refused(t, name, "Key expired", rec)
		if again, _ := formKey(t, rec.Body.String()); again == sec {
			t.Errorf("%s: the key is shown again", name)
		}
	}
	if e.hasFactor(t, "alice") || len(e.factorAudit(t)) != 0 {
		t.Fatal("turned on")
	}
	if rec := e.post(t, "alice", "/settings/two-factor", "setup", seal("alice", 14*time.Minute), "code", e.code(t, sec), "password", "pw"); rec.Code != http.StatusSeeOther {
		t.Errorf("after 14 minutes: %d", rec.Code)
	}
}

// With a second factor on, an open session and the password do not put
// another key in its place.
func TestTwoFactorSetUpWhenOn(t *testing.T) {
	e := setup(t)
	newSec, setup := e.setUpPage(t, "alice") // opened before
	sec, _ := e.factorOn(t, "alice")
	if rec := e.do(t, "alice", "GET", "/settings/two-factor", nil, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/settings" {
		t.Errorf("the page: %d", rec.Code)
	}
	if rec := e.post(t, "alice", "/settings/two-factor", "setup", setup, "code", e.code(t, newSec), "password", "pw"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/settings" {
		t.Errorf("the form: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if b := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String(); recoveryRe.MatchString(b) {
		t.Error("new recovery codes are shown")
	}
	if e.srv.Auth.Code("alice", e.code(t, newSec)) == nil || e.srv.Auth.Code("alice", e.code(t, sec)) != nil {
		t.Error("the key was replaced")
	}
	// a request that passed the first question is refused by the store
	u, _ := e.srv.Auth.Lookup("alice")
	if _, err := e.srv.Auth.TurnOn(u, newSec, 0, ""); err != db.ErrTwoFactorOn {
		t.Errorf("TurnOn: %v", err)
	}
	if len(e.factorAudit(t)) != 0 {
		t.Errorf("audit %q", e.factorAudit(t))
	}
}

// An admin's reset that lands after the password was checked wins: the key of
// whoever had the old password is not stored.
func TestTwoFactorSetUpDuringReset(t *testing.T) {
	e := setup(t)
	sec, setup := e.setUpPage(t, "alice")
	hash, err := auth.HashPassword("temporary-1")
	if err != nil {
		t.Fatal(err)
	}
	box, resets := e.srv.Auth.Box, 0
	e.srv.Auth.Box = func() (*secret.Box, error) { // asked between the check and the store
		resets++
		if err := e.srv.Store.DB().ResetPassword("alice", hash); err != nil {
			t.Error(err)
		}
		return box()
	}
	rec := e.post(t, "alice", "/settings/two-factor", "setup", setup, "code", e.code(t, sec), "password", "pw")
	refused(t, "a reset meanwhile", "Password is wrong", rec)
	if resets != 1 || e.hasFactor(t, "alice") || len(e.factorAudit(t)) != 0 {
		t.Errorf("%d resets, on: %v, audit %q", resets, e.hasFactor(t, "alice"), e.factorAudit(t))
	}
}

// The same holds for every change an account makes to its own login: a reset that
// lands once the password was checked stands, the change is refused, and the
// browser is signed out.
func TestOwnChangeDuringReset(t *testing.T) {
	const reset = "UPDATE users SET password_hash = 'temporary', must_change = 1 WHERE username = 'alice'; DELETE FROM sessions WHERE username = 'alice';"
	for name, c := range map[string]struct {
		path, msg string
		form      func(code string) []string
	}{
		"password": {"/settings/password", "Current password is wrong", func(string) []string {
			return []string{"current", "pw", "new", "a-new-password", "repeat", "a-new-password"}
		}},
		"recovery codes": {"/settings/two-factor/codes", "Password is wrong", func(code string) []string { return []string{"password", "pw", "code", code} }},
		"2FA off":        {"/settings/two-factor/off", "Password is wrong", func(code string) []string { return []string{"password", "pw", "code", code} }},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			d := e.srv.Store.DB()
			var codes []string
			if name != "password" {
				_, codes = e.factorOn(t, "alice")
			} else {
				codes = []string{"", ""}
			}
			// the last check that was right clears the count of failures
			if _, err := d.Exec("CREATE TRIGGER t_reset AFTER DELETE ON login_attempts WHEN old.username = 'alice' BEGIN " + reset + " END"); err != nil {
				t.Fatal(err)
			}
			rec := e.post(t, "alice", c.path, c.form(codes[0])...)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.msg) || cookieOf(rec, auth.CookieName) != "" {
				t.Errorf("%d, signed in: %v, to %q", rec.Code, cookieOf(rec, auth.CookieName) != "", rec.Header().Get("Location"))
			}
			if u, _, err := d.User("alice"); err != nil || u.PasswordHash != "temporary" || !u.MustChange {
				t.Errorf("the reset does not stand: %+v %v", u, err)
			}
			if name != "password" {
				if _, err := d.Exec("DROP TRIGGER t_reset"); err != nil {
					t.Fatal(err)
				}
				if !e.hasFactor(t, "alice") || e.srv.Auth.Code("alice", codes[1]) != nil {
					t.Error("the second factor changed")
				}
			}
			if len(e.factorAudit(t)) != 0 {
				t.Errorf("audit %q", e.factorAudit(t))
			}
		})
	}
	t.Run("first login", func(t *testing.T) {
		e := setup(t)
		d := e.srv.Store.DB()
		if err := d.ResetPassword("alice", pwHash); err != nil {
			t.Fatal(err)
		}
		e.loginAs(t, "alice", "pw")
		h := e.h
		e.h = e.srv.Auth.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // let in, then reset
			if _, err := d.Exec(reset); err != nil {
				t.Error(err)
			}
			e.srv.passwordSet(w, r)
		}))
		rec := e.post(t, "alice", "/password", "new", "a-new-password", "repeat", "a-new-password")
		e.h = h
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" || cookieOf(rec, auth.CookieName) != "" {
			t.Errorf("%d to %q", rec.Code, rec.Header().Get("Location"))
		}
		if u, _, err := d.User("alice"); err != nil || u.PasswordHash != "temporary" || !u.MustChange {
			t.Errorf("the reset does not stand: %+v %v", u, err)
		}
	})
}

// Turning it off needs the password and a code; a recovery code is enough
// for the second.
func TestTwoFactorOff(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "alice", "GET", "/settings/two-factor/off", nil, nil); rec.Header().Get("Location") != "/settings" {
		t.Errorf("the page while off: %d", rec.Code)
	}
	sec, codes := e.factorOn(t, "alice")
	b := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String()
	if !strings.Contains(b, `href="/settings/two-factor/codes">New codes</a>`) || !strings.Contains(b, `href="/settings/two-factor/off">Turn off</a>`) {
		t.Error("the panel lacks its buttons")
	}
	if b := e.do(t, "alice", "GET", "/settings/two-factor/off", nil, nil).Body.String(); !strings.Contains(b, `action="/settings/two-factor/off" data-nosave>`) || !strings.Contains(b, ">Turn off</button>") || keyRe.MatchString(b) {
		t.Errorf("the page:\n%s", b)
	}
	refused(t, "a wrong password", "Password is wrong", e.post(t, "alice", "/settings/two-factor/off", "password", "nope", "code", codes[0]))
	refused(t, "a wrong code", "Wrong code", e.post(t, "alice", "/settings/two-factor/off", "password", "pw", "code", notCode(t, sec)))
	refused(t, "no code", "Wrong code", e.post(t, "alice", "/settings/two-factor/off", "password", "pw"))
	if got := e.factorRow(t, "alice"); !strings.HasSuffix(got, "10 of 10") || !e.hasFactor(t, "alice") {
		t.Fatalf("after the refusals: %q", got)
	}
	if rec := e.post(t, "alice", "/settings/two-factor/off", "password", "pw", "code", codes[0]); rec.Code != http.StatusSeeOther || e.hasFactor(t, "alice") {
		t.Fatalf("turn off: %d", rec.Code)
	}
	if got := e.factorRow(t, "alice"); got != "Status Off Since — Recovery codes —" {
		t.Errorf("the panel after: %q", got)
	}
	if got := e.factorAudit(t); !slices.Equal(got, []string{"alice alice off"}) {
		t.Errorf("audit %q", got)
	}
	if rec, _ := e.password(t, "alice", ""); cookieOf(rec, auth.CookieName) == "" {
		t.Error("the password alone does not log in")
	}
}

func TestNewRecoveryCodes(t *testing.T) {
	e := setup(t)
	sec, old := e.factorOn(t, "alice")
	refused(t, "a wrong password", "Password is wrong", e.post(t, "alice", "/settings/two-factor/codes", "password", "nope", "code", old[0]))
	refused(t, "a wrong code", "Wrong code", e.post(t, "alice", "/settings/two-factor/codes", "password", "pw", "code", notCode(t, sec)))
	rec := e.post(t, "alice", "/settings/two-factor/codes", "password", "pw", "code", e.code(t, sec))
	m := recoveryRe.FindStringSubmatch(e.follow(t, "alice", rec))
	if m == nil {
		t.Fatalf("no new codes: %d", rec.Code)
	}
	if e.srv.Auth.Code("alice", old[0]) == nil || e.srv.Auth.Code("alice", strings.Split(m[1], "\n")[0]) != nil {
		t.Error("the old codes work, or the new ones do not")
	}
	if got := e.factorRow(t, "alice"); !strings.HasSuffix(got, "9 of 10") {
		t.Errorf("the panel: %q", got)
	}
	if got := e.factorAudit(t); !slices.Equal(got, []string{"alice alice new recovery codes"}) {
		t.Errorf("audit %q", got)
	}
}

// A key of another server (a backup without its key file) is marked.
func TestTwoFactorUnreadable(t *testing.T) {
	e := setup(t)
	e.factorOn(t, "alice")
	if _, err := e.srv.Store.DB().Exec("UPDATE two_factor SET secret = 'x'"); err != nil {
		t.Fatal(err)
	}
	if got := e.factorRow(t, "alice"); !strings.HasPrefix(got, "Status On Unreadable Since ") {
		t.Errorf("the panel: %q", got)
	}
}

// No log line and no audit row holds the key, the form's copy of it, a code
// or a recovery code.
func TestTwoFactorNotLogged(t *testing.T) {
	e := setup(t)
	sec, setup := e.setUpPage(t, "alice")
	bad, good := notCode(t, sec), e.code(t, sec)
	e.post(t, "alice", "/settings/two-factor", "setup", setup, "code", bad, "password", "pw")
	rec := e.post(t, "alice", "/settings/two-factor", "setup", setup, "code", good, "password", "pw")
	m := recoveryRe.FindStringSubmatch(e.follow(t, "alice", rec))
	if m == nil {
		t.Fatalf("not on: %d", rec.Code)
	}
	codes := strings.Split(m[1], "\n")
	_, wait := e.password(t, "alice", "")
	for _, c := range []string{bad, "zz" + codes[1], codes[0]} {
		rec = e.do(t, "", "POST", "/login/code", url.Values{"code": {c}}, wait)
	}
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login: %d", rec.Code)
	}
	e.post(t, "alice", "/settings/two-factor/codes", "password", "pw", "code", "yy"+codes[1])
	e.post(t, "alice", "/settings/two-factor/off", "password", "pw", "code", codes[2])
	if e.hasFactor(t, "alice") {
		t.Fatal("still on")
	}
	all := e.log.Text()
	l, err := e.srv.Store.DB().AuditLog(200)
	if err != nil || !strings.Contains(all, "login failed") {
		t.Fatalf("%v, log:\n%s", err, all)
	}
	for _, a := range l {
		all += strings.Join([]string{a.Actor, a.Action, a.Target, a.Detail}, " ") + "\n"
	}
	pending := strings.TrimPrefix(wait["Cookie"], pendingCookie+"=")
	for _, s := range append([]string{sec, sec[:4] + " " + sec[4:8], setup, pending}, codes...) {
		if strings.Contains(all, s) {
			t.Errorf("logged: %q", s)
		}
	}
	for _, c := range []string{bad, good} { // six digits can be part of a longer number
		if regexp.MustCompile(`\b` + c + `\b`).MatchString(all) {
			t.Errorf("logged: the code %s", c)
		}
	}
}
