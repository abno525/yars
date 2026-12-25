package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
)

// factorOn gives user a second factor and returns its key and recovery
// codes; the session of the test's browser is kept.
func (e *env) factorOn(t *testing.T, user string) (string, []string) {
	t.Helper()
	sec, err := auth.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := e.srv.Auth.Lookup(user)
	codes, err := e.srv.Auth.TurnOn(u, sec, 0, e.toks[user])
	if err != nil {
		t.Fatal(err)
	}
	return sec, codes
}

// code is what an app with the key shows now. The codes used before it are
// forgotten, so one test can log in more than once within 30 seconds.
func (e *env) code(t *testing.T, sec string) string {
	t.Helper()
	if _, err := e.srv.Store.DB().Exec("UPDATE two_factor SET last_step = 0"); err != nil {
		t.Fatal(err)
	}
	c, err := auth.CodeAt(sec, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// notCode is six digits that no app with the key shows about now.
func notCode(t *testing.T, sec string) string {
	t.Helper()
	near := map[string]bool{}
	for i := -3; i <= 3; i++ {
		c, err := auth.CodeAt(sec, time.Now().Add(time.Duration(i)*30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		near[c] = true
	}
	for _, c := range []string{"000000", "111111", "222222", "333333", "444444", "555555", "666666", "777777"} {
		if !near[c] {
			return c
		}
	}
	t.Fatal("no wrong code")
	return ""
}

// cookieOf is the value of the cookie an answer sets ("" = none, or cleared).
func cookieOf(rec *httptest.ResponseRecorder, name string) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.MaxAge > 0 {
			return c.Value
		}
	}
	return ""
}

// password logs user in with the password "pw" and returns the answer and
// the cookie header of the login that waits.
func (e *env) password(t *testing.T, user, next string) (*httptest.ResponseRecorder, map[string]string) {
	t.Helper()
	rec := e.do(t, "", "POST", "/login", url.Values{"username": {user}, "password": {"pw"}, "next": {next}}, nil)
	return rec, map[string]string{"Cookie": pendingCookie + "=" + cookieOf(rec, pendingCookie)}
}

// The password alone gives no session: the code's page comes next, and the
// cookie between the two opens nothing.
func TestLoginAsksForCode(t *testing.T) {
	e := setup(t)
	sec, _ := e.factorOn(t, "alice")
	rec, wait := e.password(t, "alice", "")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login/code" || cookieOf(rec, auth.CookieName) != "" {
		t.Fatalf("after the password: %d %s, session %q", rec.Code, rec.Header().Get("Location"), cookieOf(rec, auth.CookieName))
	}
	var pending *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == pendingCookie {
			pending = c
		}
	}
	if pending == nil || pending.Path != "/login" || !pending.HttpOnly || pending.SameSite != http.SameSiteLaxMode || pending.MaxAge != 300 || pending.Secure {
		t.Fatalf("the cookie between: %+v", pending)
	}
	for _, c := range []string{pendingCookie, auth.CookieName} {
		for _, p := range []string{"/", "/inbox", "/settings", "/e/acme", "/settings/two-factor"} {
			if rec := e.do(t, "", "GET", p, nil, map[string]string{"Cookie": c + "=" + pending.Value}); rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
				t.Errorf("%s with the waiting login as %s: %d %s", p, c, rec.Code, rec.Header().Get("Location"))
			}
		}
	}
	page := e.do(t, "", "GET", "/login/code", nil, wait)
	b := page.Body.String()
	for _, want := range []string{"<h1>Two-factor login</h1>", ">alice</span>", `name="code"`, `inputmode="text"`, `autocomplete="one-time-code"`, `maxlength="24"`, ">Log in</button>", `href="/login">Cancel</a>`} {
		if !strings.Contains(b, want) {
			t.Errorf("the code's page lacks %q:\n%s", want, b)
		}
	}
	if page.Code != 200 || strings.Contains(b, `class="topbar"`) || strings.Contains(b, "barealert") {
		t.Errorf("the code's page: %d\n%s", page.Code, b)
	}
	rec = e.do(t, "", "POST", "/login/code", url.Values{"code": {notCode(t, sec)}}, wait)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "Wrong code") || cookieOf(rec, auth.CookieName) != "" {
		t.Fatalf("a wrong code: %d\n%s", rec.Code, rec.Body.String())
	}
	if l := e.log.With("login failed"); len(l) != 1 || l[0].Str("user") != "alice" || l[0].Str("remote") == "" {
		t.Errorf("log of a wrong code:\n%s", e.log.Text())
	}
	rec = e.do(t, "", "POST", "/login/code", url.Values{"code": {e.code(t, sec)}}, wait)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" || cookieOf(rec, auth.CookieName) == "" {
		t.Fatalf("a good code: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	cleared := false
	for _, c := range rec.Result().Cookies() {
		cleared = cleared || c.Name == pendingCookie && c.MaxAge < 0 && c.Path == "/login"
	}
	if !cleared {
		t.Error("the cookie between is not cleared")
	}
	e.toks["alice"] = cookieOf(rec, auth.CookieName)
	if rec := e.do(t, "alice", "GET", "/inbox", nil, nil); rec.Code != 200 {
		t.Errorf("the inbox after the login: %d", rec.Code)
	}
	// nothing waits any more
	for _, m := range []string{"GET", "POST"} {
		if rec := e.do(t, "", m, "/login/code", url.Values{"code": {"000000"}}, wait); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
			t.Errorf("%s after the login: %d %s", m, rec.Code, rec.Header().Get("Location"))
		}
	}
	if rec := e.do(t, "", "GET", "/login/code", nil, nil); rec.Header().Get("Location") != "/login" {
		t.Errorf("without a waiting login: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

// Five wrong codes lock the name: the code's page counts down as the login
// page does, and a good code is refused.
func TestLoginCodeLockout(t *testing.T) {
	e := setup(t)
	sec, _ := e.factorOn(t, "alice")
	_, wait := e.password(t, "alice", "")
	// the cookie of the waiting login outlasts the lockout, so the form works
	// when the countdown is over
	outlasts := func(rec *httptest.ResponseRecorder) bool {
		for _, c := range rec.Result().Cookies() {
			if c.Name == pendingCookie {
				return pendingCookie+"="+c.Value == wait["Cookie"] && c.MaxAge > int(db.LoginLockout.Seconds())
			}
		}
		return false
	}
	var b string
	for i := range 5 {
		rec := e.do(t, "", "POST", "/login/code", url.Values{"code": {notCode(t, sec)}}, wait)
		if b = rec.Body.String(); outlasts(rec) != (i == 4) {
			t.Errorf("wrong code %d: cookies %v", i+1, rec.Result().Cookies())
		}
	}
	if !outlasts(e.do(t, "", "GET", "/login/code", nil, wait)) {
		t.Error("a reload while locked does not keep the login")
	}
	if !regexp.MustCompile(`data-lock-secs="(8\d\d|900)" data-lock-name="alice"><span>Too many attempts</span>`).MatchString(b) ||
		!strings.Contains(b, " data-locked>") || !regexp.MustCompile(`<input name="code"[^>]* disabled>`).MatchString(b) || !strings.Contains(b, "disabled>Log in</button>") {
		t.Fatalf("the code's page while locked:\n%s", b)
	}
	if rec := e.do(t, "", "POST", "/login/code", url.Values{"code": {e.code(t, sec)}}, wait); rec.Code != http.StatusUnauthorized {
		t.Errorf("a good code while locked: %d", rec.Code)
	}
	if b := e.do(t, "", "GET", "/login/code", nil, wait).Body.String(); !strings.Contains(b, "Too many attempts") {
		t.Error("a reload hides the lockout")
	}
	if acts := e.do(t, "dora", "GET", "/admin/activity", nil, nil).Body.String(); !strings.Contains(acts, "login.code.fail") || !strings.Contains(acts, "login.lockout") {
		t.Error("Activity lacks the wrong codes or the lockout")
	}
}

// The page asked for before the login is kept over both steps, and judged at
// each.
func TestLoginCodeKeepsNext(t *testing.T) {
	e := setup(t)
	sec, _ := e.factorOn(t, "alice")
	rec, wait := e.password(t, "alice", "/e/acme?sort=status")
	if got := rec.Header().Get("Location"); got != "/login/code?next=%2Fe%2Facme%3Fsort%3Dstatus" {
		t.Fatalf("to the code's page: %s", got)
	}
	if b := e.do(t, "", "GET", rec.Header().Get("Location"), nil, wait).Body.String(); !strings.Contains(b, `name="next" value="/e/acme?sort=status"`) {
		t.Errorf("the code's page:\n%s", b)
	}
	if b := e.do(t, "", "POST", "/login/code", url.Values{"code": {"x"}, "next": {"/e/acme"}}, wait).Body.String(); !strings.Contains(b, `name="next" value="/e/acme"`) {
		t.Errorf("after a wrong code:\n%s", b)
	}
	if rec := e.do(t, "", "POST", "/login/code", url.Values{"code": {e.code(t, sec)}, "next": {"/e/acme?sort=status"}}, wait); rec.Header().Get("Location") != "/e/acme?sort=status" {
		t.Errorf("after the code: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	for _, bad := range []string{"//evil", "/login/code", "https://evil.example/"} {
		rec, wait := e.password(t, "alice", bad)
		if rec.Header().Get("Location") != "/login/code" {
			t.Errorf("%s: %s", bad, rec.Header().Get("Location"))
		}
		if b := e.do(t, "", "GET", "/login/code?"+url.Values{"next": {bad}}.Encode(), nil, wait).Body.String(); strings.Contains(b, `name="next"`) {
			t.Errorf("%s is on the page", bad)
		}
		if rec := e.do(t, "", "POST", "/login/code", url.Values{"code": {e.code(t, sec)}, "next": {bad}}, wait); rec.Header().Get("Location") != "/" {
			t.Errorf("%s after the code: %s", bad, rec.Header().Get("Location"))
		}
	}
}

// A change of the own password asks for no code and keeps this browser
// signed in.
func TestPasswordChangeKeepsSignedIn(t *testing.T) {
	e := setup(t)
	e.factorOn(t, "alice")
	rec := e.do(t, "alice", "POST", "/settings/password", url.Values{"current": {"pw"}, "new": {"a-new-password"}, "repeat": {"a-new-password"}}, nil)
	if rec.Code != http.StatusSeeOther || cookieOf(rec, auth.CookieName) == "" {
		t.Fatalf("change: %d\n%s", rec.Code, rec.Body.String())
	}
	old := e.toks["alice"]
	e.toks["alice"] = cookieOf(rec, auth.CookieName)
	if rec := e.do(t, "alice", "GET", "/settings", nil, nil); rec.Code != 200 {
		t.Errorf("settings after the change: %d", rec.Code)
	}
	e.toks["alice"] = old
	if rec := e.do(t, "alice", "GET", "/settings", nil, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("the old session: %d", rec.Code)
	}
}

// After an admin's reset of the password the login asks for the code first,
// then for a password of one's own.
func TestTemporaryPasswordWithTwoFactor(t *testing.T) {
	e := setup(t)
	sec, _ := e.factorOn(t, "alice")
	hash, err := auth.HashPassword("temporary-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.DB().ResetPassword("alice", hash); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "", "POST", "/login", url.Values{"username": {"alice"}, "password": {"temporary-1"}}, nil)
	wait := map[string]string{"Cookie": pendingCookie + "=" + cookieOf(rec, pendingCookie)}
	if rec.Header().Get("Location") != "/login/code" {
		t.Fatalf("after the password: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = e.do(t, "", "POST", "/login/code", url.Values{"code": {e.code(t, sec)}}, wait)
	e.toks["alice"] = cookieOf(rec, auth.CookieName)
	if rec := e.do(t, "alice", "GET", "/inbox", nil, nil); rec.Header().Get("Location") != "/password" {
		t.Fatalf("after the code: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = e.do(t, "alice", "POST", "/password", url.Values{"new": {"a-new-password"}, "repeat": {"a-new-password"}}, nil)
	if e.toks["alice"] = cookieOf(rec, auth.CookieName); rec.Code != http.StatusSeeOther || e.toks["alice"] == "" {
		t.Fatalf("set password: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", "/inbox", nil, nil); rec.Code != 200 {
		t.Errorf("the inbox at the end: %d", rec.Code)
	}
}

// A new token takes the password alone: the session had a code.
func TestTokenFormWithTwoFactor(t *testing.T) {
	e := setup(t)
	e.factorOn(t, "alice")
	form := url.Values{"name": {"laptop"}, "kind": {"git"}, "access": {"read"}, "engs": {"all"}, "expires": {"30"}, "password": {"nope"}}
	if rec := e.do(t, "alice", "POST", "/settings/tokens/new", form, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Password is wrong") {
		t.Fatalf("a wrong password: %d", rec.Code)
	}
	form.Set("password", "pw")
	if rec := e.do(t, "alice", "POST", "/settings/tokens/new", form, nil); rec.Code != http.StatusSeeOther || len(e.srv.Tokens.ListFor("alice")) != 1 {
		t.Fatalf("the right password: %d\n%s", rec.Code, rec.Body.String())
	}
}
