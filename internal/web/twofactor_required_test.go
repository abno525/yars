package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/mcp"
	"github.com/abno525/yars/internal/store"
)

const setUpPath = "/settings/two-factor"

// require stores who has to have two-factor login, as Admin › Users does.
func (e *env) require(t *testing.T, who string) {
	t.Helper()
	if who == store.FactorOff {
		who = ""
	}
	if err := e.srv.Store.DB().SetSetting(db.RequireTwoFactorKey, who); err != nil {
		t.Fatal(err)
	}
}

// held reports whether an answer sends a page to the Set up page.
func held(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusSeeOther && rec.Header().Get("Location") == setUpPath
}

// Requiring it holds a session that is open already, at its next request. The
// account sets it up on a page without navigation, sees its recovery codes
// once and goes on in the same browser.
func TestRequireTwoFactorHoldsOpenSession(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "alice", "GET", "/inbox", nil, nil); rec.Code != 200 {
		t.Fatalf("before: %d", rec.Code)
	}
	e.require(t, store.FactorAll)
	if rec := e.do(t, "alice", "GET", "/inbox", nil, nil); !held(rec) {
		t.Fatalf("a page: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := e.do(t, "alice", "GET", fpath+"/chat", nil, map[string]string{"HX-Request": "true"}); rec.Code != http.StatusForbidden || rec.Header().Get("HX-Redirect") != setUpPath {
		t.Errorf("an htmx request: %d %v", rec.Code, rec.Header())
	}
	if rec := e.do(t, "alice", "POST", fpath+"/chat", url.Values{"text": {"x"}}, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Set up two-factor login first") {
		t.Errorf("a form: %d %s", rec.Code, rec.Body.String())
	}

	rec := e.do(t, "alice", "GET", setUpPath, nil, nil)
	b := rec.Body.String()
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the Set up page: %d %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	wantAll(t, "the Set up page", b, "<h1>Set up two-factor login</h1>", `title="alice">alice</span>`, `action="/settings/two-factor" data-nosave>`,
		`data-copy="two-factor-key">Copy</button>`, "Server time", `name="code"`, `name="password"`, ">Turn on</button>", `form="logout"`, ">Log out</button>")
	for _, bad := range []string{`class="topbar"`, `href="/settings`, ">Cancel<"} {
		if strings.Contains(b, bad) {
			t.Errorf("the Set up page has %s, which leads nowhere", bad)
		}
	}
	sec, setup := formKey(t, b)
	rec = e.post(t, "alice", setUpPath, "setup", setup, "code", notCode(t, sec), "password", "pw")
	if b := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(b, `class="barealert" role="alert" title="Wrong code"`) || strings.Contains(b, `class="topbar"`) {
		t.Errorf("a wrong code: %d\n%s", rec.Code, b)
	} else if again, _ := formKey(t, b); again != sec {
		t.Error("a wrong code gives another key")
	}
	if rec := e.do(t, "alice", "GET", "/inbox", nil, nil); !held(rec) {
		t.Errorf("after a wrong code: %d", rec.Code)
	}

	rec = e.post(t, "alice", setUpPath, "setup", setup, "code", e.code(t, sec), "password", "pw")
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != setUpPath+"/recovery" {
		t.Fatalf("turn on: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = e.do(t, "alice", "GET", rec.Header().Get("Location"), nil, nil)
	b = rec.Body.String()
	m := recoveryRe.FindStringSubmatch(b)
	if m == nil || len(strings.Split(m[1], "\n")) != auth.RecoveryCodes || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("the recovery codes: %d\n%s", rec.Code, b)
	}
	wantAll(t, "the codes' page", b, "<h1>Recovery codes</h1>", "Shown once", `data-copy="recovery-codes">Copy</button>`, `href="/">Continue</a>`)
	if strings.Contains(b, `class="topbar"`) {
		t.Error("the codes' page has the top bar")
	}
	if rec := e.do(t, "alice", "GET", setUpPath+"/recovery", nil, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Errorf("the codes a second time: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", "/inbox", nil, nil); rec.Code != 200 {
		t.Errorf("the inbox at the end: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if b := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String(); recoveryRe.MatchString(b) {
		t.Error("Settings shows the codes again")
	}
	if got := e.factorAudit(t); !slices.Equal(got, []string{"alice alice on"}) {
		t.Errorf("audit %q", got)
	}
}

// An open page is not left by itself when the account is held: htmx follows an
// HX-Redirect whatever sent the request, a poll too. The page goes on at the
// user's own request only, and with unsaved text it stays, says why and keeps
// the draft. No test runs the scripts: these are pins of their text.
func TestHeldPageIsNotLeftByItself(t *testing.T) {
	e := setup(t)
	app := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	gate := jsFunc(t, app, "document.addEventListener('htmx:beforeOnLoad', function (evt) {", "\n});")
	at := -1
	for _, want := range []string{
		"if (!x || x.status !== 403 || !x.getResponseHeader('HX-Redirect')) return;",
		"var own = yarsOwn(evt.detail);",
		"if (own && !yarsDirty(document) && !yarsFilesOut()) return;",
		"evt.preventDefault();",
		"yarsHeld(own, x.responseText.trim());",
	} {
		i := strings.Index(gate, want)
		if i <= at {
			t.Errorf("missing or in another place: %s\n%s", want, gate)
		}
		at = i
	}
	fn := jsFunc(t, app, "function yarsHeld(own, text) {", "\n}\n")
	wantAll(t, "yarsHeld", fn, "yarsDraftWrite(form, true);", "if (own ? shown : yarsHeldSaid) return;", "yarsHeldToast = yarsToast(text, true);")
	// an answered request ends it, as an expiry: the next time is said again
	wantAll(t, "afterRequest", jsFunc(t, app, "document.addEventListener('htmx:afterRequest', function (evt) {\n  var x = evt.detail.xhr;", "\n});"),
		"if (x && x.status >= 200 && x.status < 400) yarsExpiredSaid = yarsHeldSaid = false;")
	// htmx asks before it follows the header, and a stop there is a stop
	js := e.do(t, "alice", "GET", "/static/htmx.min.js", nil, nil).Body.String()
	ask, follow := strings.Index(js, `"htmx:beforeOnLoad",e))return;`), strings.Index(js, `location.href=n.getResponseHeader("HX-Redirect")`)
	if ask < 0 || follow < ask {
		t.Errorf("htmx follows HX-Redirect without asking: %d %d", ask, follow)
	}
}

// Whom each choice holds, in both workflows (the store's test has the table).
func TestRequireTwoFactorWhoIsHeld(t *testing.T) {
	std, simple := setup(t), setupSimple(t)
	std.addUser(t, config.User{Username: "ann", Role: "pentester", IsAdmin: true})
	for _, c := range []struct {
		e    *env
		who  string
		held []string
		free []string
	}{
		{std, store.FactorOff, nil, []string{"alice", "ann", "bob", "dora"}},
		{std, store.FactorAdmins, []string{"ann", "dora"}, []string{"alice", "bob"}},
		{std, store.FactorAll, []string{"alice", "ann", "bob", "dora"}, nil},
		{simple, store.FactorAdmins, []string{"anna"}, []string{"ben"}},
		{simple, store.FactorAll, []string{"anna", "ben"}, nil},
	} {
		c.e.require(t, c.who)
		for _, u := range c.held {
			if rec := c.e.do(t, u, "GET", "/inbox", nil, nil); !held(rec) {
				t.Errorf("%s, %s: %d, not held", c.who, u, rec.Code)
			}
		}
		for _, u := range c.free {
			if rec := c.e.do(t, u, "GET", "/inbox", nil, nil); rec.Code != 200 {
				t.Errorf("%s, %s: %d", c.who, u, rec.Code)
			}
		}
	}
}

// Admin › Users has the setting above the accounts. An admin without a second
// factor of their own is refused, so the switch never shuts out who uses it.
func TestRequireNeedsOwnFirst(t *testing.T) {
	for _, c := range []struct {
		name, admin, admins string
		e                   *env
	}{
		{"standard", "dora", "Admins, directors, leads", setup(t)},
		{"simple", "anna", "Admins", setupSimple(t)},
	} {
		e := c.e
		panel := func(b string) string {
			return between(b, `<form class="panel sys" id="two-factor" method="post" action="/admin/users/two-factor">`, "</form>")
		}
		b := e.do(t, c.admin, "GET", "/admin/users", nil, nil).Body.String()
		wantAll(t, c.name, panel(b), ">Require two-factor login</span>", `value="off" checked><span>Off</span>`,
			`value="admins"><span>`+c.admins+`</span>`, `value="all"><span>Everyone</span>`)
		if strings.Index(b, `id="two-factor"`) > strings.Index(b, "<h2>Users</h2>") {
			t.Errorf("%s: below the accounts", c.name)
		}
		for _, v := range []string{store.FactorAdmins, store.FactorAll} {
			rec := e.post(t, c.admin, "/admin/users/two-factor", "two_factor", v)
			if p := panel(rec.Body.String()); rec.Code != http.StatusBadRequest || !strings.Contains(p, `title="Set up your own first">Set up your own first</span>`) || !strings.Contains(p, `value="off" checked>`) {
				t.Errorf("%s, %s: %d\n%s", c.name, v, rec.Code, p)
			}
		}
		if rec := e.do(t, c.admin, "GET", "/admin/users", nil, nil); rec.Code != 200 {
			t.Fatalf("%s: the admin is held after a refused change: %d", c.name, rec.Code)
		}
		e.factorOn(t, c.admin)
		if rec := e.post(t, c.admin, "/admin/users/two-factor", "two_factor", "some"); rec.Code != http.StatusBadRequest {
			t.Errorf("%s, another word: %d", c.name, rec.Code)
		}
		if rec := e.post(t, c.admin, "/admin/users/two-factor", "two_factor", store.FactorAll); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/users" {
			t.Fatalf("%s, with their own: %d", c.name, rec.Code)
		}
		rec := e.do(t, c.admin, "GET", "/admin/users", nil, nil)
		if rec.Code != 200 || !strings.Contains(panel(rec.Body.String()), `value="all" checked>`) {
			t.Errorf("%s, after it: %d", c.name, rec.Code)
		}
		if b := e.do(t, c.admin, "GET", "/admin/activity", nil, nil).Body.String(); !strings.Contains(b, "setting.2fa") {
			t.Errorf("%s: no audit row", c.name)
		}
	}
}

// Every private route is behind the gate: the patterns are read from the
// package's source, so a new route is walked too.
func TestRequireTwoFactorEveryRoute(t *testing.T) {
	e := setup(t)
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`(?:private|mux)\.HandleFunc\("([A-Z]+) (/[^"]*)"`)
	wild := strings.NewReplacer("{$}", "", "{eng}", "acme", "{fid}", "001", "{name}", "alice")
	other := regexp.MustCompile(`\{[^}]*\}`)
	var routes [][2]string
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		src, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range pattern.FindAllStringSubmatch(string(src), -1) {
			routes = append(routes, [2]string{m[1], other.ReplaceAllString(wild.Replace(m[2]), "1")})
		}
	}
	if len(routes) < 150 {
		t.Fatalf("%d routes found", len(routes))
	}
	e.require(t, store.FactorAll)
	if rec := e.do(t, "dora", "GET", "/inbox", nil, nil); !held(rec) {
		t.Fatalf("no gate: %d", rec.Code) // the event stream would not end
	}
	open := 0
	for _, r := range routes {
		method, path := r[0], r[1]
		if path == setUpPath || method == "POST" && path == "/logout" {
			open++
			continue
		}
		rec := e.do(t, "dora", method, path, nil, nil)
		if method == "GET" && path != "/events" {
			if !held(rec) {
				t.Errorf("GET %s: %d %s", path, rec.Code, rec.Header().Get("Location"))
			}
		} else if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Set up two-factor login first") {
			t.Errorf("%s %s: %d", method, path, rec.Code)
		}
		if rec := e.do(t, "dora", method, path, nil, map[string]string{"HX-Request": "true"}); rec.Header().Get("HX-Redirect") != setUpPath {
			t.Errorf("%s %s with htmx: %d", method, path, rec.Code)
		}
	}
	if open != 3 { // the page, its form, Log out
		t.Errorf("%d routes stay open", open)
	}
	if e.hasFactor(t, "dora") {
		t.Error("dora has a second factor")
	}
	if rec := e.do(t, "dora", "POST", "/logout", nil, nil); rec.Code != http.StatusSeeOther || held(rec) {
		t.Errorf("log out: %d", rec.Code)
	}
}

// A temporary password is replaced first, then the second factor is set up:
// the two gates do not send the browser round in circles.
func TestRequireTwoFactorAfterTemporaryPassword(t *testing.T) {
	e := setup(t)
	e.require(t, store.FactorAll)
	hash, err := auth.HashPassword("temporary-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.DB().ResetPassword("alice", hash); err != nil {
		t.Fatal(err)
	}
	if res := e.loginAs(t, "alice", "temporary-1"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %d", res.StatusCode)
	}
	for _, p := range []string{"/inbox", setUpPath} {
		if rec := e.do(t, "alice", "GET", p, nil, nil); rec.Header().Get("Location") != "/password" {
			t.Errorf("%s: %d %s", p, rec.Code, rec.Header().Get("Location"))
		}
	}
	if rec := e.do(t, "alice", "GET", "/password", nil, nil); rec.Code != 200 {
		t.Fatalf("the password page: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec := e.post(t, "alice", "/password", "new", "a-new-password", "repeat", "a-new-password")
	if e.toks["alice"] = cookieOf(rec, auth.CookieName); rec.Code != http.StatusSeeOther || e.toks["alice"] == "" {
		t.Fatalf("set password: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", "/", nil, nil); !held(rec) {
		t.Errorf("after the password: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := e.do(t, "alice", "GET", setUpPath, nil, nil); rec.Code != 200 {
		t.Errorf("the Set up page: %d", rec.Code)
	}
}

// The only admin loses the phone and the recovery codes while two-factor
// login is required of everyone. yars 2fa <user> off (DropTwoFactor) is the
// way back: the password logs in, a new key is set up, the admin pages open.
func TestRequireTwoFactorLastAdminComesBack(t *testing.T) {
	e := setup(t)
	e.factorOn(t, "dora")
	e.require(t, store.FactorAll)
	if rec := e.do(t, "dora", "GET", "/admin/users", nil, nil); rec.Code != 200 {
		t.Fatalf("with the phone: %d", rec.Code)
	}
	if was, err := e.srv.Store.DB().DropTwoFactor("dora", ""); !was || err != nil {
		t.Fatal(was, err)
	}
	if res := e.loginAs(t, "dora", "pw"); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("the password alone: %d", res.StatusCode)
	}
	if rec := e.do(t, "dora", "GET", "/admin/users", nil, nil); !held(rec) {
		t.Fatalf("before the set-up: %d", rec.Code)
	}
	sec, setup := e.setUpPage(t, "dora")
	if rec := e.post(t, "dora", setUpPath, "setup", setup, "code", e.code(t, sec), "password", "pw"); rec.Code != http.StatusSeeOther {
		t.Fatalf("turn on: %d", rec.Code)
	}
	if rec := e.do(t, "dora", "GET", "/admin/users", nil, nil); rec.Code != 200 {
		t.Errorf("after the set-up: %d", rec.Code)
	}
}

// Whoever has to have it does not turn it off, on the page or by hand. One
// whose key the server cannot read (a backup without its key file) does, and
// sets up a new one at once: else only recovery codes would be left for ever.
func TestRequiredCannotTurnOff(t *testing.T) {
	e := setup(t)
	_, codes := e.factorOn(t, "alice")
	panel := func() string {
		return between(e.do(t, "alice", "GET", "/settings", nil, nil).Body.String(), `<section class="panel" id="two-factor"`, "</section>")
	}
	const link = `href="/settings/two-factor/off">Turn off</a>`
	if !strings.Contains(panel(), link) {
		t.Fatalf("not required:\n%s", panel())
	}
	e.require(t, store.FactorAll)
	if b := panel(); strings.Contains(b, link) || !strings.Contains(b, `<button type="button" class="btn danger sm w112" disabled>Turn off</button>`) || !strings.Contains(b, ">New codes</a>") {
		t.Errorf("required:\n%s", b)
	}
	if rec := e.do(t, "alice", "GET", setUpPath+"/off", nil, nil); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/settings" {
		t.Errorf("the page: %d", rec.Code)
	}
	if rec := e.post(t, "alice", setUpPath+"/off", "password", "pw", "code", codes[0]); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Two-factor login is required") {
		t.Errorf("the form: %d", rec.Code)
	}
	if left, _ := e.srv.Store.DB().RecoveryLeft("alice"); !e.hasFactor(t, "alice") || left != auth.RecoveryCodes {
		t.Fatalf("turned off, or a code is used up: %d left", left)
	}
	e.require(t, store.FactorAdmins) // alice is none
	if !strings.Contains(panel(), link) {
		t.Errorf("required of others:\n%s", panel())
	}

	e.require(t, store.FactorAll)
	if _, err := e.srv.Store.DB().Exec("UPDATE two_factor SET secret = 'x'"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(panel(), link) {
		t.Errorf("unreadable:\n%s", panel())
	}
	if rec := e.do(t, "alice", "GET", setUpPath+"/off", nil, nil); rec.Code != 200 {
		t.Errorf("the page, unreadable: %d", rec.Code)
	}
	if rec := e.post(t, "alice", setUpPath+"/off", "password", "pw", "code", codes[0]); rec.Code != http.StatusSeeOther || e.hasFactor(t, "alice") {
		t.Fatalf("the form, unreadable: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", "/settings", nil, nil); !held(rec) {
		t.Errorf("after it: %d", rec.Code)
	}
}

// The MCP token of an account that has to set it up goes on working, through
// the whole server: the switch stops no agent. A Git token's test is
// gitserve's (TestGitPasswordTwoFactorRequired).
func TestTokenWorksWhileRequired(t *testing.T) {
	e := setup(t)
	tk := auth.NewTokens(e.srv.Store.DB())
	tok, _, err := tk.Create("alice", "alice", db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.MCP = (&mcp.Server{Store: e.srv.Store, Index: e.srv.Index, Cfg: e.srv.Cfg}).HTTPHandler(tk)
	h := e.srv.Handler()
	call := func(tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_engagements","arguments":{}}}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	e.require(t, store.FactorAll)
	if rec := call(tok); rec.Code != 200 || !strings.Contains(rec.Body.String(), "acme") || strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Errorf("the MCP token: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("wrong"); rec.Code != http.StatusUnauthorized {
		t.Errorf("another token: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "GET", "/inbox", nil, nil); !held(rec) {
		t.Errorf("the website: %d", rec.Code)
	}
}

// The database does not say whether it is required: nobody is let through.
func TestRequireTwoFactorUnknown(t *testing.T) {
	e := setup(t)
	if _, err := e.srv.Store.DB().Exec("ALTER TABLE server_settings RENAME TO gone"); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "alice", "GET", "/inbox", nil, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("a page: %d", rec.Code)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["alice"]})
	if u, err := e.srv.still(r, ""); err == nil || err == errNoSession || err == errTwoFactor || u.Username != "" {
		t.Errorf("still: %q %v", u.Username, err)
	}
}

// Every refusal of still has its words, wherever a long request ends.
func TestSignedOutWords(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int
		want string
	}{
		{errNoSession, http.StatusUnauthorized, "Session expired"},
		{errNewPassword, http.StatusForbidden, "Set a new password first"},
		{errTwoFactor, http.StatusForbidden, "Set up two-factor login first"},
	} {
		rec := httptest.NewRecorder()
		if !signedOut(rec, c.err) || rec.Code != c.code || strings.TrimSpace(rec.Body.String()) != c.want {
			t.Errorf("%v: %d %s", c.err, rec.Code, rec.Body.String())
		}
	}
	if rec := httptest.NewRecorder(); signedOut(rec, store.ErrNotFound) || rec.Body.Len() != 0 {
		t.Errorf("another error is answered: %s", rec.Body.String())
	}
}

// An upload that ends after it was required is refused in words.
func TestAttachFailTwoFactor(t *testing.T) {
	e := setup(t)
	e.require(t, store.FactorAll)
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["alice"]})
	_, err := e.srv.still(r, "acme")
	if err != errTwoFactor {
		t.Fatalf("still: %v", err)
	}
	rec := httptest.NewRecorder()
	if e.srv.attachFail(rec, err); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Set up two-factor login first") {
		t.Errorf("%d %s", rec.Code, rec.Body.String())
	}
}
