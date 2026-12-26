package web

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

const botToken = "/admin/users/bot/tokens/new"

// bot adds the MCP account bot, a pentester.
func (e *env) bot(t *testing.T) {
	t.Helper()
	if err := e.srv.Store.DB().AddUser(config.User{Username: "bot", Role: "pentester", MCP: true}); err != nil {
		t.Fatal(err)
	}
}

// userRow is the row of name on Admin › Users.
func (e *env) userRow(t *testing.T, name string) string {
	t.Helper()
	return between(e.do(t, "dora", "GET", "/admin/users", nil, nil).Body.String(), `id="row-user-`+name+`"`, "</tr>")
}

// Add user makes an MCP account: it has no password to show, so the form for
// its token comes next.
func TestAddMCPAccount(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/admin/users", nil, nil).Body.String()
	wantAll(t, "Add user", b, `<label class="chk"><input type="checkbox" name="mcp" value="1">MCP account</label>`)
	for what, f := range map[string]url.Values{
		"a password":     {"username": {"bot"}, "role": {"pentester"}, "mcp": {"1"}, "password": {"long enough pw"}},
		"the admin flag": {"username": {"bot"}, "role": {"pentester"}, "mcp": {"1"}, "admin": {"1"}},
	} {
		rec := e.do(t, "dora", "POST", "/admin/users", f, nil)
		if body := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(body, "An MCP account has no password and no admin flag") || !strings.Contains(body, `name="mcp" value="1" checked`) {
			t.Errorf("with %s: %d", what, rec.Code)
		}
	}
	if _, ok := e.srv.Auth.Lookup("bot"); ok {
		t.Fatal("a refused form made the account")
	}
	rec := e.do(t, "dora", "POST", "/admin/users", url.Values{"username": {"bot"}, "role": {"reviewer"}, "mcp": {"1"}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != botToken {
		t.Fatalf("add: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	u, ok := e.srv.Auth.Lookup("bot")
	if !ok || !u.MCP || u.Role != "reviewer" || u.PasswordHash != "" || u.MustChange || u.IsAdmin {
		t.Fatalf("%+v", u)
	}
	if l, _ := e.srv.Store.DB().AuditLog(1); l[0].Action != "user.add" || l[0].Target != "bot" || l[0].Detail != "reviewer, MCP account" {
		t.Errorf("audit %+v", l[0])
	}
	// the simple workflow has no role to name
	s := setupSimple(t)
	if rec := s.do(t, "anna", "POST", "/admin/users", url.Values{"username": {"bot"}, "mcp": {"1"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("simple: %d", rec.Code)
	}
	if l, _ := s.srv.Store.DB().AuditLog(1); l[0].Detail != "MCP account" {
		t.Errorf("simple: audit %+v", l[0])
	}
}

// The row of an MCP account says what it is. What it cannot have is off in its
// place, and New token stands where a person has Reset pass.
func TestMCPAccountRow(t *testing.T) {
	e := setup(t)
	e.bot(t)
	r := e.userRow(t, "bot")
	wantAll(t, "the row", r, `<span class="muted" title="MCP account">MCP account</span>`,
		`<button class="toggle" role="switch" aria-checked="false" aria-label="Admin bot" disabled><span></span></button>`,
		`<a class="btn ghost sm w112" href="`+botToken+`" aria-keyshortcuts="T">New token</a>`)
	if strings.Contains(r, "Reset pass") {
		t.Error("the row has Reset pass")
	}
	if r := e.userRow(t, "alice"); strings.Contains(r, "New token") || strings.Contains(r, "MCP account") {
		t.Errorf("a person's row:\n%s", r)
	}
	if err := e.srv.Store.DB().SetEmail("bot", "bot@x.test"); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "with an email", e.userRow(t, "bot"), `<span class="muted" title="MCP account · bot@x.test">MCP account · bot@x.test</span>`)
	wantAll(t, "the ? list", e.do(t, "dora", "GET", "/admin/users", nil, nil).Body.String(),
		`<div class="krow" data-keys-if="tr[data-rowkeys] a[aria-keyshortcuts~=T]"><dt><kbd>t</kbd></dt><dd>New token for the row</dd></div>`)
	// the addresses behind the two refuse as well
	for path, f := range map[string]url.Values{"/admin/users/bot/reset": {}, "/admin/users/bot/admin": {"on": {"1"}}} {
		if rec := e.do(t, "dora", "POST", path, f, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "An MCP account has no password and no admin flag") {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	if u, _ := e.srv.Auth.Lookup("bot"); u.PasswordHash != "" || u.IsAdmin {
		t.Errorf("%+v", u)
	}
}

// An admin makes the token of an MCP account with their own password. It is
// the account's, it is shown once, and it works at once.
func TestMCPAccountToken(t *testing.T) {
	e := setup(t)
	e.bot(t)
	b := e.do(t, "dora", "GET", botToken, nil, nil).Body.String()
	wantAll(t, "the form", b, `<form id="new-token" class="panel" method="post" action="`+botToken+`">`,
		`<nav class="crumbs"><a href="/admin/users">Users</a><span class="sep" aria-hidden="true">/</span><span class="idchip">bot</span></nav>`,
		`<a class="btn secondary w128" href="/admin/users">Cancel</a>`, `&lt;engagement&gt; · bot · yars_…`, `<a class="on" href="/admin">`,
		`<span class="flabel">Your password</span><input class="w360" type="password" name="password" autocomplete="current-password" required>`)
	form := func(pw string) url.Values {
		return url.Values{"name": {"laptop"}, "kind": {"mcp"}, "access": {"actions"}, "action": {"create", "edit"}, "engs": {"all"}, "expires": {"30"}, "password": {pw}}
	}
	tokens := func() []db.TokenInfo { return e.srv.Tokens.ListFor("bot") }
	if rec := e.do(t, "dora", "POST", botToken, form("wrong"), nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Password is wrong") || !strings.Contains(rec.Body.String(), `action="`+botToken+`"`) || len(tokens()) != 0 {
		t.Fatalf("a wrong password: %d, %d tokens", rec.Code, len(tokens()))
	}
	rec := e.do(t, "dora", "POST", botToken, form("pw"), nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/users" || secretRe.MatchString(rec.Body.String()) {
		t.Fatalf("create: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if b := e.do(t, "dora", "GET", "/settings", nil, nil).Body.String(); secretRe.MatchString(b) {
		t.Error("the token of another account on the admin's own Settings")
	}
	page := e.do(t, "dora", "GET", "/admin/users", nil, nil)
	once := between(page.Body.String(), `<div class="once panel compact" role="status">`, "</form>")
	tok := secretRe.FindString(once)
	if tok == "" || !strings.Contains(once, "<h2>Token</h2>") || !strings.Contains(once, `<span class="idchip">bot</span>`) || page.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("shown once:\n%s", once)
	}
	if b := e.do(t, "dora", "GET", "/admin/users", nil, nil).Body.String(); secretRe.MatchString(b) {
		t.Error("shown twice")
	}
	u, info, ok := e.srv.Tokens.Verify(tok, db.TokenMCP)
	if !ok || u.Username != "bot" || info.Name != "laptop" || !slices.Equal(info.Scopes, []string{"create", "edit"}) || info.Restricted() {
		t.Errorf("the token: %v %+v", ok, info)
	}
	l, _ := e.srv.Store.DB().AuditLog(1)
	if l[0].Actor != "dora" || l[0].Action != "token.create" || l[0].Target != "bot" {
		t.Errorf("audit %+v", l[0])
	}
}

// Only an MCP account gets its token from an admin: a person makes their own,
// so nobody else ever holds a token that writes under their name.
func TestTokenForAPersonRefused(t *testing.T) {
	e := setup(t)
	f := url.Values{"name": {"laptop"}, "kind": {"mcp"}, "access": {"read"}, "engs": {"all"}, "expires": {"30"}, "password": {"pw"}}
	for _, name := range []string{"alice", "dora", "ghost"} {
		p := "/admin/users/" + name + "/tokens/new"
		if rec := e.do(t, "dora", "GET", p, nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
		if rec := e.do(t, "dora", "POST", p, f, nil); rec.Code != http.StatusNotFound || len(e.srv.Tokens.ListFor(name)) != 0 {
			t.Errorf("POST %s: %d", p, rec.Code)
		}
	}
}

// The engagements to pick are those the account and the admin both see: one
// the admin may not open is not named to them.
func TestMCPAccountTokenEngagements(t *testing.T) {
	e := setup(t)
	e.bot(t)
	e.addUser(t, config.User{Username: "adm", Role: "pentester", IsAdmin: true})
	for id, name := range map[string]string{"beta": "Beta Corp", "gamma": "Gamma Ltd"} {
		if err := e.srv.Store.CreateEngagement(store.Engagement{ID: id, Name: name}, gitrepo.Author{Name: "dora", Email: "d@x"}); err != nil {
			t.Fatal(err)
		}
	}
	d := e.srv.Store.DB()
	d.AddMembers("acme", "bot", "adm")
	d.AddMembers("beta", "bot")
	d.AddMembers("gamma", "adm")
	setAdminSight(t, e, "off")
	b := e.do(t, "adm", "GET", botToken, nil, nil).Body.String()
	pick := between(b, `<div class="checklist">`, "</div>") // the top bar has the admin's own
	if !strings.Contains(pick, `name="eng" value="acme"`) || strings.Contains(pick, `value="gamma"`) || strings.Contains(b, "Beta Corp") || strings.Contains(b, `value="beta"`) {
		t.Errorf("engagements to pick:\n%s", pick)
	}
	f := func(eng string) url.Values {
		return url.Values{"name": {"x"}, "kind": {"mcp"}, "access": {"read"}, "engs": {"selected"}, "eng": {eng}, "expires": {"30"}, "password": {"pw"}}
	}
	for _, eng := range []string{"beta", "gamma", "none"} {
		if rec := e.do(t, "adm", "POST", botToken, f(eng), nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Unknown engagement "+eng) || strings.Contains(rec.Body.String(), "Beta Corp") {
			t.Errorf("%s: %d", eng, rec.Code)
		}
	}
	if rec := e.do(t, "adm", "POST", botToken, f("acme"), nil); rec.Code != http.StatusSeeOther {
		t.Errorf("acme: %d", rec.Code)
	}
}

// While MCP account is ticked, Admin and Temporary password are off in their
// place; under 1600 px the form's row has a place for each field.
func TestMCPAccountFields(t *testing.T) {
	js := script(t, "app.js")
	for _, want := range []string{`var box = document.querySelector('.vfields [name=mcp]');`,
		`box.form.querySelectorAll('[name=admin], [name=password]').forEach(function (f) {`, `f.disabled = box.checked;`,
		`var form = document.querySelector('form[action$="/tokens/new"]');`} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
	css := styleSheet(t)
	at := css.below(t, ".sidegrid.usersgrid", "@media", 1600)
	css.wantIn(t, at, ".usersgrid .vfields", "grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) 80px 128px minmax(0, 1fr)")
	css.wantIn(t, at, ".usersgrid .vfields:has(> fieldset)", "grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) 288px 80px 128px minmax(0, 1fr)")
	// a new account is in no engagement: the dash stands as a row of the list
	css.want(t, ".checklist > .muted", "min-height: 48px", "padding: 0 14px")
}
