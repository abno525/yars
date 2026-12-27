package web

import (
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// The user name in the header opens the settings page; it shows the role
// read-only and the admin flag.
func TestSettingsPage(t *testing.T) {
	e := setup(t)
	b := e.do(t, "alice", "GET", "/", nil, nil).Body.String()
	if !strings.Contains(b, `href="/settings"`) {
		t.Fatal("user name does not link to the settings")
	}
	rec := e.do(t, "alice", "GET", "/settings", nil, nil)
	if rec.Code != 200 {
		t.Fatalf("settings %d", rec.Code)
	}
	b = rec.Body.String()
	if !strings.Contains(b, `class="who on"`) || strings.Contains(b, `<a class="on"`) {
		t.Fatal("settings page: the user name must be the one active nav item")
	}
	if !strings.Contains(b, `<span class="tag role">pentester</span>`) || strings.Contains(b, `<span class="tag adminflag">`) {
		t.Fatalf("alice's roles:\n%s", b)
	}
	if strings.Contains(b, `name="role"`) {
		t.Fatal("role is editable on the settings page")
	}
	if b := e.do(t, "dora", "GET", "/settings", nil, nil).Body.String(); !strings.Contains(b, `<span class="tag adminflag">admin</span>`) {
		t.Fatal("dora's admin flag not shown (class adminflag: .admin is the admin page grid)")
	}
	if rec := e.do(t, "", "GET", "/settings", nil, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("logged out: %d", rec.Code)
	}
}

func TestSettingsEmailAndPassword(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "alice", "POST", "/settings/account", url.Values{"email": {"alice@acme.test"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("email %d", rec.Code)
	}
	if u, _ := e.srv.Auth.Lookup("alice"); u.Email != "alice@acme.test" {
		t.Fatalf("email %q", u.Email)
	}
	if rec := e.do(t, "alice", "POST", "/settings/account", url.Values{"email": {"not an email"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad email %d", rec.Code)
	}
	// another account's email (git pushes are matched by it) is refused
	if rec := e.do(t, "bob", "POST", "/settings/account", url.Values{"email": {"Alice@acme.test"}}, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Email used by another account") {
		t.Fatalf("taken email %d", rec.Code)
	}
	bad := []url.Values{
		{"current": {"wrong"}, "new": {"long enough pw"}, "repeat": {"long enough pw"}},
		{"current": {"pw"}, "new": {"long enough pw"}, "repeat": {"other"}},
		{"current": {"pw"}, "new": {"short"}, "repeat": {"short"}},
	}
	for _, f := range bad {
		if rec := e.do(t, "alice", "POST", "/settings/password", f, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("%v: %d", f, rec.Code)
		}
	}
	rec := e.do(t, "alice", "POST", "/settings/password", url.Values{"current": {"pw"}, "new": {"long enough pw"}, "repeat": {"long enough pw"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("change %d", rec.Code)
	}
	// the other sessions end; this browser gets a new one
	var fresh string
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.CookieName {
			fresh = c.Value
		}
	}
	if fresh == "" {
		t.Fatal("no new session after the change")
	}
	if r := e.do(t, "alice", "GET", "/", nil, nil); r.Code != http.StatusSeeOther {
		t.Fatalf("old session still valid: %d", r.Code)
	}
	e.toks["alice"] = fresh
	if r := e.do(t, "alice", "GET", "/", nil, nil); r.Code != 200 {
		t.Fatalf("new session: %d", r.Code)
	}
	if _, ok := e.srv.Auth.Check("alice", "long enough pw"); !ok {
		t.Fatal("new password does not work")
	}
}

var secretRe = regexp.MustCompile(`yars_[0-9a-f]{64}`)

// A new token is shown once; afterwards only its key ending is.
func TestTokenCreatedOnce(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "alice", "GET", "/settings/tokens/new", nil, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `name="action" value="comment"`) {
		t.Fatalf("form %d", rec.Code)
	}
	form := url.Values{"name": {"laptop"}, "kind": {"mcp"}, "access": {"actions"}, "action": {"comment", "edit"},
		"engs": {"selected"}, "eng": {"acme"}, "expires": {"30"}, "password": {"pw"}}
	rec := e.do(t, "alice", "POST", "/settings/tokens/new", form, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/settings#tokens" {
		t.Fatalf("create %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if secretRe.MatchString(rec.Header().Get("Location")) || secretRe.MatchString(rec.Body.String()) {
		t.Fatal("secret in the redirect")
	}
	// someone else's next page does not get it
	if b := e.do(t, "bob", "GET", "/settings", nil, nil).Body.String(); secretRe.MatchString(b) {
		t.Fatal("secret shown to another session")
	}
	first := e.do(t, "alice", "GET", "/settings", nil, nil)
	tok := secretRe.FindString(first.Body.String())
	if tok == "" {
		t.Fatalf("secret not shown after the redirect:\n%s", first.Body.String())
	}
	if first.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("page with the secret is cacheable")
	}
	if n := len(e.tokensOf(t, "alice")); n != 1 {
		t.Fatalf("tokens after create and reload: %d", n)
	}
	tokens := auth.NewTokens(e.srv.Store.DB())
	u, info, ok := tokens.Verify(tok, db.TokenMCP)
	if !ok || u.Username != "alice" || info.Name != "laptop" || !slices.Equal(info.Scopes, []string{"edit", "comment"}) ||
		!slices.Equal(info.Engagements, []string{"acme"}) {
		t.Fatalf("token %+v %v", info, ok)
	}
	exp, _ := time.Parse(time.RFC3339, info.Expires)
	if d := time.Until(exp); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("expires %s", info.Expires)
	}
	b := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String()
	if strings.Contains(b, tok) || secretRe.MatchString(b) {
		t.Fatal("secret shown again")
	}
	if !strings.Contains(b, "…"+tok[len(tok)-4:]) || !strings.Contains(b, "laptop") {
		t.Fatalf("token not listed by its ending:\n%s", b)
	}
	// read only, every engagement, never expires
	rec = e.do(t, "alice", "POST", "/settings/tokens/new", url.Values{"name": {"ro"}, "kind": {"git"}, "access": {"read"}, "engs": {"all"}, "expires": {"never"}, "password": {"pw"}}, nil)
	_, info, ok = tokens.Verify(secretRe.FindString(e.follow(t, "alice", rec)), db.TokenGit)
	if !ok || !info.ReadOnly() || info.Restricted() || info.Expires != "" {
		t.Fatalf("read-only token %+v", info)
	}
	// an engagement the user can't see is refused
	dora, _ := e.srv.Auth.Lookup("dora")
	e.srv.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, store.AuthorOf(dora))
	for _, f := range []url.Values{
		{"name": {"x"}, "kind": {"mcp"}, "access": {"read"}, "engs": {"selected"}, "eng": {"beta"}, "expires": {"30"}},
		{"name": {"x"}, "kind": {"mcp"}, "access": {"actions"}, "engs": {"all"}, "expires": {"30"}},
		{"name": {"x"}, "kind": {"ssh"}, "access": {"read"}, "engs": {"all"}, "expires": {"30"}},
		{"name": {""}, "kind": {"mcp"}, "access": {"read"}, "engs": {"all"}, "expires": {"30"}},
	} {
		if rec := e.do(t, "alice", "POST", "/settings/tokens/new", f, nil); rec.Code != http.StatusBadRequest || secretRe.MatchString(rec.Body.String()) {
			t.Fatalf("%v: %d", f, rec.Code)
		}
	}
	// revoke: own tokens only
	form = url.Values{"ending": {info.Last4}}
	if rec := e.do(t, "bob", "POST", "/settings/tokens/"+strconv.FormatInt(info.ID, 10)+"/revoke", form, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke someone else's: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", "/settings/tokens/"+strconv.FormatInt(info.ID, 10)+"/revoke", form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if l := e.tokensOf(t, "alice"); len(l) != 1 {
		t.Fatalf("tokens left %d", len(l))
	}
}

// A Git token reads, whatever the form says: a clone is for reading. One that
// an earlier version made with actions is listed as reading only too, and the
// form has Access and Actions off while Git is picked.
func TestGitTokenReadsOnly(t *testing.T) {
	e := setup(t)
	tokens := auth.NewTokens(e.srv.Store.DB())
	for _, access := range []url.Values{{"access": {"actions"}, "action": {"edit", "create"}}, {}} {
		f := url.Values{"name": {"laptop"}, "kind": {"git"}, "engs": {"all"}, "expires": {"30"}, "password": {"pw"}}
		maps.Copy(f, access)
		rec := e.do(t, "alice", "POST", "/settings/tokens/new", f, nil)
		_, info, ok := tokens.Verify(secretRe.FindString(e.follow(t, "alice", rec)), db.TokenGit)
		if !ok || !info.ReadOnly() {
			t.Errorf("%v: %d, token %v %+v", access, rec.Code, ok, info)
		}
	}
	if _, _, err := tokens.Create("bob", "bob", db.TokenSpec{Name: "old", Kind: db.TokenGit, Scopes: []string{"edit", "create"}}); err != nil {
		t.Fatal(err)
	}
	if b := e.do(t, "bob", "GET", "/settings", nil, nil).Body.String(); !strings.Contains(b, "read only") || strings.Contains(b, "edit, ") {
		t.Errorf("a Git token with actions is not listed as reading only:\n%s", b)
	}
	js := script(t, "app.js")
	for _, want := range []string{
		`var git = form.querySelector('[name=kind][value=git]').checked;`,
		`form.querySelectorAll('[name=access], [name=action]').forEach(function (f) {`,
		`f.disabled = git;`,
		`if (git) f.checked = f.value === 'read';`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
}

// A token's name has 64 characters at most, whatever their size in bytes.
func TestTokenNameLength(t *testing.T) {
	e := setup(t)
	for n, code := range map[int]int{64: http.StatusSeeOther, 65: http.StatusBadRequest} {
		name := strings.Repeat("ä", n)
		f := url.Values{"name": {name}, "kind": {"mcp"}, "access": {"read"}, "engs": {"all"}, "expires": {"30"}, "password": {"pw"}}
		rec := e.do(t, "alice", "POST", "/settings/tokens/new", f, nil)
		if says := strings.Contains(rec.Body.String(), "Name: at most 64 characters"); rec.Code != code || says != (n > 64) {
			t.Errorf("%d characters: %d", n, rec.Code)
		}
	}
	if l := e.tokensOf(t, "alice"); len(l) != 1 || l[0].Name != strings.Repeat("ä", 64) {
		t.Errorf("tokens %+v", l)
	}
}

// A ticked engagement or action counts: with All, or with Read only, no token is
// made of the form. The page keeps the two together: a tick picks Selected, and
// picking the other choice takes the ticks away.
func TestTokenTicksNeedSelected(t *testing.T) {
	e := setup(t)
	e.bot(t)
	if err := e.srv.Store.DB().AddMembers("acme", "bot"); err != nil {
		t.Fatal(err)
	}
	for user, path := range map[string]string{"alice": "/settings/tokens/new", "dora": botToken} {
		form := func(access, engs string) url.Values {
			return url.Values{"name": {"x"}, "kind": {"mcp"}, "access": {access}, "engs": {engs}, "expires": {"30"}, "password": {"pw"}}
		}
		engs, actions := form("read", "all"), form("read", "all")
		engs.Set("eng", "acme")
		actions.Set("action", "comment")
		for msg, f := range map[string]url.Values{"Engagements are ticked: pick Selected": engs, "Actions are ticked: pick Selected actions": actions} {
			rec := e.do(t, user, "POST", path, f, nil)
			b := rec.Body.String()
			if rec.Code != http.StatusBadRequest || !strings.Contains(b, `<p class="error" title="`+msg+`">`+msg+`</p>`) {
				t.Errorf("%s: %d, no %q", path, rec.Code, msg)
			}
			for name := range f {
				if v := f.Get(name); (name == "eng" || name == "action") && !strings.Contains(b, `name="`+name+`" value="`+v+`" checked`) {
					t.Errorf("%s: the tick of %s is gone", path, v)
				}
			}
		}
		if l, err := e.srv.Store.DB().Tokens(); err != nil || len(l) != 0 {
			t.Errorf("%s: %+v %v", path, l, err)
		}
	}
	wantAll(t, "app.js", script(t, "app.js"),
		`var form = f.closest('form[action$="/tokens/new"]');`,
		`if (f.name === 'eng' && f.checked) pick('engs', 'selected');`,
		`if (f.name === 'action' && f.checked) pick('access', 'actions');`,
		`if (f.name === 'engs' && f.value === 'all') untick('eng');`,
		`if (f.name === 'access' && f.value === 'read') untick('action');`,
		`document.addEventListener('change', function (evt) { yarsTokenTick(evt.target); });`)
}

// The New token form asks for the account's password: a session alone (a
// stolen one) makes no token. With the password the token is made and works,
// and it keeps working after the password changes.
func TestTokenNeedsPassword(t *testing.T) {
	e := setup(t)
	tokens := auth.NewTokens(e.srv.Store.DB())
	b := e.do(t, "alice", "GET", "/settings/tokens/new", nil, nil).Body.String()
	if !strings.Contains(b, `<label class="frow"><span class="flabel">Password</span><input class="w360" type="password" name="password" autocomplete="current-password" required></label>`) {
		t.Fatalf("no password field:\n%s", b)
	}
	form := func(pw ...string) url.Values {
		f := url.Values{"name": {"laptop"}, "kind": {"mcp"}, "access": {"actions"}, "action": {"comment"}, "engs": {"selected"}, "eng": {"acme"}, "expires": {"30"}}
		if len(pw) > 0 {
			f.Set("password", pw[0])
		}
		return f
	}
	for name, f := range map[string]url.Values{"no password": form(), "empty password": form(""), "wrong password": form("not-the-password")} {
		rec := e.do(t, "alice", "POST", "/settings/tokens/new", f, nil)
		body := rec.Body.String()
		if rec.Code != http.StatusBadRequest || !strings.Contains(body, `<p class="error" title="Password is wrong">Password is wrong</p>`) {
			t.Fatalf("%s: %d\n%s", name, rec.Code, body)
		}
		if secretRe.MatchString(body) || strings.Contains(body, "not-the-password") || len(e.tokensOf(t, "alice")) != 0 {
			t.Fatalf("%s: a token was made, or the password is back in the form", name)
		}
		// the other choices are kept
		if !strings.Contains(body, `name="name" value="laptop"`) || !strings.Contains(body, `name="action" value="comment" checked`) || !strings.Contains(body, `name="eng" value="acme" checked`) {
			t.Fatalf("%s: the form lost its choices:\n%s", name, body)
		}
	}
	if secretRe.MatchString(e.do(t, "alice", "GET", "/settings", nil, nil).Body.String()) {
		t.Fatal("a refused form left a secret to show")
	}
	// a mistake in the form is told first and costs no login attempt: five
	// such posts with a wrong password do not lock the account
	for range 6 {
		f := form("not-the-password")
		f.Set("name", "")
		if rec := e.do(t, "alice", "POST", "/settings/tokens/new", f, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Name is required") {
			t.Fatalf("form mistake with a wrong password: %d", rec.Code)
		}
	}
	// the right password: one token, and it works
	rec := e.do(t, "alice", "POST", "/settings/tokens/new", form("pw"), nil)
	tok := secretRe.FindString(e.follow(t, "alice", rec))
	if u, info, ok := tokens.Verify(tok, db.TokenMCP); !ok || u.Username != "alice" || info.Name != "laptop" || len(e.tokensOf(t, "alice")) != 1 {
		t.Fatalf("token with the password: %v %+v", ok, info)
	}
	// Q2: the token stays after a password change
	if rec := e.do(t, "alice", "POST", "/settings/password", url.Values{"current": {"pw"}, "new": {"long enough pw"}, "repeat": {"long enough pw"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("password change %d", rec.Code)
	}
	if _, _, ok := tokens.Verify(tok, db.TokenMCP); !ok {
		t.Fatal("the token was revoked by the password change")
	}
}

// The token form's password goes through the login lockout, so a stolen
// session cannot try passwords without limit there.
func TestTokenPasswordCountsAttempts(t *testing.T) {
	e := setup(t)
	f := url.Values{"name": {"x"}, "kind": {"mcp"}, "access": {"read"}, "engs": {"all"}, "expires": {"30"}, "password": {"guess"}}
	for range 5 {
		if rec := e.do(t, "alice", "POST", "/settings/tokens/new", f, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("wrong password: %d", rec.Code)
		}
	}
	// locked: the right password is refused now, here and at the login
	f.Set("password", "pw")
	if rec := e.do(t, "alice", "POST", "/settings/tokens/new", f, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("after five wrong passwords the right one made a token: %d", rec.Code)
	}
	if _, ok := e.srv.Auth.Check("alice", "pw"); ok {
		t.Fatal("five wrong passwords on the token form did not count as login attempts")
	}
	if n := len(e.tokensOf(t, "alice")); n != 0 {
		t.Fatalf("%d tokens", n)
	}
}

// Personal keys are stored encrypted and shown only by their ending.
func TestConnectionsMasked(t *testing.T) {
	e := setupSerial(t)
	e.exporters(t, fakePandoc)
	svc := "jira@" + e.jira(t, true).host()
	const key = "ATATT3xFfGF0-personal-key-9k2Q"
	if rec := e.do(t, "alice", "POST", "/settings/connections", url.Values{"service": {svc}, "key": {key}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("add %d", rec.Code)
	}
	enc, ok, _ := e.srv.Store.DB().Connection("alice", svc)
	if !ok || strings.Contains(enc, key) || strings.Contains(enc, "9k2Q") {
		t.Fatalf("stored %q", enc)
	}
	box, err := e.srv.secrets()
	if err != nil {
		t.Fatal(err)
	}
	if plain, _ := box.Decrypt(enc); plain != key {
		t.Fatalf("decrypted %q", plain)
	}
	b := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String()
	if strings.Contains(b, key) || !strings.Contains(b, "…9k2Q") {
		t.Fatalf("connections:\n%s", b)
	}
	if strings.Contains(e.do(t, "bob", "GET", "/settings", nil, nil).Body.String(), "…9k2Q") {
		t.Fatal("bob sees alice's key")
	}
	if rec := e.do(t, "alice", "POST", "/settings/connections", url.Values{"service": {"github"}, "key": {"x"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown service %d", rec.Code)
	}
	if rec := e.do(t, "bob", "POST", "/settings/connections/"+svc+"/remove", url.Values{}, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("remove without a key %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", "/settings/connections/"+svc+"/remove", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("remove %d", rec.Code)
	}
	if _, ok, _ := e.srv.Store.DB().Connection("alice", svc); ok {
		t.Fatal("key not removed")
	}
}

func TestNotificationPrefs(t *testing.T) {
	e := setup(t)
	c := e.srv.conf() // the email column needs mail settings and base_url
	c.SMTP = config.SMTPConfig{Host: "mail.example", Port: 25, From: "yars@example.com"}
	c.BaseURL = "https://yars.example.com"
	e.srv.Store.SetConfig(c)
	rec := e.do(t, "alice", "POST", "/settings/notifications", url.Values{"n": {"returned.app", "returned.email", "review.app", "bogus.app", "review.fax"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d", rec.Code)
	}
	p, _ := e.srv.Store.DB().NotifyPrefs("alice")
	if len(p) != 2 || !slices.Equal(p["returned"], []string{"app", "email"}) || !slices.Equal(p["review"], []string{"app"}) {
		t.Fatalf("prefs %v", p)
	}
	b := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String()
	if !strings.Contains(b, `name="n" value="returned.email" checked`) || strings.Contains(b, `name="n" value="review.email" checked`) {
		t.Fatal("prefs not shown")
	}
	// saving again replaces the choice
	e.do(t, "alice", "POST", "/settings/notifications", url.Values{"n": {"approved.app"}}, nil)
	if p, _ := e.srv.Store.DB().NotifyPrefs("alice"); len(p) != 1 || p["approved"] == nil {
		t.Fatalf("prefs %v", p)
	}
}

// The new pages use the design system's classes only, and every table has
// column headers.
func TestAccountPagesStyled(t *testing.T) {
	e := setup(t)
	for _, p := range []string{"/settings", "/settings/tokens/new", "/admin/users", "/admin/ai",
		"/admin/system", "/admin/activity", "/", "/engagements/new"} {
		b := e.do(t, "dora", "GET", p, nil, nil).Body.String()
		if strings.Contains(b, ` style="`) || strings.Contains(b, "<style") {
			t.Errorf("%s: inline style", p)
		}
		if strings.Count(b, "<table") != strings.Count(b, "<thead>") {
			t.Errorf("%s: a table without column headers", p)
		}
	}
}

// The theme is chosen on the settings page, "system" included.
func TestSettingsTheme(t *testing.T) {
	e := setup(t)
	e.do(t, "alice", "POST", "/settings/prefs", url.Values{"theme": {"dark"}}, nil)
	if rec := e.do(t, "alice", "POST", "/settings/prefs", url.Values{"theme": {"system"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("system %d", rec.Code)
	}
	if u, _ := e.srv.Auth.Lookup("alice"); u.Theme != "" {
		t.Fatalf("theme %q", u.Theme)
	}
}
