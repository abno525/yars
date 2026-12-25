package web

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// With an audit log that takes no line, no account changes: the page says that
// it failed, and it did.
func TestAccountNeedsItsAuditLine(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	if _, err := d.Exec("INSERT INTO login_attempts(username, count, last) VALUES ('bob', 5, '2126-01-01T00:00:00Z')"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("CREATE TRIGGER boom BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	was, err := d.Users()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		who, path string
		form      url.Values
	}{
		{"dora", "/admin/users/bob/role", url.Values{"role": {"pentester"}}},
		{"dora", "/admin/users/bob/admin", url.Values{"on": {"1"}}},
		{"dora", "/admin/users/bob/disabled", url.Values{"on": {"1"}}},
		{"dora", "/admin/users/bob/reset", nil},
		{"dora", "/admin/users/bob/unlock", nil},
		{"dora", "/admin/users", url.Values{"username": {"pen3"}, "role": {"pentester"}}},
		{"alice", "/settings/account", url.Values{"email": {"new@example.test"}}},
		{"alice", "/settings/password", url.Values{"current": {"pw"}, "new": {"another-pass-1"}, "repeat": {"another-pass-1"}}},
	} {
		if rec := e.do(t, c.who, "POST", c.path, c.form, nil); rec.Code != http.StatusInternalServerError {
			t.Errorf("%s: %d", c.path, rec.Code)
		}
		if now, err := d.Users(); err != nil || !slices.Equal(now, was) {
			t.Errorf("%s changed an account (%v)", c.path, err)
			was = now
		}
	}
	var n int
	if err := d.QueryRow("SELECT count(*) FROM login_attempts WHERE username = 'bob'").Scan(&n); err != nil || n != 1 {
		t.Errorf("bob's lockout: %d rows, %v", n, err)
	}
}

// With an audit log that takes no line, a login or the end of a token is made
// and answered as always, and the service log says that the line is missing.
func TestLostAuditLines(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	_, info, err := e.srv.Tokens.Create("alice", "alice", db.TokenSpec{Kind: db.TokenMCP, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("CREATE TRIGGER boom BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	lost := func(action, user string) {
		t.Helper()
		n := 0
		for _, r := range e.log.With("a change is not in the audit log") {
			if r.Str("action") == action && r.Str("user") == user {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s by %s: %d lines", action, user, n)
		}
	}
	if rec := e.do(t, "alice", "POST", "/settings/tokens/"+strconv.FormatInt(info.ID, 10)+"/revoke", nil, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("revoke: %d", rec.Code)
	}
	lost("token.revoke", "alice")
	if rec := e.do(t, "", "POST", "/login", url.Values{"username": {"alice"}, "password": {"pw"}}, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("login: %d", rec.Code)
	}
	lost("login", "alice")
}
