package web

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// With an audit log that takes no line, a change is made and answered as
// always, and the service log says that its line is missing: a role, a token
// revoked by its owner, a login.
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
	if rec := e.do(t, "dora", "POST", "/admin/users/bob/role", url.Values{"role": {"pentester"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("role: %d", rec.Code)
	}
	lost("user.role", "dora")
	if rec := e.do(t, "alice", "POST", "/settings/tokens/"+strconv.FormatInt(info.ID, 10)+"/revoke", nil, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("revoke: %d", rec.Code)
	}
	lost("token.revoke", "alice")
	if rec := e.do(t, "", "POST", "/login", url.Values{"username": {"alice"}, "password": {"pw"}}, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("login: %d", rec.Code)
	}
	lost("login", "alice")
}
