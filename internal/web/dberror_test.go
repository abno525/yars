package web

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/webhook"
)

// A row that cannot be read or deleted is a failure of the server, which the
// log has; only one that is not there is a 404, and that is no line of the log.
func TestDatabaseErrorIsNo404(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	token := func(user string) (id string, form url.Values) {
		t.Helper()
		_, info, err := e.srv.Tokens.Create(user, user, db.TokenSpec{Name: "t", Kind: db.TokenMCP, Scopes: []string{db.ScopeRead}})
		if err != nil {
			t.Fatal(err)
		}
		return strconv.FormatInt(info.ID, 10), url.Values{"ending": {info.Last4}}
	}
	bobs, bobsForm := token("bob")
	own, ownForm := token("alice")
	ss, err := d.Sessions()
	if err != nil || len(ss) == 0 {
		t.Fatalf("%d sessions %v", len(ss), err)
	}
	hid, _, err := e.srv.Webhooks.Create("https://hooks.example/x", []string{"chat.posted"}, webhook.Scope{All: true}, "dora")
	if err != nil {
		t.Fatal(err)
	}
	hook := strconv.FormatInt(hid, 10)

	const none = "999999"
	keeps := func(table string) [2]string {
		return [2]string{"CREATE TRIGGER boom BEFORE DELETE ON " + table + " BEGIN SELECT RAISE(ABORT, 'disk full'); END", "DROP TRIGGER boom"}
	}
	gone := func(table string) [2]string {
		return [2]string{"ALTER TABLE " + table + " RENAME TO away", "ALTER TABLE away RENAME TO " + table}
	}
	for _, c := range []struct {
		who, before, id, after string
		form                   url.Values
		breaks                 [2]string // and mends
	}{
		{"dora", "/admin/activity/sessions/", ss[0].ID, "/revoke", nil, keeps("sessions")},
		{"dora", "/admin/activity/tokens/", bobs, "/revoke", bobsForm, keeps("tokens")},
		{"alice", "/settings/tokens/", own, "/revoke", ownForm, keeps("tokens")},
		{"dora", "/admin/webhooks/", hook, "", nil, gone("webhooks")},
		{"dora", "/admin/webhooks/", hook, "/toggle", nil, gone("webhooks")},
		{"dora", "/admin/webhooks/", hook, "/delete", nil, gone("webhooks")},
		{"dora", "/admin/webhooks/", hook, "/rotate", nil, gone("webhooks")},
		{"dora", "/admin/webhooks/", hook, "/test", nil, gone("webhooks")},
		{"dora", "/admin/webhooks/deliveries/", "1", "/redeliver", nil, gone("webhook_deliveries")},
		{"alice", "/settings/connections/", "jira@acme.example", "/remove", nil, gone("connections")},
		{"alice", "/notifications/", "1", "", nil, gone("notifications")},
	} {
		path := c.before + c.id + c.after
		if _, err := d.Exec(c.breaks[0]); err != nil {
			t.Fatal(err)
		}
		was := len(e.log.With("request failed"))
		if rec := e.do(t, c.who, "POST", path, c.form, nil); rec.Code != http.StatusInternalServerError || len(e.log.With("request failed")) != was+1 {
			t.Errorf("%s, and the database fails: %d, %d log lines", path, rec.Code, len(e.log.With("request failed"))-was)
		}
		if _, err := d.Exec(c.breaks[1]); err != nil {
			t.Fatal(err)
		}
		was = len(e.log.With("request failed"))
		if rec := e.do(t, c.who, "POST", c.before+none+c.after, c.form, nil); rec.Code != http.StatusNotFound || len(e.log.With("request failed")) != was {
			t.Errorf("%s of none: %d, %d log lines", path, rec.Code, len(e.log.With("request failed"))-was)
		}
	}
	// another account's token is none of alice's
	if rec := e.do(t, "alice", "POST", "/settings/tokens/"+bobs+"/revoke", bobsForm, nil); rec.Code != http.StatusNotFound {
		t.Errorf("bob's token revoked by alice: %d", rec.Code)
	}
	if l, err := e.srv.Tokens.List(); err != nil || len(l) != 2 {
		t.Errorf("%d tokens, want 2 (%v)", len(l), err)
	}
}
