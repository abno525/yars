package web

import (
	"testing"

	"github.com/abno525/yars/internal/export"
)

// A personal key is "user:token" or a token alone. Alone, it is a personal
// access token on a self-hosted service, which takes it without a user name;
// Atlassian's Cloud takes its API tokens only with the account's e-mail.
func TestPersonalKeyWithoutAUserName(t *testing.T) {
	e := setupSerial(t)
	box, err := e.srv.secrets()
	if err != nil {
		t.Fatal(err)
	}
	d := e.srv.Store.DB()
	const email = "alice@firm.example"
	if err := d.SetEmail("alice", email); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		service, key string
		want         export.Creds
	}{
		{"confluence@wiki.firm.example", "tok", export.Creds{Token: "tok"}},
		{"jira@jira.firm.example:8443", "tok", export.Creds{Token: "tok"}},
		{"confluence@wiki.firm.example", "al:pw", export.Creds{User: "al", Token: "pw"}},
		{"confluence@firm.atlassian.net", "tok", export.Creds{User: email, Token: "tok"}},
		{"jira@api.atlassian.com", "tok", export.Creds{User: email, Token: "tok"}},
		{"jira@firm.atlassian.net", "al@firm:tok", export.Creds{User: "al@firm", Token: "tok"}},
	} {
		enc, err := box.Encrypt(c.key)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.SetConnection("alice", c.service, enc); err != nil {
			t.Fatal(err)
		}
		creds, sentAs, failed := e.srv.senderKey("alice", c.service)
		if creds == nil || *creds != c.want || sentAs != "alice" || failed != "" {
			t.Errorf("%s with %q: %+v as %q, %q; want %+v", c.service, c.key, creds, sentAs, failed, c.want)
		}
	}
}
