package main

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
)

// A push that waits for the lock of its engagement is asked for its access
// again once it has it: a token revoked meanwhile lands nothing.
func TestPushTokenRevokedWhileItWaits(t *testing.T) {
	p := newPushEnv(t)
	tk := auth.NewTokens(p.st.DB())
	tok, info, err := tk.Create("alice", "alice", db.TokenSpec{Kind: db.TokenGit, Scopes: []string{db.ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	url := strings.Replace(p.url, "http://", "http://alice:"+tok+"@", 1) + "/git/e/acme"
	p.editFinding(func(f *finding.Finding) { f.SetSection("Impact", "First text.") })
	if out, err := p.git("push", url, "HEAD:main"); err != nil {
		t.Fatalf("a push with the token: %v\n%s", err, out)
	}
	revoke := func() {
		if err := tk.RevokeID("alice", info.ID, "alice"); err != nil {
			t.Error(err)
		}
	}
	p.beforeReceive.Store(&revoke)
	p.editFinding(func(f *finding.Finding) { f.SetSection("Impact", "Second text.") })
	if out, err := p.git("push", url, "HEAD:main"); err == nil {
		t.Errorf("the push of a revoked token landed:\n%s", out)
	}
	p.wantImpact("First text.")
}
