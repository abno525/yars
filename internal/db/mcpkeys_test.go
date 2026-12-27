package db

import (
	"errors"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

// An idempotency key holds its call's answer for KeyTTL on the database's
// clock, then it is free again; a revoked token's keys go with it; the
// table's step can run again.
func TestMCPKeys(t *testing.T) {
	d, _ := open(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	if err := d.AddUser(config.User{Username: "alice", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	tok, err := d.CreateToken("alice", "h1", "abcd", TokenSpec{Kind: TokenMCP, Scopes: []string{ScopeAll}})
	if err != nil {
		t.Fatal(err)
	}
	if _, done, err := d.KeyBegin(tok, "k", "create_finding", "sum1"); err != nil || done {
		t.Fatalf("first: %v %v", done, err)
	}
	if _, _, err := d.KeyBegin(tok, "k", "create_finding", "sum1"); !errors.Is(err, ErrKeyPending) {
		t.Fatalf("while it runs: %v", err)
	}
	if err := d.KeyDone(tok, "k", `{"ok":true,"id":"F-002"}`); err != nil {
		t.Fatal(err)
	}
	if ans, done, err := d.KeyBegin(tok, "k", "create_finding", "sum1"); err != nil || !done || ans != `{"ok":true,"id":"F-002"}` {
		t.Fatalf("a retry: %q %v %v", ans, done, err)
	}
	for _, c := range [][2]string{{"create_finding", "sum2"}, {"add_chat_message", "sum1"}} {
		if _, _, err := d.KeyBegin(tok, "k", c[0], c[1]); !errors.Is(err, ErrKeyReused) {
			t.Fatalf("%v: %v", c, err)
		}
	}
	// a dropped key (a refused call) is free; a done one is not dropped
	if err := d.KeyDrop(tok, "k"); err != nil {
		t.Fatal(err)
	}
	if _, done, _ := d.KeyBegin(tok, "k", "create_finding", "sum1"); !done {
		t.Fatal("KeyDrop removed a key whose call answered")
	}
	d.KeyBegin(tok, "refused", "create_finding", "sum1")
	d.KeyDrop(tok, "refused")
	if _, done, err := d.KeyBegin(tok, "refused", "create_finding", "sum9"); err != nil || done {
		t.Fatalf("a dropped key: %v %v", done, err)
	}
	// the day after: free again, with other arguments too
	now = now.Add(KeyTTL - time.Second)
	if _, _, err := d.KeyBegin(tok, "k", "create_finding", "sum2"); !errors.Is(err, ErrKeyReused) {
		t.Fatalf("just before it expires: %v", err)
	}
	now = now.Add(2 * time.Second)
	if _, done, err := d.KeyBegin(tok, "k", "create_finding", "sum2"); err != nil || done {
		t.Fatalf("after it expired: %v %v", done, err)
	}
	// a revoked token's keys go with it
	if _, err := d.RevokeToken(tok, "", ""); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow("SELECT count(*) FROM mcp_keys").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d keys after the revoke (%v)", n, err)
	}
	for range 2 {
		rerun(t, d, "036-mcp-keys")
	}
}
