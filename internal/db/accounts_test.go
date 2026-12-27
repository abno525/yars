package db

import (
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

func TestUserFlags(t *testing.T) {
	d, _ := open(t)
	if err := d.AddUser(config.User{Username: "ann", Role: "pentester", IsAdmin: true, Theme: "dark"}); err != nil {
		t.Fatal(err)
	}
	// a second admin: the last one keeps the flag (TestLastAdminStays)
	if err := d.AddUser(config.User{Username: "bea", Role: "director", IsAdmin: true}); err != nil {
		t.Fatal(err)
	}
	u, _, _ := d.User("ann")
	if !u.IsAdmin || u.Disabled || u.Theme != "dark" {
		t.Fatalf("ann %+v", u)
	}
	if err := d.SetAdmin("ann", false); err != nil {
		t.Fatal(err)
	}
	if err := d.SetTheme("ann", "light"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetTheme("ann", "pink"); err == nil {
		t.Fatal("unknown theme accepted")
	}
	d.CreateSession("s1", "ann")
	if err := d.SetDisabled("ann", true); err != nil {
		t.Fatal(err)
	}
	u, _, _ = d.User("ann")
	if u.IsAdmin || !u.Disabled || u.Theme != "light" {
		t.Fatalf("ann %+v", u)
	}
	if _, ok, _ := d.SessionUser("s1"); ok {
		t.Fatal("session of a disabled user survived")
	}
	if err := d.SetAdmin("ghost", true); err == nil {
		t.Fatal("admin set on unknown user")
	}
	us, _ := d.Users()
	if len(us) != 2 || !us[0].Disabled || us[1].Disabled {
		t.Fatalf("users %+v", us)
	}
}

// K9 (schema v22): shortcuts are on for a new account; SetKeysOff stores
// the preference, and refuses an unknown account.
func TestKeysOff(t *testing.T) {
	d, _ := open(t)
	if err := d.AddUser(config.User{Username: "ann", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	if u, _, _ := d.User("ann"); u.KeysOff {
		t.Fatal("off for a new account")
	}
	if err := d.SetKeysOff("ann", true); err != nil {
		t.Fatal(err)
	}
	if u, _, _ := d.User("ann"); !u.KeysOff {
		t.Fatal("not stored")
	}
	if us, _ := d.Users(); len(us) != 1 || !us[0].KeysOff {
		t.Fatalf("users %+v", us)
	}
	if err := d.SetKeysOff("ann", false); err != nil {
		t.Fatal(err)
	}
	if u, _, _ := d.User("ann"); u.KeysOff {
		t.Fatal("still off")
	}
	if err := d.SetKeysOff("ghost", true); err == nil {
		t.Fatal("set for an unknown account")
	}
	// AddUser stores it too
	if err := d.AddUser(config.User{Username: "bea", Role: "reviewer", KeysOff: true}); err != nil {
		t.Fatal(err)
	}
	if u, _, _ := d.User("bea"); !u.KeysOff {
		t.Fatal("AddUser dropped KeysOff")
	}
}

// v22: an account from a v21 database has shortcuts on after the upgrade.
func TestKeysOffMigration(t *testing.T) {
	p := openAtVersion(t, 21)
	raw, err := sql.Open("sqlite", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("INSERT INTO users(username, role, password_hash, created) VALUES ('ann', 'pentester', 'x', '2026-11-12T00:00:00Z')"); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	u, ok, err := d.User("ann")
	if err != nil || !ok || u.KeysOff {
		t.Fatalf("ann after v22: %+v %v %v", u, ok, err)
	}
	if err := d.SetKeysOff("ann", true); err != nil {
		t.Fatal(err)
	}
}

// v23: a token's owner hears once that it expires soon. TokensExpiring
// lists the tokens that expire after now and within the window and were
// not noted yet (an expiry in another zone counts by its instant);
// TokenNoted claims one, once.
func TestTokensExpiring(t *testing.T) {
	d, _ := open(t)
	if err := d.AddUser(config.User{Username: "ann", Role: "pentester"}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	ids := map[string]int64{}
	for name, exp := range map[string]string{
		"soon":  now.Add(3 * 24 * time.Hour).Format(time.RFC3339),
		"zone":  now.Add(2 * 24 * time.Hour).In(time.FixedZone("x", 2*3600)).Format(time.RFC3339),
		"edge":  now.Add(7 * 24 * time.Hour).Format(time.RFC3339),
		"later": now.Add(8 * 24 * time.Hour).Format(time.RFC3339),
		"gone":  now.Add(-time.Hour).Format(time.RFC3339),
		"never": "",
	} {
		id, err := d.CreateToken("ann", "h-"+name, "abcd", TokenSpec{Name: name, Kind: TokenMCP, Scopes: []string{ScopeAll}, Expires: exp})
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	names := func() []string {
		t.Helper()
		l, err := d.TokensExpiring(now, 7*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, tk := range l {
			out = append(out, tk.Name)
		}
		slices.Sort(out)
		return out
	}
	if got := names(); !slices.Equal(got, []string{"soon", "zone"}) {
		t.Fatalf("expiring %v", got)
	}
	// the claim stores the notice with it (in one transaction)
	note := &Notification{User: "ann", Event: "token", Title: "soon", Actor: "yars", Text: "MCP · …abcd"}
	if ok, err := d.TokenNoted(ids["soon"], note); err != nil || !ok {
		t.Fatalf("first claim %v %v", ok, err)
	}
	if ok, err := d.TokenNoted(ids["soon"], note); err != nil || ok {
		t.Fatalf("second claim %v %v", ok, err)
	}
	if l, _ := d.Notifications("ann", 10); len(l) != 1 || l[0].Title != "soon" || l[0].Event != "token" {
		t.Fatalf("notices %+v", l)
	}
	if got := names(); !slices.Equal(got, []string{"zone"}) {
		t.Fatalf("after the claim %v", got)
	}
	// without a notice (the owner wants none in app) the claim alone is stored
	if ok, err := d.TokenNoted(ids["zone"], nil); err != nil || !ok {
		t.Fatalf("claim without a notice %v %v", ok, err)
	}
	if l, _ := d.Notifications("ann", 10); len(l) != 1 {
		t.Fatalf("notices %+v", l)
	}
	if ok, err := d.TokenNoted(99999, note); err != nil || ok {
		t.Fatalf("no such token %v %v", ok, err)
	}
	if l, _ := d.Notifications("ann", 10); len(l) != 1 {
		t.Fatalf("a notice for no token: %+v", l)
	}
}

// v23: a token from a v22 database is not noted yet after the upgrade.
func TestTokenNotedMigration(t *testing.T) {
	p := openAtVersion(t, 22)
	raw, err := sql.Open("sqlite", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"INSERT INTO users(username, role, password_hash, created) VALUES ('ann', 'pentester', 'x', '2026-11-12T00:00:00Z')",
		`INSERT INTO tokens(hash, username, name, kind, scopes, engagements, expires, last4, created)
			VALUES ('h1', 'ann', 'laptop', 'mcp', '"all"', '[]', '2026-11-15T12:00:00Z', 'abcd', '2026-11-01T00:00:00Z')`,
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	raw.Close()
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	l, err := d.TokensExpiring(time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC), 7*24*time.Hour)
	if err != nil || len(l) != 1 || l[0].Name != "laptop" {
		t.Fatalf("after v23: %+v %v", l, err)
	}
}

func TestScopedTokens(t *testing.T) {
	d, _ := open(t)
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	d.AddUser(config.User{Username: "bob", Role: "reviewer"})
	id, err := d.CreateToken("bob", "h1", "3f2a", TokenSpec{Name: "laptop", Kind: "git", Scopes: []string{"read"},
		Engagements: []string{"acme"}, Expires: now.Add(time.Hour).Format(time.RFC3339)})
	if err != nil || id == 0 {
		t.Fatal(id, err)
	}
	ti, ok, err := d.TokenByHash("h1")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ti.ID != id || ti.User != "bob" || ti.Name != "laptop" || ti.Kind != "git" || ti.Last4 != "3f2a" ||
		!slices.Equal(ti.Scopes, []string{"read"}) || !slices.Equal(ti.Engagements, []string{"acme"}) || ti.LastUsed != "" {
		t.Fatalf("token %+v", ti)
	}
	if _, err := d.CreateToken("bob", "h2", "0000", TokenSpec{Kind: "ftp"}); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if _, err := d.CreateToken("bob", "h2", "0000", TokenSpec{Kind: "mcp", Scopes: []string{"fly"}}); err == nil {
		t.Fatal("unknown scope accepted")
	}
	// last use is recorded at most once a minute
	d.TokenUsed(id)
	ti, _, _ = d.TokenByHash("h1")
	first := ti.LastUsed
	if first == "" {
		t.Fatal("last use not recorded")
	}
	now = now.Add(30 * time.Second)
	d.TokenUsed(id)
	if ti, _, _ = d.TokenByHash("h1"); ti.LastUsed != first {
		t.Fatal("last use written twice within a minute")
	}
	now = now.Add(time.Minute)
	d.TokenUsed(id)
	if ti, _, _ = d.TokenByHash("h1"); ti.LastUsed == first {
		t.Fatal("last use not refreshed after a minute")
	}
	// legacy tokens (yars token add, tokens.yaml) have every right
	d.AddToken("bob", "h3")
	full, _, _ := d.TokenByHash("h3")
	if full.Kind != "mcp" || !full.Allows("status") || !full.AllowsEng("any") {
		t.Fatalf("legacy %+v", full)
	}
	if mine, _ := d.UserTokens("bob"); len(mine) != 2 {
		t.Fatalf("bob's tokens %+v", mine)
	}
	// revoke one by id; another user can't revoke it
	d.AddUser(config.User{Username: "eve", Role: "pentester"})
	if _, err := d.RevokeToken(id, "eve", ""); !errors.Is(err, ErrNoToken) {
		t.Fatalf("eve revoked bob's token: %v", err)
	}
	if _, err := d.RevokeToken(id, "bob", "none"); !errors.Is(err, ErrNoToken) {
		t.Fatalf("revoked a token with another ending: %v", err)
	}
	if user, err := d.RevokeToken(id, "bob", ti.Last4); user != "bob" || err != nil {
		t.Fatalf("revoked %q's, %v", user, err)
	}
	if _, ok, _ := d.TokenByHash("h1"); ok {
		t.Fatal("revoked token found")
	}
	if _, ok, _ := d.TokenByHash("h3"); !ok {
		t.Fatal("revoking one token dropped another")
	}
	if user, err := d.RevokeToken(full.ID, "", ""); user != "bob" || err != nil { // an admin revokes any
		t.Fatalf("revoked %q's, %v", user, err)
	}
}

func TestTokenRights(t *testing.T) {
	read := TokenInfo{Scopes: []string{"read"}}
	if !read.Allows("read") || read.Allows("edit") {
		t.Fatal("read scope")
	}
	some := TokenInfo{Scopes: []string{"edit", "comment"}, Engagements: []string{"acme"}}
	if !some.Allows("read") || !some.Allows("edit") || some.Allows("status") {
		t.Fatal("action scopes")
	}
	if !some.AllowsEng("acme") || some.AllowsEng("other") {
		t.Fatal("engagement list")
	}
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	if (TokenInfo{Expires: "2026-11-05T11:00:00Z"}).Valid(now) || !(TokenInfo{Expires: "2026-11-05T13:00:00Z"}).Valid(now) || !(TokenInfo{}).Valid(now) {
		t.Fatal("expiry")
	}
}

func TestMembersAndArchive(t *testing.T) {
	d, _ := open(t)
	d.AddUser(config.User{Username: "pen", Role: "pentester"})
	d.AddUser(config.User{Username: "rev", Role: "reviewer"})
	s0, _ := d.SeqFor("acme")
	if err := d.AddMembers("acme", "pen", "rev"); err != nil {
		t.Fatal(err)
	}
	if s1, _ := d.SeqFor("acme"); s1 == s0 {
		t.Fatal("membership change did not bump the engagement")
	}
	d.AddMembers("acme", "pen") // again: no error, no duplicate
	if m, _ := d.Members("acme"); !slices.Equal(m, []string{"pen", "rev"}) {
		t.Fatalf("members %v", m)
	}
	if ok, _ := d.IsMember("acme", "pen"); !ok {
		t.Fatal("pen not a member")
	}
	d.AddMembers("beta", "pen")
	if es, _ := d.MemberOf("pen"); !es["acme"] || !es["beta"] || len(es) != 2 {
		t.Fatalf("pen in %v", es)
	}
	if err := d.RemoveMember("acme", "rev"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := d.IsMember("acme", "rev"); ok {
		t.Fatal("rev still a member")
	}
	// a deleted account leaves its teams
	d.DeleteUser("pen")
	if m, _ := d.Members("beta"); len(m) != 0 {
		t.Fatalf("beta %v", m)
	}

	if m, _ := d.EngMeta("acme"); m.Archived {
		t.Fatal("archived from the start")
	}
	if err := d.Archive("acme", "dora"); err != nil {
		t.Fatal(err)
	}
	m, _ := d.EngMeta("acme")
	if !m.Archived || m.ArchivedBy != "dora" || m.ArchivedAt == "" {
		t.Fatalf("meta %+v", m)
	}
	if all, _ := d.ArchivedEngagements(); !all["acme"].Archived || len(all) != 1 {
		t.Fatalf("archived %v", all)
	}
	d.Tx(func(tx *Tx) error {
		if a, _ := tx.Archived("acme"); !a {
			t.Error("tx does not see the archive")
		}
		return nil
	})
	if err := d.Unarchive("acme"); err != nil {
		t.Fatal(err)
	}
	if m, _ := d.EngMeta("acme"); m.Archived {
		t.Fatal("still archived")
	}
	// a new engagement with the old name starts with no team and open
	d.AddMembers("acme", "rev")
	d.Archive("acme", "dora")
	d.Tx(func(tx *Tx) error { return tx.Purge("acme") })
	if m, _ := d.Members("acme"); len(m) != 0 {
		t.Fatalf("team survived purge: %v", m)
	}
	if m, _ := d.EngMeta("acme"); m.Archived {
		t.Fatal("archive survived purge")
	}
}

func TestAudit(t *testing.T) {
	d, _ := open(t)
	s0, _ := d.Seq()
	if err := d.Audit("dora", "user.add", "pen", "role pentester"); err != nil {
		t.Fatal(err)
	}
	d.Audit("pen", "login.fail", "", "")
	if s1, _ := d.Seq(); s1 != s0 {
		t.Fatal("audit bumped the change counter")
	}
	l, err := d.AuditLog(10)
	if err != nil || len(l) != 2 {
		t.Fatal(l, err)
	}
	if l[0].Action != "login.fail" || l[1].Actor != "dora" || l[1].Target != "pen" || l[1].Detail != "role pentester" || l[1].TS == "" {
		t.Fatalf("log %+v", l)
	}
	if l, _ := d.AuditLog(1); len(l) != 1 {
		t.Fatal("limit")
	}
}

func TestConnectionsAndNotify(t *testing.T) {
	d, _ := open(t)
	d.AddUser(config.User{Username: "pen", Role: "pentester"})
	if err := d.SetConnection("pen", "jira", "enc1"); err != nil {
		t.Fatal(err)
	}
	d.SetConnection("pen", "jira", "enc2") // replaces
	if v, ok, _ := d.Connection("pen", "jira"); !ok || v != "enc2" {
		t.Fatalf("connection %q %v", v, ok)
	}
	if cs, _ := d.Connections("pen"); len(cs) != 1 || cs[0].Service != "jira" || cs[0].Created == "" {
		t.Fatalf("connections %+v", cs)
	}
	d.DeleteConnection("pen", "jira")
	if _, ok, _ := d.Connection("pen", "jira"); ok {
		t.Fatal("connection not deleted")
	}
	if err := d.SetNotify("pen", "returned", "email", true); err != nil {
		t.Fatal(err)
	}
	d.SetNotify("pen", "returned", "app", true)
	d.SetNotify("pen", "returned", "app", false)
	if p, _ := d.NotifyPrefs("pen"); !slices.Equal(p["returned"], []string{"email"}) || len(p) != 1 {
		t.Fatalf("prefs %v", p)
	}
}

// A database from before accounts v5: directors become admins, existing
// tokens keep every right, and every user stays on the engagements that
// already have data.
func TestMigrateV5(t *testing.T) {
	p := filepath.Join(t.TempDir(), "yars.db")
	raw, err := sql.Open("sqlite", "file:"+p)
	if err != nil {
		t.Fatal(err)
	}
	legacySQL(t, raw, 4)
	for _, q := range []string{
		"PRAGMA user_version = 4",
		"INSERT INTO users(username, role, created) VALUES ('dora', 'director', 'x'), ('pen', 'pentester', 'x')",
		"INSERT INTO tokens(hash, username, created) VALUES ('h1', 'pen', 'x')",
		"INSERT INTO changes_eng(eng, seq) VALUES ('acme', 3)",
	} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	raw.Close()
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if u, _, _ := d.User("dora"); !u.IsAdmin {
		t.Fatal("director not admin")
	}
	if u, _, _ := d.User("pen"); u.IsAdmin {
		t.Fatal("pentester admin")
	}
	ti, ok, _ := d.TokenByHash("h1")
	if !ok || ti.ID == 0 || ti.Kind != "mcp" || !ti.Allows("status") {
		t.Fatalf("token %+v %v", ti, ok)
	}
	if ok, _ := d.IsMember("acme", "pen"); !ok {
		t.Fatal("pen lost acme")
	}
}
