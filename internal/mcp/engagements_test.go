package mcp

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// accounts stores the accounts a team or a retester can name.
func (f *fx) accounts(us ...config.User) {
	f.t.Helper()
	for _, u := range us {
		if err := f.s.Store.DB().AddUser(u); err != nil {
			f.t.Fatal(err)
		}
	}
}

// refused checks that a call was refused with code and words that hold says.
func refused(t *testing.T, what, text string, isErr bool, code, says string) {
	t.Helper()
	if m := object(t, what, text); !isErr || m["code"] != code || !strings.Contains(message(t, text), says) {
		t.Errorf("%s: %s, want %s %q", what, text, code, says)
	}
}

// create_engagement makes the engagement with its team, as New engagement
// does; what the store refuses keeps its words.
func TestCreateEngagementTool(t *testing.T) {
	f := newFx(t)
	f.accounts(alice, bob, dora)
	text := f.ok(dora, "create_engagement", map[string]any{"id": "beta", "name": "Beta", "client": "ACME Ltd", "start": "2026-11-04", "end": "2026-11-07", "team": "alice, bob"})
	if text != `{"ok":true,"engagement":"beta","team":["dora","alice","bob"]}` {
		t.Fatalf("%s", text)
	}
	on, err := f.s.Store.Members("beta")
	slices.Sort(on)
	if err != nil || !slices.Equal(on, []string{"alice", "bob", "dora"}) {
		t.Fatalf("members %q %v", on, err)
	}
	if e, err := f.s.Store.Engagement("beta"); err != nil || e.Type != "pentest" || e.Client != "ACME Ltd" || e.Start != "2026-11-04" || e.End != "2026-11-07" {
		t.Fatalf("engagement %+v %v", e, err)
	}
	f.ok(alice, "list_findings", map[string]any{"engagement": "beta"})

	for _, c := range []struct {
		what       string
		u          config.User
		args       map[string]any
		code, says string
	}{
		{"a pentester", alice, map[string]any{"id": "gamma", "name": "Gamma"}, "not_allowed", "only a director or an admin can create an engagement"},
		{"a reviewer", bob, map[string]any{"id": "gamma", "name": "Gamma"}, "not_allowed", "only a director or an admin can create an engagement"},
		{"a taken ID", dora, map[string]any{"id": "acme", "name": "Again"}, "invalid", "ID already used"},
		{"a bad ID", dora, map[string]any{"id": "../x", "name": "X"}, "invalid", `invalid engagement id "../x"`},
		{"no name", dora, map[string]any{"id": "gamma"}, "invalid", `missing argument "name"`},
		{"a blank name", dora, map[string]any{"id": "gamma", "name": " "}, "invalid", `missing argument "name"`},
		{"a bad date", dora, map[string]any{"id": "gamma", "name": "Gamma", "start": "7 Nov"}, "invalid", "dates are YYYY-MM-DD"},
		{"an unknown account", dora, map[string]any{"id": "gamma", "name": "Gamma", "team": "alice,zed"}, "invalid", "unknown account zed"},
	} {
		text, isErr := f.call(c.u, "create_engagement", c.args)
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	if _, err := f.s.Store.Engagement("gamma"); err == nil {
		t.Error("a refused call made the engagement")
	}
}

// In the simple workflow every account creates engagements.
func TestCreateEngagementSimple(t *testing.T) {
	f := newSimpleFx(t)
	f.accounts(anna, ben)
	if text := f.ok(ben, "create_engagement", map[string]any{"id": "beta", "name": "Beta", "team": "anna"}); text != `{"ok":true,"engagement":"beta","team":["ben","anna"]}` {
		t.Fatalf("%s", text)
	}
}

// A token needs the action of its own, gives its account no right, and one
// limited to some engagements makes none. The write is audited with the new
// engagement as its target.
func TestCreateEngagementToken(t *testing.T) {
	f := newFx(t)
	beta := map[string]any{"id": "beta", "name": "Beta"}
	tok := func(scopes ...string) db.TokenInfo { return db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: scopes} }
	text, isErr := f.callTok(dora, tok("create"), "create_engagement", beta)
	refused(t, "a token for findings", text, isErr, "not_allowed", "not allowed: this token may not create engagements")
	text, isErr = f.callTok(alice, tok("engagements"), "create_engagement", beta)
	refused(t, "a pentester's token", text, isErr, "not_allowed", "only a director or an admin can create an engagement")
	only := tok(db.ScopeAll)
	only.Engagements = []string{"acme"}
	text, isErr = f.callTok(dora, only, "create_engagement", beta)
	refused(t, "a limited token", text, isErr, "not_allowed", "not allowed: this token is limited to some engagements")

	before := len(f.auditRows())
	if text, isErr := f.callTok(dora, tok("engagements"), "create_engagement", beta); isErr {
		t.Fatalf("with the action: %s", text)
	}
	rows := f.auditRows()
	if got := strings.Join(rows[:len(rows)-before], "\n"); got != "dora mcp.create_engagement beta token #7\ndora eng.create beta dora\ndora eng.member.add beta dora" {
		t.Fatalf("audit rows:\n%s", got)
	}
}

// create_retest takes the targets and contacts only when asked to.
func TestCreateRetestCopies(t *testing.T) {
	f := stateFx(t, "complete")
	st := f.s.Store
	if err := st.UpdateTargets("acme", store.TargetsIn, []store.ScopeTarget{{Target: "app.example"}}, "", dora); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateContacts("acme", []db.Contact{{Name: "Zoe"}}, store.ContactList.Hash(nil), dora); err != nil {
		t.Fatal(err)
	}
	for id, with := range map[string]bool{"r1": false, "r2": true} {
		a := map[string]any{"engagement": "acme", "id": id, "name": "RT", "findings": "F-001"}
		if with {
			a["copy_targets"], a["copy_contacts"] = true, true
		}
		f.ok(dora, "create_retest", a)
		sc, err := st.Scope(id)
		people, perr := st.Contacts(id, dora)
		if err != nil || perr != nil || (len(sc.Targets) == 1) != with || (len(people) == 1) != with {
			t.Errorf("%s: %+v %+v %v %v", id, sc, people, err, perr)
		}
	}
}

// create_retest copies the picked findings into a new engagement, as the
// website's New retest does: directors only.
func TestCreateRetestTool(t *testing.T) {
	f := stateFx(t, "complete")
	gone := config.User{Username: "gone", Role: "pentester", Disabled: true}
	f.accounts(pen2, gone)
	if err := f.s.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	with := func(kv ...string) map[string]any {
		m := map[string]any{"engagement": "acme", "id": "acme-r", "name": "ACME retest", "findings": "F-001"}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	text, isErr := f.call(dora, "create_retest", with("findings", "F-001, F-002"))
	refused(t, "a finding that is not there", text, isErr, "not_found", `unknown finding "F-002"`)
	if _, err := f.s.Store.CreateFinding("acme", "XSS", alice.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what       string
		u          config.User
		args       map[string]any
		code, says string
	}{
		{"a pentester", alice, with(), "not_allowed", "only a director can start a retest"},
		{"a reviewer", bob, with(), "not_allowed", "only a director can start a retest"},
		{"an admin who is no director", config.User{Username: "ann", Role: "pentester", IsAdmin: true}, with(), "not_allowed", "only a director can start a retest"},
		{"another team's engagement", alice, with("engagement", "beta"), "not_found", "not found"},
		{"no such engagement", dora, with("engagement", "nope"), "not_found", "not found"},
		{"a draft", dora, with("findings", "F-001,F-002"), "invalid", "only complete and reported findings are retested"},
		{"no finding", dora, with("findings", " , "), "invalid", "select at least one finding"},
		{"a blank list", dora, with("findings", " "), "invalid", `missing argument "findings"`},
		{"an unknown retester", dora, with("retester", "zed"), "invalid", "unknown retester zed"},
		{"a disabled retester", dora, with("retester", "gone"), "invalid", "retester gone is disabled"},
		{"a taken ID", dora, with("id", "acme"), "invalid", "engagement acme already exists"},
		{"a bad date", dora, with("end", "soon"), "invalid", "dates are YYYY-MM-DD"},
	} {
		text, isErr := f.call(c.u, "create_retest", c.args)
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	tok := func(scopes ...string) db.TokenInfo { return db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: scopes} }
	text, isErr = f.callTok(dora, tok("create", "edit"), "create_retest", with())
	refused(t, "a token for findings", text, isErr, "not_allowed", "this token may not create engagements")
	only := tok(db.ScopeAll)
	only.Engagements = []string{"acme"}
	text, isErr = f.callTok(dora, only, "create_retest", with())
	refused(t, "a token limited to the source", text, isErr, "not_allowed", "this token is limited to some engagements")
	if _, err := f.s.Store.Engagement("acme-r"); err == nil {
		t.Fatal("a refused call made the retest")
	}

	before := len(f.auditRows())
	text, isErr = f.callTok(dora, tok("engagements"), "create_retest", with("id", " acme-r ", "findings", "1, F-001", "retester", "pen2"))
	if isErr || text != `{"ok":true,"engagement":"acme-r"}` {
		t.Fatalf("%s", text)
	}
	rows := f.auditRows()
	if got := strings.Join(rows[:len(rows)-before], "\n"); got != "dora mcp.create_retest acme-r token #7" {
		t.Fatalf("audit rows:\n%s", got)
	}
	var l []struct{ ID, Status, Author string }
	itemsOf(t, f.ok(pen2, "list_findings", map[string]any{"engagement": "acme-r"}), &l)
	if len(l) != 1 || l[0].ID != "F-001" || l[0].Status != "draft" || l[0].Author != "pen2" {
		t.Fatalf("the copies: %+v", l)
	}
	if e, err := f.s.Store.Engagement("acme-r"); err != nil || e.Type != "retest" || e.Source != "acme" {
		t.Fatalf("engagement %+v %v", e, err)
	}
	if out := f.ok(dora, "list_history", map[string]any{"engagement": "acme-r", "finding": "F-001"}); !strings.Contains(out, `"token":7`) {
		t.Fatalf("the commit does not name the token: %s", out)
	}
}

// The audit row names the new engagement however long its ID is: the store
// limits none, and a retest has no other row that names it.
func TestCreateEngagementsAuditLongID(t *testing.T) {
	f := stateFx(t, "complete")
	long := strings.Repeat("acme-web-", 7) + "-retest" // 70 characters
	tok := db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: []string{"engagements"}}
	for tool, a := range map[string]map[string]any{
		"create_engagement": {"id": long + "-1", "name": "Beta"},
		"create_retest":     {"engagement": "acme", "id": long, "name": "ACME retest", "findings": "F-001"},
	} {
		if text, isErr := f.callTok(dora, tok, tool, a); isErr {
			t.Fatalf("%s: %s", tool, text)
		}
		if got, want := f.auditRows()[0], "dora mcp."+tool+" "+a["id"].(string)+" token #7"; got != want {
			t.Errorf("%s: audit row %q, want %q", tool, got, want)
		}
	}
}

// The ID of a deleted engagement is taken for good, and the engagement is
// not found.
func TestDeletedEngagementID(t *testing.T) {
	f := stateFx(t, "complete")
	st := f.s.Store
	if err := st.CreateEngagement(store.Engagement{ID: "old", Name: "Old"}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	if err := st.Archive("old", dora); err != nil {
		t.Fatal(err)
	}
	m, err := st.EngMeta("old")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEngagement("old", m.ArchivedAt, func() (config.User, error) { return dora, nil }); err != nil {
		t.Fatal(err)
	}
	for tool, a := range map[string]map[string]any{
		"create_engagement": {"id": "old", "name": "New"},
		"create_retest":     {"engagement": "acme", "id": "old", "name": "New", "findings": "F-001"},
	} {
		text, isErr := f.call(dora, tool, a)
		refused(t, tool, text, isErr, "invalid", "ID already used")
	}
	text, isErr := f.call(dora, "list_findings", map[string]any{"engagement": "old"})
	refused(t, "a read", text, isErr, "not_found", "not found")
	if text := f.ok(dora, "list_engagements", map[string]any{}); strings.Contains(text, `"old"`) {
		t.Errorf("listed: %s", text)
	}
}

// In the simple workflow every account starts a retest; without a retester
// each copy keeps its author.
func TestCreateRetestSimple(t *testing.T) {
	f := simpleStateFx(t, "complete")
	f.ok(ben, "create_retest", map[string]any{"engagement": "acme", "id": "acme-r", "name": "ACME retest", "findings": "F-001"})
	var l []struct{ ID, Status, Author string }
	itemsOf(t, f.ok(anna, "list_findings", map[string]any{"engagement": "acme-r"}), &l)
	if len(l) != 1 || l[0].Status != "draft" || l[0].Author != "anna" {
		t.Fatalf("the copies: %+v", l)
	}
}

// On a clone both need the server, whatever the role.
func TestCreateEngagementsOnClone(t *testing.T) {
	f := cloneOf(t, stateFx(t, "complete"))
	for _, u := range []config.User{alice, dora} {
		for tool, a := range map[string]map[string]any{
			"create_engagement": {"id": "beta", "name": "Beta"},
			"create_retest":     {"engagement": "acme", "id": "acme-r", "name": "ACME retest", "findings": "F-001"},
		} {
			text, isErr := f.call(u, tool, a)
			if m := object(t, tool, text); !isErr || m["code"] != "no_database" {
				t.Errorf("%s as %s: %s", tool, u.Username, text)
			}
		}
	}
}

// No tool gives the client's contacts or the test accounts: they are on the
// website only.
func TestToolsKnowNoContacts(t *testing.T) {
	f := newFx(t)
	const mark = "Marker8c4v"
	zoe := db.Contact{Name: mark, Role: mark, Email: mark, Phone: mark, Hours: mark}
	if err := f.s.Store.UpdateContacts("acme", []db.Contact{zoe}, store.ContactList.Hash(nil), alice); err != nil {
		t.Fatal(err)
	}
	admin := db.TestAccount{Account: mark, Role: mark, Kept: mark}
	if err := f.s.Store.UpdateTestAccounts("acme", []db.TestAccount{admin}, store.TestAccountList.Hash(nil), alice); err != nil {
		t.Fatal(err)
	}
	for tool, args := range map[string]map[string]any{
		"list_engagements": {},
		"list_findings":    {"engagement": "acme"},
		"read_finding":     {"engagement": "acme", "finding": "F-001"},
		"read_report":      {"engagement": "acme"},
	} {
		for _, u := range []config.User{alice, dora} {
			if text := f.ok(u, tool, args); text == "" || strings.Contains(text, mark) {
				t.Errorf("%s as %s: %s", tool, u.Username, text)
			}
		}
	}
}

// What the tools say of who may use them: the standard text names the role,
// both name what to do after a lost answer.
func TestCreateEngagementsText(t *testing.T) {
	var l struct {
		Tools []struct{ Name, Description string }
	}
	b, _ := json.Marshal(newFx(t).rpc(dora, "tools/list", map[string]any{})["result"])
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatal(err)
	}
	for name, who := range map[string]string{"create_engagement": "Directors and admins", "create_retest": "Only a director"} {
		i := slices.IndexFunc(l.Tools, func(x struct{ Name, Description string }) bool { return x.Name == name })
		if i < 0 {
			t.Errorf("%s is not listed", name)
			continue
		}
		if d := l.Tools[i].Description; !strings.Contains(d, who) || !strings.Contains(d, "list_engagements") {
			t.Errorf("%s: %s", name, d)
		}
	}
}
