package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// movedFx has the engagements beta and gamma beside acme, without a team, and
// the accounts in the database: a missing author is looked up there.
func movedFx(t *testing.T) *fx {
	t.Helper()
	f := newFx(t)
	for _, u := range []config.User{alice, pen2, bob, dora} {
		if err := f.s.Store.DB().AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []string{"beta", "gamma"} {
		if err := f.s.Store.CreateEngagement(store.Engagement{ID: e, Name: "The " + e}, dora.GitAuthor()); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func moveTo(to string, kv ...any) map[string]any {
	a := f001("to", to)
	for i := 0; i < len(kv); i += 2 {
		a[kv[i].(string)] = kv[i+1]
	}
	return a
}

// team is the team of eng.
func (f *fx) team(eng string) string {
	f.t.Helper()
	l, err := f.s.Store.Members(eng)
	if err != nil {
		f.t.Fatal(err)
	}
	return strings.Join(l, ",")
}

// move_finding is More > Move to: the finding is a draft with a new ID there,
// and gone here. Who is not on the new team is named first.
func TestMoveFindingTool(t *testing.T) {
	f := movedFx(t)
	f.ok(alice, "set_field", f001("field", "co_authors", "value", "pen2"))
	f.ok(dora, "create_finding", map[string]any{"engagement": "beta", "title": "XSS"})
	text, isErr := f.call(dora, "move_finding", moveTo("beta"))
	refused(t, "nobody on the team", text, isErr, "not_allowed", "alice, pen2: not on the team of beta; add_team puts them on it")
	if err := f.s.Store.DB().AddMembers("beta", "alice"); err != nil {
		t.Fatal(err)
	}
	text, isErr = f.call(dora, "move_finding", moveTo("beta"))
	refused(t, "a co-author", text, isErr, "not_allowed", "pen2: not on the team of beta")
	if f.team("beta") != "alice" {
		t.Errorf("a refused move changed the team: %s", f.team("beta"))
	}
	text, isErr = f.wire(dora, "move_finding", moveTo("beta", "add_team", true))
	if want := `{"ok":true,"engagement":"beta","id":"F-002","dir":"F-002-sql-injection","message":"moved F-001 to beta; it is F-002 there"}`; isErr || text != want {
		t.Fatalf("%s\nwant %s", text, want)
	}
	if f.team("beta") != "alice,pen2" {
		t.Errorf("the team: %s", f.team("beta"))
	}
	if ref, err := f.s.Store.Finding("beta", "F-002-sql-injection"); err != nil || ref.F.Meta.Title != "SQL injection" || ref.F.Meta.Status != "draft" {
		t.Errorf("there: %+v, %v", ref.F, err)
	}
	// a retry says that it is not here any more
	text, isErr = f.call(dora, "move_finding", moveTo("beta", "add_team", true))
	refused(t, "again", text, isErr, "not_found", "not found")
}

func TestMoveFindingRefusals(t *testing.T) {
	f := movedFx(t)
	if err := f.s.Store.Archive("gamma", dora); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what       string
		u          config.User
		args       map[string]any
		code, says string
	}{
		{"no target", dora, moveTo(" "), "invalid", `missing argument "to"`},
		{"by the author", alice, moveTo("beta"), "not_allowed", "only a director or a lead of both engagements can move a finding"},
		{"into its own", dora, moveTo("acme"), "not_allowed", "pick another engagement"},
		{"into none", dora, moveTo("nope"), "not_allowed", "pick another engagement"},
		{"into an archived one", dora, moveTo("gamma"), "not_allowed", "gamma is archived"},
		{"no such finding", dora, moveTo("beta", "finding", "F-009"), "not_found", "not found"},
	} {
		text, isErr := f.call(c.u, "move_finding", c.args)
		refused(t, c.what, text, isErr, c.code, c.says)
	}
	f.status("F-001", "complete")
	text, isErr := f.call(dora, "move_finding", moveTo("beta", "add_team", true))
	refused(t, "a complete finding", text, isErr, "not_allowed", "F-001 is complete; revert it first")
	f.status("F-001", "draft")
	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	text, isErr = f.call(dora, "move_finding", moveTo("beta", "add_team", true))
	refused(t, "from an archived engagement", text, isErr, "archived", "archived")
}

// A lead moves between the engagements they lead. Of another one they learn
// nothing: one that is there reads as one that is not.
func TestMoveFindingLead(t *testing.T) {
	f := movedFx(t)
	f.role(pen2, store.MemberLead)
	there, isErr := f.call(pen2, "move_finding", moveTo("beta"))
	refused(t, "a lead of one", there, isErr, "not_allowed", "only a director or a lead of both engagements can move a finding")
	if gone, _ := f.call(pen2, "move_finding", moveTo("nope")); gone != there {
		t.Errorf("tells an engagement from none: %s, %s", there, gone)
	}
	if err := f.s.Store.DB().AddMembers("beta", "pen2", "alice"); err != nil {
		t.Fatal(err)
	}
	text, isErr := f.call(pen2, "move_finding", moveTo("beta"))
	refused(t, "a member there", text, isErr, "not_allowed", "a lead of both engagements")
	if err := f.s.Store.SetMemberRole("beta", "pen2", store.MemberLead, dora); err != nil {
		t.Fatal(err)
	}
	if text := f.ok(pen2, "move_finding", moveTo("beta")); !strings.Contains(text, `"id":"F-001"`) {
		t.Errorf("a lead of both: %s", text)
	}
}

// A token needs status and edit, and both engagements.
func TestMoveFindingToken(t *testing.T) {
	f := movedFx(t)
	args := moveTo("beta", "add_team", true)
	text, isErr := f.callTok(dora, mcpToken("status"), "move_finding", args)
	refused(t, "status only", text, isErr, "not_allowed", "this token may not edit findings")
	text, isErr = f.callTok(dora, mcpToken("edit"), "move_finding", args)
	refused(t, "edit only", text, isErr, "not_allowed", "this token may not change status")
	tk := mcpToken("status", "edit")
	tk.Engagements = []string{"beta"}
	text, isErr = f.callTok(dora, tk, "move_finding", args)
	refused(t, "not for the old one", text, isErr, "not_allowed", "this token is not valid for engagement acme")
	tk.Engagements = []string{"acme"}
	there, isErr := f.callTok(dora, tk, "move_finding", args)
	refused(t, "not for the new one", there, isErr, "not_allowed", "this token is not valid for engagement beta")
	if gone, _ := f.callTok(dora, tk, "move_finding", moveTo("nope", "add_team", true)); strings.ReplaceAll(gone, "nope", "beta") != there {
		t.Errorf("a token tells an engagement from none: %s, %s", there, gone)
	}
	tk.Engagements = []string{"acme", "beta"}
	if text, isErr := f.callTok(dora, tk, "move_finding", args); isErr {
		t.Fatalf("for both: %s", text)
	}
	if got := strings.Join(f.auditRows(), "\n"); !strings.Contains(got, "dora mcp.move_finding acme/F-001 token #7") {
		t.Errorf("audit rows %s", got)
	}
	if got := f.trailer(); got != "token #7" {
		t.Errorf("trailer %q", got)
	}
}

// A retest that holds a copy is named to an account that sees it, and not
// through a token that is not valid for it.
func TestMoveFindingRetest(t *testing.T) {
	f := movedFx(t)
	f.status("F-001", "complete")
	if err := f.s.Store.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{"F-001-sql-injection"}, "", dora); err != nil {
		t.Fatal(err)
	}
	f.status("F-001", "draft")
	text, isErr := f.call(dora, "move_finding", moveTo("beta", "add_team", true))
	refused(t, "a copy", text, isErr, "not_allowed", "F-001 has a copy in the retest rt; it stays here")
	tk := mcpToken("status", "edit")
	tk.Engagements = []string{"acme", "beta"}
	text, isErr = f.callTok(dora, tk, "move_finding", moveTo("beta", "add_team", true))
	refused(t, "a copy the token cannot open", text, isErr, "not_allowed", "F-001 has a copy in a retest; it stays here")
}

// A move that a failure cut off goes on with the same call. Where it was to go
// is not said to a token that is not valid for it.
func TestMoveFindingUnfinished(t *testing.T) {
	f := movedFx(t)
	if err := f.s.Store.DB().Tx(func(tx *db.Tx) error {
		return tx.PutMove(db.Move{FromEng: "acme", FromFid: "F-001", FromDir: "F-001-sql-injection", ToEng: "beta", ToFid: "F-001", ToDir: "F-001-sql-injection", By: "dora", At: "2026-12-01T10:00:00Z", Team: []string{"alice"}})
	}); err != nil {
		t.Fatal(err)
	}
	text, isErr := f.call(dora, "move_finding", moveTo("gamma", "add_team", true))
	refused(t, "to another one", text, isErr, "not_allowed", "F-001 is being moved to beta; pick that")
	tk := mcpToken("status", "edit")
	tk.Engagements = []string{"acme", "gamma"}
	text, isErr = f.callTok(dora, tk, "move_finding", moveTo("gamma", "add_team", true))
	refused(t, "with a limited token", text, isErr, "conflict", "the move of F-001 is not finished")
	if strings.Contains(text, "beta") {
		t.Errorf("it names the other engagement: %s", text)
	}
	if text := f.ok(dora, "move_finding", moveTo("beta", "add_team", true)); !strings.Contains(text, `"engagement":"beta"`) {
		t.Errorf("on with it: %s", text)
	}
}

// A move whose finding never arrived is taken back and begins anew: every
// author who is missing is named then too, and the finding is free again.
func TestMoveFindingAnew(t *testing.T) {
	f := movedFx(t)
	f.ok(alice, "set_field", f001("field", "co_authors", "value", "pen2"))
	if err := f.s.Store.DB().AddMembers("beta", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Store.DB().Tx(func(tx *db.Tx) error {
		return tx.PutMove(db.Move{FromEng: "acme", FromFid: "F-001", FromDir: "F-001-sql-injection", ToEng: "beta", ToFid: "F-001", ToDir: "F-001-sql-injection", By: "dora", At: "2026-12-01T10:00:00Z"})
	}); err != nil {
		t.Fatal(err)
	}
	text, isErr := f.call(dora, "move_finding", moveTo("beta"))
	refused(t, "a co-author", text, isErr, "not_allowed", "pen2: not on the team of beta; add_team puts them on it")
	if _, waits, err := f.s.Store.OpenMove("acme", "F-001"); waits || err != nil {
		t.Errorf("the old move still waits: %v", err)
	}
	if text := f.ok(dora, "move_finding", moveTo("beta", "add_team", true)); !strings.Contains(text, `"engagement":"beta"`) || f.team("beta") != "alice,pen2" {
		t.Errorf("%s, the team %s", text, f.team("beta"))
	}
}

// deadlineRec is a response that records each write deadline set on it, as a
// real connection takes them.
type deadlineRec struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (d *deadlineRec) SetWriteDeadline(at time.Time) error {
	d.deadlines = append(d.deadlines, at)
	return nil
}

// A move has no write deadline while it runs and a minute for the answer,
// also for a refusal of the store. The other calls keep the server's.
func TestMoveFindingWait(t *testing.T) {
	f := movedFx(t)
	tk := auth.NewTokens(f.s.Store.DB())
	tok, err := tk.Add("dora")
	if err != nil {
		t.Fatal(err)
	}
	h := f.s.HTTPHandler(tk)
	call := func(tool string, a map[string]any) *deadlineRec {
		t.Helper()
		b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": a}})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/mcp", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := &deadlineRec{ResponseRecorder: httptest.NewRecorder()}
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", tool, rec.Code, rec.Body)
		}
		return rec
	}
	for _, c := range []struct {
		args map[string]any
		says string
	}{
		{moveTo("beta"), "not on the team of beta"},
		{moveTo("beta", "add_team", true), "moved F-001 to beta"},
	} {
		rec := call("move_finding", c.args)
		if !strings.Contains(rec.Body.String(), c.says) {
			t.Errorf("%v: %s", c.args, rec.Body)
		}
		if l := rec.deadlines; len(l) != 2 || !l[0].IsZero() || time.Until(l[1]) < 50*time.Second || time.Until(l[1]) > time.Minute {
			t.Errorf("%v: the write deadlines %v", c.args, l)
		}
	}
	if rec := call("list_findings", acme()); len(rec.deadlines) != 0 {
		t.Errorf("list_findings: the write deadlines %v", rec.deadlines)
	}
}

// The store's words for a move name the website's button and page.
func TestMoveRefusalWords(t *testing.T) {
	for want, err := range map[string]error{
		"the move of F-001 is not finished; call move_finding again": store.NotFinished("F-001"),
		"the move of F-001 is not finished; ask a director":          store.NotTheirs("F-001"),
	} {
		if got := moveRefusal(err); codeOf(got) != "conflict" || wording(got) != want {
			t.Errorf("%s: %s, want %s", codeOf(got), wording(got), want)
		}
	}
	other := errors.New("disk full")
	if moveRefusal(other) != other {
		t.Error("another error is changed")
	}
}

// In the simple workflow every account moves.
func TestMoveFindingSimple(t *testing.T) {
	f := newSimpleFx(t)
	if err := f.s.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, anna.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	if m := message(t, f.ok(ben, "move_finding", moveTo("beta"))); m != "moved F-001 to beta; it is F-001 there" {
		t.Errorf("%s", m)
	}
	// every account sees every engagement: nobody is missing
	for _, td := range CatalogFor(f.s.flow()) {
		if td.Name != "move_finding" {
			continue
		}
		if strings.Contains(td.Desc, "team") {
			t.Errorf("the description names a team: %s", td.Desc)
		}
		if p := td.Params[len(td.Params)-1]; p.Name != "add_team" || p.Desc != "no use in the simple workflow: every account sees every engagement" {
			t.Errorf("%+v", p)
		}
	}
}
