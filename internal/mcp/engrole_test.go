package mcp

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// role gives u, whose account is a pentester's, a role on the team of acme.
func (f *fx) role(u config.User, role string) {
	f.t.Helper()
	if err := f.s.Store.SetMemberRole("acme", u.Username, role, dora); err != nil {
		f.t.Fatal(err)
	}
}

// canEdit is read_finding's can_edit of F-001 for u.
func canEdit(f *fx, u config.User, eng string) bool {
	f.t.Helper()
	return object(f.t, "read_finding", f.ok(u, "read_finding", map[string]any{"engagement": eng, "finding": "F-001"}))["can_edit"] == true
}

// A lead approves, merges and edits what is complete in their engagement over
// MCP; in the next one and for a retest they are what their account is.
func TestMCPLead(t *testing.T) {
	f := stateFx(t, "cleared")
	if err := f.s.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Store.CreateFinding("beta", "SQL injection", alice.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Store.DB().AddMembers("beta", "alice", "pen2", "bob"); err != nil {
		t.Fatal(err)
	}
	approve := map[string]any{"engagement": "acme", "finding": "F-001", "action": "approve"}
	text, isErr := f.call(pen2, "transition", approve)
	refused(t, "without the role", text, isErr, "not_allowed", "only a director or a lead can approve")
	f.role(pen2, store.MemberLead)
	f.ok(pen2, "transition", approve)
	if !canEdit(f, pen2, "acme") || canEdit(f, alice, "acme") {
		t.Error("can_edit of a complete finding: a lead's is true, the author's is not")
	}
	f.ok(pen2, "transition", map[string]any{"engagement": "acme", "finding": "F-001", "action": "withdraw", "reason": "x", "withdraw_type": "other"})
	text, isErr = f.call(pen2, "transition", map[string]any{"engagement": "beta", "finding": "F-001", "action": "withdraw", "reason": "x", "withdraw_type": "other"})
	refused(t, "in the next engagement", text, isErr, "not_allowed", "director")
	text, isErr = f.call(pen2, "create_retest", map[string]any{"engagement": "acme", "id": "rt", "name": "RT", "findings": "F-001"})
	refused(t, "a retest", text, isErr, "not_allowed", "only a director can start a retest")
	text, isErr = f.call(pen2, "create_engagement", map[string]any{"id": "gamma", "name": "Gamma", "team": ""})
	refused(t, "a new engagement", text, isErr, "not_allowed", "only a director or an admin")
	// whoami is about the account
	if role := object(t, "whoami", f.ok(pen2, "whoami", nil))["role"]; role != "pentester" {
		t.Errorf("whoami: %v", role)
	}
	// a reviewer there can be assigned
	f.role(alice, store.MemberReviewer)
	if _, err := f.s.Store.CreateFinding("acme", "Second", pen2.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	f.ok(pen2, "add_reviewer", map[string]any{"engagement": "acme", "finding": "F-002", "reviewer": "alice"})
}

// A role widens no token: its actions and its engagements stay.
func TestMCPLeadToken(t *testing.T) {
	f := stateFx(t, "cleared")
	f.role(pen2, store.MemberLead)
	approve := map[string]any{"engagement": "acme", "finding": "F-001", "action": "approve"}
	text, isErr := f.callTok(pen2, mcpToken("read", "edit"), "transition", approve)
	refused(t, "without the action", text, isErr, "not_allowed", "this token may not approve findings")
	other := mcpToken("approve")
	other.Engagements = []string{"beta"}
	text, isErr = f.callTok(pen2, other, "transition", approve)
	refused(t, "of another engagement", text, isErr, "not_allowed", "not valid for engagement acme")
	if text, isErr := f.callTok(pen2, mcpToken("approve"), "transition", approve); isErr {
		t.Errorf("with the action: %s", text)
	}
}

// The exports are handed the account with its role there.
func TestMCPLeadStartsExport(t *testing.T) {
	f, x := exportFx(t)
	f.role(pen2, store.MemberLead)
	f.ok(pen2, "export", toJira("F-001"))
	if x.role != "director" {
		t.Errorf("started with the role %q", x.role)
	}
}

// The instructions say that the team's Lead counts where a tool says director.
func TestInstructionsNameTheLead(t *testing.T) {
	if !strings.Contains(instructions, "the role Lead on an engagement's team counts as a director") {
		t.Error("not said")
	}
	// the text is put together from pieces
	for _, s := range []string{instructions, simpleInstructions} {
		if m := regexp.MustCompile(`[a-z)][.;,][A-Za-z]+`).FindString(s); m != "" {
			t.Errorf("no space in %q", m)
		}
	}
}

// list_team says who has a role there, beside the account's.
func TestListTeamRoleThere(t *testing.T) {
	f := newFx(t)
	f.role(pen2, store.MemberReviewer)
	f.role(bob, store.MemberLead)
	var team []map[string]any
	itemsOf(t, f.ok(alice, "list_team", map[string]any{"engagement": "acme"}), &team)
	if got := fmt.Sprint(team); got != "[map[role:pentester username:alice] map[engagement_role:lead role:reviewer username:bob] map[engagement_role:reviewer role:pentester username:pen2]]" {
		t.Errorf("%s", got)
	}
}
