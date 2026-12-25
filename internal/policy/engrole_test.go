package policy

import (
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// roleFx is newFx with a second engagement beta like acme, both with their
// finding withdrawn, and pen2, a pentester, with role in acme.
func roleFx(t *testing.T, role string) *fx {
	t.Helper()
	f := newFx(t)
	a := user("alice").GitAuthor()
	if err := f.st.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, a); err != nil {
		t.Fatal(err)
	}
	if ref, err := f.st.CreateFinding("beta", "SQLi", a); err != nil || "findings/"+ref.Dir != fdir {
		t.Fatalf("%v %s", err, ref.Dir)
	}
	if err := f.c.DB.AddMembers("beta", "alice", "pen2", "bob"); err != nil {
		t.Fatal(err)
	}
	withdrawn := db.State{Status: "withdrawn", WithdrawnBy: "alice", WithdrawnReason: "x"}
	for _, e := range []string{"acme", "beta"} {
		if err := f.c.DB.TxFor(e, func(tx *db.Tx) error {
			if _, err := tx.SetMemberRole("acme", "pen2", role); err != nil {
				return err
			}
			return tx.PutState(e, "F-001", withdrawn)
		}); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// directorPushes are pushes to an engagement that a director's rights take.
var directorPushes = map[string]func(string){
	"a locked finding": func(d string) { editMeta(d, set("title", "Another")) },
	"the engagement":   put("engagement.yaml", "id: acme\nname: New\nclient: \"\"\ntype: pentest\n"),
	"a colleague's":    newFinding("F-002-x", "id: F-002\ntitle: X\nauthor: alice\n"),
}

// A lead pushes to their engagement as a director does, to the next one as a
// pentester, and to the main repository as their account.
func TestPolicyLead(t *testing.T) {
	f := roleFx(t, store.MemberLead)
	for name, edit := range directorPushes {
		if ps := f.on("acme").push("pen2", edit); len(ps) != 0 {
			t.Errorf("%s: a lead is refused: %v", name, ps)
		}
		if name == "the engagement" {
			edit = put("engagement.yaml", "id: beta\nname: New\nclient: \"\"\ntype: pentest\n")
		}
		if ps := f.on("beta").push("pen2", edit); len(ps) == 0 {
			t.Errorf("%s: taken in an engagement they do not lead", name)
		}
	}
	for name, edit := range map[string]func(string){
		"templates": put(".yars/templates/x.md", "---\ntitle: X\n---\n"), "README.md": put("README.md", "x"), "config.yaml": put(".yars/config.yaml", "workflow: standard\n"),
	} {
		if ps := f.on("").push("pen2", edit); len(ps) == 0 {
			t.Errorf("a lead changed %s of the main repository", name)
		}
	}
	// taken away: the next push is refused
	if err := f.st.SetMemberRole("acme", "pen2", "", user("dora")); err != nil {
		t.Fatal(err)
	}
	if ps := f.on("acme").push("pen2", directorPushes["a locked finding"]); !has(ps, "only a director or a lead can change it") {
		t.Errorf("without the role: %v", ps)
	}
}

// A reviewer there has no director's rights, and a role is worth nothing in
// the simple workflow.
func TestPolicyReviewerThere(t *testing.T) {
	f := roleFx(t, store.MemberReviewer)
	for name, edit := range directorPushes {
		if ps := f.on("acme").push("pen2", edit); len(ps) == 0 {
			t.Errorf("%s: a reviewer pushed it", name)
		}
	}
	lead := roleFx(t, store.MemberLead)
	lead.c.Cfg.Workflow = config.WorkflowSimple
	if ps := lead.on("acme").push("pen2", directorPushes["a locked finding"]); len(ps) == 0 {
		t.Error("a role counted in the simple workflow")
	}
}
