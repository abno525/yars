package workflow

import (
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// The role on the engagement's team only adds: the stronger one of the two
// counts, everywhere a role is asked for.
func TestRoleIsTheStronger(t *testing.T) {
	for _, c := range []struct{ role, eng, want string }{
		{"pentester", "", "pentester"},
		{"pentester", "reviewer", "reviewer"},
		{"pentester", "director", "director"},
		{"reviewer", "director", "director"},
		{"reviewer", "reviewer", "reviewer"},
		{"director", "reviewer", "director"},
		{"director", "", "director"},
		{"pentester", "lead", "pentester"}, // the database's word is no role here
		{"bogus", "", "bogus"},
		{"bogus", "director", "bogus"}, // a broken account gets nothing
	} {
		u := config.User{Username: "u", Role: c.role, EngRole: c.eng}
		if got := Role(u); got != c.want {
			t.Errorf("%s with %q: %s, want %s", c.role, c.eng, got, c.want)
		}
		for _, r := range config.Roles {
			if want := slices.Index(config.Roles, c.want) >= slices.Index(config.Roles, r); AtLeast(u, r) != want {
				t.Errorf("%s with %q: AtLeast(%s) %v", c.role, c.eng, r, !want)
			}
		}
	}
	lead, there := pen2, pen2
	lead.EngRole, there.EngRole = "director", "reviewer"
	if Check(pen2, meta("verification", "bob"), Approve) == nil || Check(lead, meta("verification", "bob"), Approve) != nil {
		t.Error("a lead approves, a pentester does not")
	}
	// four eyes stay: not on the own sign-off alone
	if Check(lead, meta("verification", "pen2"), Approve) == nil {
		t.Error("a lead approved on their own sign-off")
	}
	if ReviewerCandidate(pen2, meta("draft")) || !ReviewerCandidate(there, meta("draft")) {
		t.Error("ReviewerCandidate goes by the account only")
	}
	if Pending(lead, meta("complete")) != InboxReport || Pending(pen2, meta("complete")) != InboxNone {
		t.Error("Pending goes by the account only")
	}
	if !slices.Equal(Queues(lead), Queues(dora)) || !slices.Equal(Queues(there), Queues(bob)) {
		t.Errorf("queues %v, %v", Queues(lead), Queues(there))
	}
	if !slices.Equal(BulkOptions(lead), BulkOptions(dora)) || !slices.Equal(BulkOptions(there), BulkOptions(bob)) {
		t.Error("the bulk menu goes by the account only")
	}
	if err := BulkCheck(there, meta("verification", "bob"), Approve); err == nil || !strings.Contains(err.Error(), "of a reviewer") {
		t.Errorf("the refusal names the role there: %v", err)
	}
}
