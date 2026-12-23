package workflow

import (
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// A co-author gets what the author gets, in every status and both workflows;
// a colleague does not.
func TestCoAuthorIsAuthor(t *testing.T) {
	author, co, other := config.User{Username: "alice", Role: "pentester"}, config.User{Username: "eve", Role: "pentester"}, config.User{Username: "pen2", Role: "pentester"}
	for _, f := range []Flow{{}, simple} {
		for _, st := range []string{"draft", "verification", "complete", "reported", Withdrawn} {
			m := finding.Meta{ID: "F-001", Status: st, Severity: "high", Author: "alice", CoAuthors: finding.Names{"eve"}, Reviewers: []string{"bob"}}
			for _, a := range []Action{Submit, Return, Clear, Approve, Complete, Reopen, Report, Unreport, TakeBack, Withdraw, Revise} {
				want, got := f.Check(author, m, a), f.Check(co, m, a)
				if (want == nil) != (got == nil) || want != nil && want.Error() != got.Error() {
					t.Errorf("%s, %s, %s: the co-author %v, the author %v", f.Name(), st, a, got, want)
				}
				if err := f.Check(other, m, a); err == nil && want == nil {
					t.Errorf("%s, %s: a colleague may %s", f.Name(), st, a)
				}
			}
		}
	}
	m := finding.Meta{ID: "F-001", Status: "draft", Author: "alice", CoAuthors: finding.Names{"eve"}, Returned: &finding.Returned{By: "bob"}}
	for u, want := range map[string]bool{"alice": true, "eve": true, "pen2": false} {
		x := config.User{Username: u, Role: "pentester"}
		if CanAssign(x, m) != want || CanReport(x, m) != want || (Pending(x, m) == InboxReturned) != want || (Flow{}).BulkPick(x, m) != want {
			t.Errorf("%s: assign %v, report %v, inbox %q, bulk %v", u, CanAssign(x, m), CanReport(x, m), Pending(x, m), (Flow{}).BulkPick(x, m))
		}
	}
}

// Nobody reviews what they wrote, also when a race left them on both lists.
func TestCoAuthorNeverReviews(t *testing.T) {
	m := finding.Meta{ID: "F-001", Status: "verification", Severity: "high", Author: "alice", CoAuthors: finding.Names{"eve"}, Reviewers: []string{"bob", "eve"}}
	for _, role := range []string{"reviewer", "director"} {
		if ReviewerCandidate(config.User{Username: "eve", Role: role}, m) {
			t.Errorf("a co-author with the role %s is a candidate", role)
		}
	}
	for _, role := range []string{"pentester", "reviewer"} {
		u := config.User{Username: "eve", Role: role}
		if err := Check(u, m, Clear); err == nil {
			t.Errorf("a co-author with the role %s signs off", role)
		}
		if q := Pending(u, m); q != InboxNone {
			t.Errorf("a co-author with the role %s has it in %q", role, q)
		}
	}
}

// Two authors do not pass their own finding: a director's sign-off on it does
// not count for another of its authors. It counts for a director who is none.
func TestTwoAuthorsDoNotApprove(t *testing.T) {
	ann, dora, eve := config.User{Username: "anna", Role: "director"}, config.User{Username: "dora", Role: "director"}, config.User{Username: "eve", Role: "director"}
	m := finding.Meta{ID: "F-001", Status: "verification", Severity: "high", Author: "anna", CoAuthors: finding.Names{"dora"}, Reviewers: []string{"bob", "dora"}, ClearedBy: []string{"dora"}}
	if err := Check(ann, m, Approve); err == nil {
		t.Error("the author approved on a co-author's sign-off")
	} else if want := "at least one assigned reviewer who is no author of the finding must clear it first"; err.Error() != want {
		t.Errorf("%q, want %q", err, want)
	}
	if q := Pending(ann, m); q == InboxApprove {
		t.Error("it is in the author's Ready to approve")
	}
	if err := Check(eve, m, Approve); err != nil {
		t.Errorf("a director who is no author: %v", err)
	}
	// the other way round: the author signed off, the co-author approves
	m.Reviewers, m.ClearedBy = []string{"anna", "bob"}, []string{"anna"}
	if Check(dora, m, Approve) == nil {
		t.Error("the co-author approved on the author's sign-off")
	}
	m.ClearedBy = []string{"anna", "bob"}
	for _, u := range []config.User{ann, dora, eve} {
		if err := Check(u, m, Approve); err != nil {
			t.Errorf("%s, with bob's sign-off: %v", u.Username, err)
		}
	}
}

// The author chooses the co-authors, or a director; a co-author does not.
func TestCoAuthorCannotAddCoAuthors(t *testing.T) {
	for _, st := range []string{"draft", "verification", "complete", "reported", Withdrawn} {
		m := finding.Meta{Status: st, Author: "alice", CoAuthors: finding.Names{"eve"}, Reviewers: []string{"bob"}}
		open := slices.Contains([]string{"draft", "verification"}, st)
		for u, want := range map[config.User]bool{
			{Username: "alice", Role: "pentester"}: open,
			{Username: "eve", Role: "pentester"}:   false,
			{Username: "eve", Role: "reviewer"}:    false,
			{Username: "bob", Role: "reviewer"}:    false,
			{Username: "dora", Role: "director"}:   open,
		} {
			if CanSetCoAuthors(u, m) != want {
				t.Errorf("%s, %s (%s): %v", st, u.Username, u.Role, !want)
			}
		}
	}
}
