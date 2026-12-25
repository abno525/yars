package store

import (
	"errors"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// A new reviewer is an enabled account that sees the engagement and may review
// there, and no author. The store asks it, whoever calls: the whole list is
// refused for one bad name, while adding skips it and is refused only when no
// name is left.
func TestNewReviewerMayReview(t *testing.T) {
	s, _, fd := ready(t) // alice's, bob reviews
	for _, u := range []config.User{
		{Username: "rita", Role: "reviewer"},
		{Username: "away", Role: "reviewer", Disabled: true},
		{Username: "off", Role: "reviewer"},
		{Username: "pete", Role: "pentester"},
		{Username: "lee", Role: "pentester"},
		{Username: "dave", Role: "director"},
	} {
		disabled := u.Disabled
		u.Disabled = false
		if err := s.DB().AddUser(u); err != nil {
			t.Fatal(err)
		}
		if disabled {
			if err := s.DB().SetDisabled(u.Username, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.AddMembers(eng, []string{"rita", "away", "pete", "lee"}, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMemberRole(eng, "lee", MemberReviewer, uDora); err != nil {
		t.Fatal(err)
	}
	const team = " is not a reviewer, director or lead on this engagement's team"
	for n, want := range map[string]string{
		"nobody": "nobody" + team, "away": "away" + team, "off": "off" + team, "pete": "pete" + team,
		"alice": "alice wrote this finding",
	} {
		for how, err := range map[string]error{
			"set": s.SetReviewers(eng, fd, []string{"bob", "rita", n}, uDora),
			"add": s.AddReviewers(eng, fd, []string{n}, uDora),
		} {
			if !denied(err) || !errors.Is(err, ErrInvalidValue) || err.Error() != want {
				t.Errorf("%s %s: %v, want %s", how, n, err, want)
			}
		}
	}
	if got := load(t, s, fd).F.Meta.Reviewers; !slices.Equal(got, []string{"bob"}) {
		t.Fatalf("a refused list was saved: %v", got)
	}
	// who may not assign is told that, not whether the name could review
	if err := s.AddReviewers(eng, fd, []string{"nobody"}, config.User{Username: "pete", Role: "pentester"}); !denied(err) || errors.Is(err, ErrInvalidValue) {
		t.Errorf("an outsider: %v", err)
	}
	// by the role on the team, and a director who is on no team
	if err := s.AddReviewers(eng, fd, []string{"nobody", "lee", "dave", "alice"}, uDora); err != nil {
		t.Fatal(err)
	}
	if got := load(t, s, fd).F.Meta.Reviewers; !slices.Equal(got, []string{"bob", "dave", "lee"}) {
		t.Fatalf("reviewers %v", got)
	}
	// who is on the list stays, whatever the account may do now
	if err := s.DB().SetDisabled("lee", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetReviewers(eng, fd, []string{"lee", "rita"}, uDora); err != nil {
		t.Fatal(err)
	}
	if got := load(t, s, fd).F.Meta.Reviewers; !slices.Equal(got, []string{"lee", "rita"}) {
		t.Fatalf("reviewers %v", got)
	}
}
