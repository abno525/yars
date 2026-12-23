package store

import (
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// withCoAuthors writes the list into the finding's file, whoever the names are.
func withCoAuthors(t *testing.T, s *Store, fd string, names ...string) {
	t.Helper()
	err := s.mutateContent(eng, fd, alice, func(f *finding.Finding) (string, error) {
		return "by hand", f.SetMeta("co_authors", names)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := load(t, s, fd).F.Meta.CoAuthors; !slices.Equal(got, names) {
		t.Fatalf("co-authors %q, want %q", got, names)
	}
}

// A list of reviewers leaves the co-authors out, and nobody adds one. The own
// sign-off of a director who is a co-author stays while it counts, as the
// author's does, and goes when it does not.
func TestReviewersWithoutCoAuthors(t *testing.T) {
	s, _, fd := ready(t)
	withCoAuthors(t, s, fd, "carol", "dora")
	check := func(reviewers, cleared []string) {
		t.Helper()
		if m := load(t, s, fd).F.Meta; !slices.Equal(m.Reviewers, reviewers) || !slices.Equal(m.ClearedBy, cleared) {
			t.Fatalf("reviewers %v cleared %v, want %v and %v", m.Reviewers, m.ClearedBy, reviewers, cleared)
		}
	}
	if err := s.AddReviewers(eng, fd, []string{"carol"}, uAlice); !denied(err) || err.Error() != "carol wrote this finding" {
		t.Fatalf("a co-author added: %v", err)
	}
	if err := s.SetReviewers(eng, fd, []string{"bob", "carol", "dora"}, uAlice); err != nil {
		t.Fatal(err)
	}
	check([]string{"bob"}, nil)
	// a co-author assigns reviewers, as the author does
	if err := s.SetReviewers(eng, fd, []string{"bob", "rev2"}, uCarol); err != nil {
		t.Fatalf("a co-author's list: %v", err)
	}
	if err := s.SetReviewers(eng, fd, []string{"bob"}, uCarol); err != nil {
		t.Fatalf("a co-author takes one off: %v", err)
	}

	for _, step := range []struct {
		a workflow.Action
		u config.User
	}{{workflow.Submit, uCarol}, {workflow.Clear, uDora}} {
		if err := s.Transition(eng, fd, step.a, "", step.u); err != nil {
			t.Fatalf("%s: %v", step.a, err)
		}
	}
	check([]string{"bob", "dora"}, []string{"dora"})
	if err := s.SetReviewers(eng, fd, []string{"bob", "rev2"}, uBob); err != nil {
		t.Fatalf("a reviewer only adds: %v", err)
	}
	check([]string{"bob", "dora", "rev2"}, []string{"dora"})
	// the text changes: the sign-off is void, and the next list has her no more
	if err := s.UpdateSection(eng, fd, "Impact", "More.", "", alice); err != nil {
		t.Fatal(err)
	}
	check([]string{"bob", "dora", "rev2"}, nil)
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.SetReviewers(eng, fd, []string{"bob"}, uAlice); err != nil {
		t.Fatal(err)
	}
	check([]string{"bob"}, nil)
	if e := rec.last(EventReviewers); !slices.Equal(e.Removed, []string{"rev2"}) || !slices.Equal(e.Reviewers, []string{"bob"}) {
		t.Fatalf("event %+v", e)
	}
}

// Two directors who wrote a finding together do not approve it on each
// other's sign-off.
func TestCoAuthorsDoNotApproveEachOther(t *testing.T) {
	s, _, fd := ready(t)
	dir2 := config.User{Username: "dir2", Role: "director"}
	withCoAuthors(t, s, fd, "dir2", "dora")
	for _, step := range []struct {
		a workflow.Action
		u config.User
	}{{workflow.Submit, uAlice}, {workflow.Clear, uDora}} {
		if err := s.Transition(eng, fd, step.a, "", step.u); err != nil {
			t.Fatalf("%s: %v", step.a, err)
		}
	}
	if err := s.Transition(eng, fd, workflow.Approve, "", dir2); !denied(err) || !strings.Contains(err.Error(), "no author of the finding") {
		t.Fatalf("approved between two authors: %v", err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Approve, "", dir2); err != nil {
		t.Fatal(err)
	}
}
