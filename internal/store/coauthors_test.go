package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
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

// A list of reviewers with a co-author is refused, and nobody adds one. The own
// sign-off of a director who is a co-author stays while it counts, as the
// author's does, and goes when it does not.
func TestReviewersWithoutCoAuthors(t *testing.T) {
	s, _, fd := ready(t)
	canReview(t, s, eng, "rev2")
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
	if err := s.SetReviewers(eng, fd, []string{"bob", "carol", "dora"}, uAlice); !denied(err) || err.Error() != "carol wrote this finding" {
		t.Fatalf("a list with co-authors: %v", err)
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

// The author and a director choose the co-authors, by the names of enabled
// accounts on the team that do not review the finding.
func TestSetCoAuthors(t *testing.T) {
	s, dir, fd := ready(t)
	accounts(t, s, []config.User{uAlice, uBob, uCarol, uDora, {Username: "eve", Role: "pentester"}, {Username: "pen2", Role: "pentester"}, {Username: "left", Role: "pentester"}, {Username: "away", Role: "pentester", Disabled: true}},
		"alice", "bob", "carol", "eve", "pen2", "away")
	eve := config.User{Username: "eve", Role: "pentester"}
	const team = " is not an enabled account on this engagement's team"
	refused := func(what string, names []string, base string, u config.User, want string) {
		t.Helper()
		before := last(t, dir, "%H")
		if err := s.SetCoAuthors(eng, fd, base, names, u); !denied(err) || err.Error() != want {
			t.Errorf("%s: %v, want %q", what, err, want)
		}
		if last(t, dir, "%H") != before {
			t.Errorf("%s: a commit", what)
		}
	}
	set := func(what string, names []string, u config.User, want ...string) {
		t.Helper()
		if err := s.SetCoAuthors(eng, fd, CoAuthorsHash(load(t, s, fd).F.Meta), names, u); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := load(t, s, fd).F.Meta.CoAuthors; !slices.Equal(got, want) {
			t.Fatalf("%s: %q, want %q", what, got, want)
		}
	}
	const who = "only the author, a director or a lead can change the co-authors"
	for _, u := range []config.User{eve, uBob, uCarol} {
		refused(u.Username, []string{"eve"}, "", u, who)
	}
	none := CoAuthorsHash(load(t, s, fd).F.Meta)
	set("the author", []string{" pen2 ", "", "eve"}, uAlice, "eve", "pen2")
	if got := last(t, dir, "%an|%s"); got != "alice|F-001: co-authors" {
		t.Errorf("commit %q", got)
	}
	refused("an old page", []string{"eve"}, none, uAlice, "the co-authors changed since you opened the page; choose again")
	if err := s.SetCoAuthors(eng, fd, none, nil, uAlice); !errors.Is(err, ErrConflict) {
		t.Errorf("an old page is no conflict: %v", err)
	}
	refused("an old page, of a co-author", []string{"eve"}, none, eve, who)
	refused("a co-author adds one", []string{"carol", "eve", "pen2"}, "", eve, who)
	refused("a co-author leaves", []string{"pen2"}, "", eve, who)

	refused("no account", []string{"eve", "nobody"}, "", uAlice, "nobody"+team)
	refused("not on the team", []string{"left"}, "", uAlice, "left"+team)
	refused("a disabled account", []string{"away"}, "", uDora, "away"+team)
	refused("a reviewer", []string{"bob", "eve"}, "", uAlice, "bob reviews this finding; remove them as a reviewer first")
	refused("the author", []string{"alice"}, "", uAlice, "co_authors names the author")
	refused("twice", []string{"eve", "eve", "carol"}, "", uAlice, "co_authors names eve twice")
	refused("no username", []string{"a b"}, "", uAlice, `co_authors: "a b" is not a username`)
	refused("nine", strings.Fields("a b c d e f g h i"), "", uAlice, "co_authors takes at most 8 names")

	// the same people: no commit, and the file keeps its order
	before := last(t, dir, "%H")
	set("the same list", []string{"pen2", "eve"}, uDora, "eve", "pen2")
	if last(t, dir, "%H") != before {
		t.Error("a commit for the same people")
	}
	// one who left the team stays while others change; so does one on both lists
	if err := s.db.RemoveMember(eng, "pen2"); err != nil {
		t.Fatal(err)
	}
	set("a director", []string{"pen2", "carol", "dora"}, uDora, "carol", "dora", "pen2")
	st, err := s.db.State(eng, "F-001")
	if err != nil {
		t.Fatal(err)
	}
	st.Reviewers = append(st.Reviewers, db.Reviewer{Name: "carol"})
	putState(t, s, fd, st)
	set("one is a reviewer too", []string{"carol", "eve"}, uAlice, "carol", "eve")
	set("nobody", nil, uAlice)
	if b := string(rawFile(t, dir, fd)); strings.Contains(b, "co_authors") {
		t.Errorf("the key is left:\n%s", b)
	}

	for _, status := range []string{"complete", "reported", "withdrawn"} {
		putState(t, s, fd, db.State{Status: status, ApprovedHash: load(t, s, fd).Full})
		for _, u := range []config.User{uAlice, uDora} {
			refused(status, []string{"eve"}, "", u, "co-authors can only change in draft or verification (finding is "+status+")")
		}
	}
}

// yars mcp on a clone has no accounts, no team and no reviewers: the names are
// written, and the push is asked.
func TestSetCoAuthorsClone(t *testing.T) {
	s, _, fd := newFinding(t)
	clone := New(s.repo, s.Config(), nil)
	if err := clone.SetCoAuthors(eng, fd, "", []string{"eve"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if err := clone.SetCoAuthors(eng, fd, "", []string{"a b"}, uAlice); !denied(err) {
		t.Errorf("no username: %v", err)
	}
	if got := load(t, s, fd).F.Meta.CoAuthors; !slices.Equal(got, []string{"eve"}) {
		t.Errorf("co-authors %q", got)
	}
}

// Another list is another content: the sign-offs given for the old one are
// void, and the event names who gave them. The same people are no change.
func TestCoAuthorsVoidSignOffs(t *testing.T) {
	s, _, fd := ready(t)
	accounts(t, s, []config.User{uDora, {Username: "eve", Role: "pentester"}, {Username: "pen2", Role: "pentester"}}, "eve", "pen2")
	withCoAuthors(t, s, fd, "pen2", "eve")
	s.Transition(eng, fd, workflow.Submit, "", uAlice)
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.SetCoAuthors(eng, fd, "", []string{"eve", "pen2"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, fd).F.Meta; !slices.Equal(m.ClearedBy, []string{"bob"}) || len(rec.kinds()) != 0 {
		t.Fatalf("the same people: cleared %v, events %v", m.ClearedBy, rec.kinds())
	}
	if err := s.SetCoAuthors(eng, fd, "", []string{"eve"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, fd).F.Meta; len(m.ClearedBy) != 0 || m.Status != "verification" {
		t.Fatalf("the sign-off counts: %+v", m)
	}
	e := rec.last(EventUpdated)
	if !slices.Equal(e.Voided, []string{"bob"}) || !slices.Equal(e.Changed, []string{"Co-authors"}) || !slices.Equal(e.CoAuthors, []string{"eve"}) {
		t.Fatalf("event %+v", e)
	}
}

// A co_authors key of 1.0 that is no list of names survives an edit of
// something else, also when the front matter is written anew (the title of
// this file has a blank that the read takes off).
func TestCoAuthorsOfAnotherShapeStay(t *testing.T) {
	s, dir, fd := newFinding(t)
	b := bytes.Replace(rawFile(t, dir, fd), []byte("title: SQL injection\n"), []byte("title: \"SQL injection \"\nco_authors: {lead: bob, helper: eve}\n"), 1)
	ed := filepath.Join(dir, "engagements", eng)
	if err := os.WriteFile(filepath.Join(ed, "findings", fd, "finding.md"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, ed, "commit", "-qam", "by hand")
	s.Invalidate(eng)
	if err := s.UpdateSection(eng, fd, "Impact", "More.", "", alice); err != nil {
		t.Fatal(err)
	}
	if got := string(rawFile(t, dir, fd)); !strings.Contains(got, "co_authors:\n    helper: eve\n    lead: bob\n") || !strings.Contains(got, "More.") {
		t.Errorf("after an edit of Impact:\n%s", got)
	}
}

// Who wrote the merged finding wrote a part of the target from then on.
func TestMergeCoAuthors(t *testing.T) {
	merge := func(t *testing.T, s *Store, dst string, co ...string) {
		t.Helper()
		src, err := s.CreateFinding(eng, "Second", uCarol.GitAuthor())
		if err != nil {
			t.Fatal(err)
		}
		withCoAuthors(t, s, src.Dir, co...)
		if err := s.Merge(eng, src.Dir, dst, uDora); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("added", func(t *testing.T) {
		s, dir, fd := ready(t) // bob reviews it
		withCoAuthors(t, s, fd, "pen2")
		merge(t, s, fd, "eve", "bob", "alice", "pen2")
		if got := load(t, s, fd).F.Meta.CoAuthors; !slices.Equal(got, []string{"pen2", "carol", "eve"}) {
			t.Errorf("co-authors %q", got)
		}
		if got := last(t, dir, "%s"); got != "F-001: merge F-002" {
			t.Errorf("commit %q", got)
		}
	})
	t.Run("at most eight", func(t *testing.T) {
		s, _, fd := ready(t)
		withCoAuthors(t, s, fd, strings.Fields("a b c d e f g")...)
		merge(t, s, fd, "eve")
		if got := load(t, s, fd).F.Meta.CoAuthors; !slices.Equal(got, strings.Fields("a b c d e f g carol")) {
			t.Errorf("co-authors %q", got)
		}
	})
	t.Run("a list of another form stays", func(t *testing.T) {
		s, _, fd := ready(t)
		withCoAuthors(t, s, fd, "the team")
		merge(t, s, fd, "eve")
		if got := load(t, s, fd).F.Meta.CoAuthors; !slices.Equal(got, []string{"the team"}) {
			t.Errorf("co-authors %q", got)
		}
	})
	t.Run("a complete target", func(t *testing.T) {
		s, fd := completed(t)
		merge(t, s, fd, "eve")
		if m := load(t, s, fd).F.Meta; m.Status != "complete" || !slices.Equal(m.CoAuthors, []string{"carol", "eve"}) {
			t.Errorf("after the merge %s, %q", m.Status, m.CoAuthors)
		}
	})
}

// Co-authors and finders are each finding's own: one made from a template that a
// push gave the keys has none.
func TestTemplateTakesNoCoAuthors(t *testing.T) {
	raw := []byte("---\ntitle: HSTS\nco_authors: [eve]\nfound_by: [eve]\nseverity: low\n---\n\n## Description\n\nText.\n")
	f, err := FromTemplate(raw, "hsts", "", "F-001", "HSTS", "alice", Engagement{}, TemplateFill{})
	if err != nil {
		t.Fatal(err)
	}
	if m := f.Meta; len(m.CoAuthors) != 0 || m.Author != "alice" || strings.Contains(string(f.Bytes()), "co_authors") || strings.Contains(string(f.Bytes()), "found_by") {
		t.Errorf("co-authors:\n%s", f.Bytes())
	}
}

// The copies of a retest keep who found them. With a retester as the author the
// first author is named as the finder, when nobody else is.
func TestRetestFinders(t *testing.T) {
	for i, c := range []struct {
		had      []string
		retester string
		want     []string
	}{{nil, "", nil}, {nil, "carol", []string{"alice"}}, {[]string{"eve"}, "", []string{"eve"}}, {[]string{"eve"}, "carol", []string{"eve"}}, {nil, "alice", nil}} {
		s, fd := completed(t)
		accounts(t, s, []config.User{uAlice, uCarol})
		if c.had != nil {
			withFinders(t, s, fd, c.had...)
		}
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{fd}, c.retester, uDora); err != nil {
			t.Fatal(i, err)
		}
		if ref, err := s.Finding("rt", fd); err != nil || !slices.Equal(ref.F.Meta.FinderNames(), c.want) {
			t.Errorf("found by %q, retester %q: %q %v, want %q", c.had, c.retester, ref.F.Meta.FoundBy, err, c.want)
		}
	}
}

// The copies of a retest keep who wrote them, unless a retester is named: then
// that one is their only author.
func TestRetestCoAuthors(t *testing.T) {
	s, fd := completed(t)
	accounts(t, s, []config.User{uCarol})
	withCoAuthors(t, s, fd, "eve")
	for i, c := range []struct {
		retester, author string
		co               []string
	}{{"", "alice", []string{"eve"}}, {"carol", "carol", nil}} {
		rt := []string{"rt1", "rt2"}[i]
		if err := s.CreateRetest(Engagement{ID: rt, Name: "RT"}, eng, []string{fd}, c.retester, uDora); err != nil {
			t.Fatal(err)
		}
		ref, err := s.Finding(rt, fd)
		if err != nil || ref.F.Meta.Author != c.author || !slices.Equal(ref.F.Meta.CoAuthors, c.co) {
			t.Errorf("retester %q: %q with %q, %v", c.retester, ref.F.Meta.Author, ref.F.Meta.CoAuthors, err)
		}
	}
}

func TestChangedPartsCoAuthors(t *testing.T) {
	none, two, turned := refsFile(t, ""), refsFile(t, "co_authors: [bob, eve]\n"), refsFile(t, "co_authors: [eve, bob]\n")
	for _, c := range []struct {
		name     string
		old, cur *finding.Finding
		want     []string
	}{
		{"added", none, two, []string{"Co-authors"}},
		{"taken off", two, none, []string{"Co-authors"}},
		{"another order", two, turned, nil},
		{"after the assets", none, refsFile(t, "co_authors: [bob]\nassets:\n    - host: a.example\nreferences: [CWE-89]\n"), []string{"Assets", "Co-authors", "Classification"}},
	} {
		if got := changedParts(c.old, c.cur); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The state file of an archived engagement names them, usernames only.
func TestStateFileCoAuthors(t *testing.T) {
	s, _, fd := newFinding(t)
	withCoAuthors(t, s, fd, "eve", "the team", "bob")
	wantEntry(t, stateEntries(t, s, eng, 1)[0], map[string]any{"id": "F-001", "title": "SQL injection", "status": "draft", "author": "alice",
		"co_authors": []any{"eve", "bob"}})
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
