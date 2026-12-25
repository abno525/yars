package store

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// withFinders writes the list into the finding's file, whoever the names are.
func withFinders(t *testing.T, s *Store, fd string, names ...string) {
	t.Helper()
	err := s.mutateContent(eng, fd, alice, func(f *finding.Finding) (string, error) {
		return "by hand", f.SetMeta("found_by", names)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Who wrote a lead found it: the finding made of it by somebody else says so.
// One's own lead, and a lead that a scanner's issue became, credit nobody.
func TestMakeFindingCreditsTheFinder(t *testing.T) {
	s, _ := withEngagement(t)
	boardNote(t, s, "Open bucket", "s3.acme.test", "info") // alice's
	boardNote(t, s, "Old TLS", "api.acme.test", "info")
	for i, c := range []struct {
		by     config.User
		author string
		want   []string
	}{{bRev, "bob", []string{"alice"}}, {bPen, "alice", nil}} {
		ref, err := s.MakeFinding(eng, i+1, c.by)
		if err != nil {
			t.Fatal(err)
		}
		if m := load(t, s, ref.Dir).F.Meta; m.Author != c.author || !slices.Equal(m.FinderNames(), c.want) {
			t.Errorf("made by %s: author %q, found by %q, want %q", c.by.Username, m.Author, m.FoundBy, c.want)
		}
	}
}

// The author and a director credit any enabled account, also one off the team
// and one who reviews the finding.
func TestSetFinders(t *testing.T) {
	s, dir, fd := ready(t)
	accounts(t, s, []config.User{uAlice, uBob, uCarol, uDora, {Username: "eve", Role: "pentester"}, {Username: "left", Role: "pentester"}, {Username: "away", Role: "pentester", Disabled: true}},
		"alice", "bob", "carol", "eve", "away")
	eve := config.User{Username: "eve", Role: "pentester"}
	refused := func(what string, names []string, base string, u config.User, want string) {
		t.Helper()
		before := last(t, dir, "%H")
		if err := s.SetFinders(eng, fd, base, names, u); !denied(err) || err.Error() != want {
			t.Errorf("%s: %v, want %q", what, err, want)
		}
		if last(t, dir, "%H") != before {
			t.Errorf("%s: a commit", what)
		}
	}
	const who = "only the author, a director or a lead can change who found it"
	refused("a colleague credits themselves", []string{"eve"}, "", eve, who)
	refused("a reviewer", []string{"bob"}, "", uBob, who)
	none := FindersHash(load(t, s, fd).F.Meta)
	if err := s.SetFinders(eng, fd, none, []string{" left ", "", "bob"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if got := load(t, s, fd).F.Meta.FoundBy; !slices.Equal(got, []string{"bob", "left"}) {
		t.Fatalf("found by %q", got)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|F-001: found by" {
		t.Errorf("commit %q", got)
	}
	refused("an old page", nil, none, uAlice, "who found it changed since you opened the page; choose again")
	if err := s.SetFinders(eng, fd, none, nil, uAlice); !errors.Is(err, ErrConflict) {
		t.Errorf("an old page is no conflict: %v", err)
	}
	refused("no account", []string{"nobody"}, "", uAlice, "nobody is not an enabled account")
	refused("a disabled account", []string{"away"}, "", uDora, "away is not an enabled account")
	refused("twice", []string{"eve", "eve"}, "", uAlice, "found_by names eve twice")
	refused("no username", []string{"a b"}, "", uAlice, `found_by: "a b" is not a username`)
	refused("nine", strings.Fields("a b c d e f g h i"), "", uAlice, "found_by takes at most 8 names")

	before := last(t, dir, "%H")
	if err := s.SetFinders(eng, fd, "", []string{"left", "bob"}, uDora); err != nil || last(t, dir, "%H") != before {
		t.Errorf("the same people: %v, or a commit", err)
	}
	if err := s.SetFinders(eng, fd, "", nil, uDora); err != nil {
		t.Fatal(err)
	}
	if b := string(rawFile(t, dir, fd)); strings.Contains(b, "found_by") {
		t.Errorf("the key is left:\n%s", b)
	}
	putState(t, s, fd, db.State{Status: "complete", ApprovedHash: load(t, s, fd).Full})
	refused("complete", []string{"eve"}, "", uDora, "who found it can only change in draft or verification (finding is complete)")
}

// A new finding can name who found it, blank or from a template; a refused name
// makes no finding.
func TestCreateFindingFound(t *testing.T) {
	s, dir := withEngagement(t)
	accounts(t, s, []config.User{uAlice, uBob, {Username: "away", Role: "pentester", Disabled: true}}, "alice")
	newTemplate(t, s, "hsts", "HSTS")
	rec := &recorder{}
	s.OnEvent(rec.add)
	for _, slug := range []string{"", "hsts"} {
		ref, err := s.CreateFindingFound(eng, "HSTS", slug, TemplateFill{}, []string{" bob ", ""}, alice)
		if err != nil {
			t.Fatal(err)
		}
		if m := load(t, s, ref.Dir).F.Meta; m.Author != "alice" || !slices.Equal(m.FoundBy, []string{"bob"}) {
			t.Errorf("%q: author %q, found by %q", slug, m.Author, m.FoundBy)
		}
		if e := rec.last(EventCreated); !slices.Equal(e.Credited, []string{"bob"}) {
			t.Errorf("%q: event %+v", slug, e)
		}
	}
	ref, err := s.CreateFindingFound(eng, "Own", "", TemplateFill{}, []string{"alice"}, alice)
	if err != nil || strings.Contains(string(rawFile(t, dir, ref.Dir)), "found_by") {
		t.Errorf("one's own: %v, or the key is there", err)
	}
	before := last(t, dir, "%H")
	for _, n := range []string{"away", "nobody", "a b"} {
		if _, err := s.CreateFindingFound(eng, "No", "", TemplateFill{}, []string{n}, alice); !denied(err) {
			t.Errorf("%s: %v", n, err)
		}
	}
	if last(t, dir, "%H") != before {
		t.Error("a refusal made a commit")
	}
}

// Credit is no right: a finder who is a reviewer signs the finding off.
func TestFinderReviews(t *testing.T) {
	s, _, fd := ready(t)
	withFinders(t, s, fd, "bob")
	for _, step := range []struct {
		a workflow.Action
		u config.User
	}{{workflow.Submit, uAlice}, {workflow.Clear, uBob}, {workflow.Approve, uDora}} {
		if err := s.Transition(eng, fd, step.a, "", step.u); err != nil {
			t.Fatalf("%s: %v", step.a, err)
		}
	}
}

// Handing a finding over gives it another author; the old one found it, and
// stays a co-author only when asked to.
func TestHandOver(t *testing.T) {
	people := []config.User{uAlice, uBob, uCarol, uDora, {Username: "eve", Role: "pentester"}, {Username: "left", Role: "pentester"}, {Username: "away", Role: "pentester", Disabled: true}}
	eve := people[4]
	start := func(t *testing.T) (*Store, string, string) {
		s, dir, fd := ready(t) // alice's, bob reviews it
		accounts(t, s, people, "alice", "bob", "carol", "eve", "away")
		return s, dir, fd
	}
	t.Run("by the author", func(t *testing.T) {
		s, dir, fd := start(t)
		rec := &recorder{}
		s.OnEvent(rec.add)
		if err := s.HandOver(eng, fd, "eve", "", false, uAlice); err != nil {
			t.Fatal(err)
		}
		m := load(t, s, fd).F.Meta
		if m.Author != "eve" || !slices.Equal(m.FoundBy, []string{"alice"}) || len(m.CoAuthors) != 0 || !slices.Equal(m.Reviewers, []string{"bob"}) {
			t.Errorf("author %q, found by %q, co-authors %q, reviewers %q", m.Author, m.FoundBy, m.CoAuthors, m.Reviewers)
		}
		if got := last(t, dir, "%an|%s"); got != "alice|F-001: handed over to eve" {
			t.Errorf("commit %q", got)
		}
		if e := rec.last(EventHandOver); e.Assignee != "eve" || e.Author != "eve" || !slices.Equal(e.Finders, []string{"alice"}) {
			t.Errorf("event %+v", e)
		}
		if err := s.HandOver(eng, fd, "carol", "", false, uAlice); !denied(err) {
			t.Errorf("handed over again by who gave it away: %v", err)
		}
	})
	t.Run("the old author stays, the new one was a co-author and a finder", func(t *testing.T) {
		s, _, fd := start(t)
		withCoAuthors(t, s, fd, "eve", "carol")
		withFinders(t, s, fd, "eve", "left")
		if err := s.HandOver(eng, fd, "eve", "alice", true, uDora); err != nil {
			t.Fatal(err)
		}
		m := load(t, s, fd).F.Meta
		if m.Author != "eve" || !slices.Equal(m.CoAuthors, []string{"carol", "alice"}) || !slices.Equal(m.FoundBy, []string{"eve", "left", "alice"}) {
			t.Errorf("author %q, co-authors %q, found by %q", m.Author, m.CoAuthors, m.FoundBy)
		}
	})
	t.Run("a sign-off is void", func(t *testing.T) {
		s, _, fd := start(t)
		for _, step := range []struct {
			a workflow.Action
			u config.User
		}{{workflow.Submit, uAlice}, {workflow.Clear, uBob}} {
			if err := s.Transition(eng, fd, step.a, "", step.u); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.HandOver(eng, fd, "eve", "", false, uAlice); err != nil {
			t.Fatal(err)
		}
		if m := load(t, s, fd).F.Meta; m.Status != "verification" || len(m.ClearedBy) != 0 {
			t.Errorf("%s, signed off by %q", m.Status, m.ClearedBy)
		}
	})
	t.Run("refused", func(t *testing.T) {
		s, dir, fd := start(t)
		withCoAuthors(t, s, fd, "carol")
		before := last(t, dir, "%H")
		for _, c := range []struct {
			what, to, from string
			u              config.User
			want           string
		}{
			{"a colleague", "eve", "", eve, "only the author, a director or a lead can hand the finding over"},
			{"a co-author", "eve", "", uCarol, "only the author, a director or a lead can hand the finding over"},
			{"to nobody", "", "", uAlice, "choose who writes the finding"},
			{"to the author", "alice", "", uAlice, "alice is the author already"},
			{"off the team", "left", "", uAlice, "left is not an enabled account on this engagement's team"},
			{"disabled", "away", "", uAlice, "away is not an enabled account on this engagement's team"},
			{"to a reviewer", "bob", "", uAlice, "bob reviews this finding; remove them as a reviewer first"},
			{"an old page", "eve", "carol", uDora, "the author changed since you opened the page; choose again"},
		} {
			if err := s.HandOver(eng, fd, c.to, c.from, false, c.u); !denied(err) || err.Error() != c.want {
				t.Errorf("%s: %v, want %q", c.what, err, c.want)
			}
		}
		if last(t, dir, "%H") != before {
			t.Error("a refusal made a commit")
		}
		putState(t, s, fd, db.State{Status: "complete", ApprovedHash: load(t, s, fd).Full})
		if err := s.HandOver(eng, fd, "eve", "", false, uDora); !denied(err) || err.Error() != "a finding can only be handed over in draft or verification (finding is complete)" {
			t.Errorf("complete: %v", err)
		}
	})
}

// A lead made a finding for somebody else: they are its author, and whoever
// wrote the lead found it, also when they pressed the button.
func TestMakeFindingFor(t *testing.T) {
	s, _ := withEngagement(t)
	accounts(t, s, []config.User{uAlice, uBob, uDora, {Username: "eve", Role: "pentester"}, {Username: "left", Role: "pentester"}}, "alice", "bob", "eve")
	boardNote(t, s, "Open bucket", "s3.acme.test", "info") // alice's
	if _, err := s.MakeFindingFor(eng, 1, "left", bPen); fieldOf(err) != "writer" {
		t.Fatalf("a writer off the team: %v", err)
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	ref, err := s.MakeFindingFor(eng, 1, "eve", bPen)
	if err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, ref.Dir).F.Meta; m.Author != "eve" || !slices.Equal(m.FoundBy, []string{"alice"}) {
		t.Errorf("author %q, found by %q", m.Author, m.FoundBy)
	}
	if e := rec.last(EventHandOver); e.Assignee != "eve" || e.Actor != "alice" {
		t.Errorf("event %+v", e)
	}
}

// A merge keeps who found either finding. A finding without a list was found by
// its author; two of them need none, as the authors say it.
func TestMergeFinders(t *testing.T) {
	for _, c := range []struct {
		name         string
		target, from []string // alice's and carol's
		want         []string
	}{
		{"both have a list", []string{"eve"}, []string{"left", "alice", "eve"}, []string{"eve", "left", "alice"}},
		{"the merged one has", nil, []string{"left"}, []string{"alice", "left"}},
		{"the target has", []string{"eve"}, nil, []string{"eve", "carol"}},
		{"none has", nil, nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _, fd := ready(t)
			src, err := s.CreateFinding(eng, "Second", uCarol.GitAuthor())
			if err != nil {
				t.Fatal(err)
			}
			if c.target != nil {
				withFinders(t, s, fd, c.target...)
			}
			if c.from != nil {
				withFinders(t, s, src.Dir, c.from...)
			}
			if err := s.Merge(eng, src.Dir, fd, uDora); err != nil {
				t.Fatal(err)
			}
			if got := load(t, s, fd).F.Meta.FoundBy; !slices.Equal(got, c.want) {
				t.Errorf("found by %q, want %q", got, c.want)
			}
		})
	}
}

// The testers line names a finder whatever their role is, as the credit is
// theirs; a name no account has or had is left out, as a co-author's.
func TestTestersFinders(t *testing.T) {
	s, _ := withEngagement(t)
	accounts(t, s, []config.User{uAlice, uBob, uDora, {Username: "eve", Role: "pentester"}}, "alice", "dora")
	for typ, want := range map[string]string{"pentest": "alice, bob, eve", "retest": "alice, bob, eve"} {
		got, err := s.Testers(Engagement{ID: eng, Type: typ}, []string{"alice"}, []string{"bob", "eve", "the scanner", "alice"})
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", typ, got, err, want)
		}
	}
	if got, err := s.Testers(Engagement{ID: eng, Type: "pentest", Testers: "Carol"}, nil, []string{"bob"}); err != nil || got != "Carol" {
		t.Errorf("a typed line: %q %v", got, err)
	}
}

// The state file of an archived engagement names them, usernames only.
func TestStateFileFinders(t *testing.T) {
	s, _, fd := newFinding(t)
	withFinders(t, s, fd, "eve", "the team")
	wantEntry(t, stateEntries(t, s, eng, 1)[0], map[string]any{"id": "F-001", "title": "SQL injection", "status": "draft", "author": "alice",
		"found_by": []any{"eve"}})
}

// The update says who is credited now and was not before, for their notice.
func TestFindersEvent(t *testing.T) {
	s, _, fd := ready(t)
	accounts(t, s, []config.User{uAlice, uBob, uDora, {Username: "eve", Role: "pentester"}}, "alice", "eve")
	withFinders(t, s, fd, "eve")
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.SetFinders(eng, fd, "", []string{"eve", "bob"}, uAlice); err != nil {
		t.Fatal(err)
	}
	e := rec.last(EventUpdated)
	if !slices.Equal(e.Changed, []string{"Found by"}) || !slices.Equal(e.Credited, []string{"bob"}) || !slices.Equal(e.Finders, []string{"bob", "eve"}) {
		t.Errorf("event %+v", e)
	}
}
