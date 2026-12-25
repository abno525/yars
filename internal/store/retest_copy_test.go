package store

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// A retest takes the source's targets and contacts when asked to, each by
// itself; the source keeps its own.
func TestRetestCopies(t *testing.T) {
	s, _ := srcFixture(t)
	if err := s.UpdateTargets(eng, TargetsIn, rowsOf("app.example"), "", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateTargets(eng, TargetsOut, rowsOf("mail.example"), "", uDora); err != nil {
		t.Fatal(err)
	}
	people := []db.Contact{{Name: "Zoe", Email: "zoe@client.example"}}
	if err := s.UpdateContacts(eng, people, ContactList.Hash(nil), uDora); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id   string
		with RetestCopy
	}{{"rt1", RetestCopy{Targets: true}}, {"rt2", RetestCopy{Contacts: true}}, {"rt3", RetestCopy{Targets: true, Contacts: true}}} {
		if err := s.CreateRetestWith(Engagement{ID: c.id, Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", c.with, uDora); err != nil {
			t.Fatal(err)
		}
		sc, err := s.Scope(c.id)
		if err != nil {
			t.Fatal(err)
		}
		in, out := rowsOf("app.example"), rowsOf("mail.example")
		if !c.with.Targets {
			in, out = nil, nil
		}
		if !slices.Equal(sc.Targets, in) || !slices.Equal(sc.OutOfScope, out) {
			t.Errorf("%s: targets %+v", c.id, sc)
		}
		want := people
		if !c.with.Contacts {
			want = nil
		}
		if got, err := s.Contacts(c.id, uDora); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: contacts %+v %v", c.id, got, err)
		}
	}
	// the audit log says that contacts were written, with counts only
	var lines []string
	for _, a := range auditOf(t, s, "eng.contacts") {
		if a.Target != eng {
			lines = append(lines, a.Target+" "+a.Detail)
		}
	}
	slices.Sort(lines)
	if !slices.Equal(lines, []string{"rt2 contacts 0 → 1", "rt3 contacts 0 → 1"}) {
		t.Errorf("audit %q", lines)
	}
	if got := contactsNow(t, s); !slices.Equal(got, people) {
		t.Errorf("the source has %+v", got)
	}
}

// Targets that do not load are not copied blindly, and no half retest stays.
func TestRetestCopiesNoBrokenTargets(t *testing.T) {
	s, dir := srcFixture(t)
	commitScope(t, dir, "targets: marker7q\n")
	err := s.CreateRetestWith(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", RetestCopy{Targets: true}, uDora)
	if !errors.Is(err, ErrScopeFile) || strings.Contains(err.Error(), "marker7q") {
		t.Fatalf("%v", err)
	}
	if _, err := s.Engagement("rt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a retest is there: %v", err)
	}
	// without them it is made
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
}

// A source without targets or contacts gives a retest without them.
func TestRetestCopiesNothing(t *testing.T) {
	s, _ := srcFixture(t)
	if err := s.CreateRetestWith(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", RetestCopy{Targets: true, Contacts: true}, uDora); err != nil {
		t.Fatal(err)
	}
	if sc, err := s.Scope("rt"); err != nil || sc.Targets != nil || sc.OutOfScope != nil {
		t.Errorf("targets %+v %v", sc, err)
	}
	if got := auditOf(t, s, "eng.contacts"); len(got) != 0 {
		t.Errorf("audit %+v", got)
	}
}
