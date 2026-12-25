package store

import (
	"errors"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// A lead's title and host change with a timeline entry that names what
// changed: the board's stamp moves (every other open board draws it) and
// the lead is new to the others. An edit that changes nothing adds none; a
// form drawn before another edit is stale; a lead that is a finding, and an
// archived engagement, take none. The lead of a finding is found again.
func TestEditNote(t *testing.T) {
	s, _ := withEngagement(t)
	n := boardNote(t, s, "Verbose stack trace", "api.acme.test", "info")
	stamp := func() int64 {
		t.Helper()
		st, err := s.NoteStamp(eng, bDir)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	s0, base := stamp(), NoteBase(n)
	for _, c := range []struct{ title, host, field string }{{"", "h", "title"}, {"two\nlines", "h", "title"}, {"ok", "a\nb", "host"}} {
		if err := s.EditNote(eng, n.Num, base, c.title, c.host, bRev); fieldOf(err) != c.field {
			t.Fatalf("%q/%q: %v", c.title, c.host, err)
		}
	}
	// nothing changed: no entry
	if err := s.EditNote(eng, n.Num, base, " Verbose stack trace ", "api.acme.test", bRev); err != nil || stamp() != s0 {
		t.Fatalf("an unchanged edit: %v, stamp %d (was %d)", err, stamp(), s0)
	}
	if err := s.EditNote(eng, n.Num, base, "Stack trace in errors", "api.acme.test", bRev); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Note(eng, n.Num, bDir)
	if got.Title != "Stack trace in errors" || got.Host != "api.acme.test" || stamp() == s0 {
		t.Fatalf("after the edit: %+v, stamp %d", got, stamp())
	}
	msgs, _, _ := s.NoteMessages(eng, n.Num, 10, bDir)
	if last := msgs[len(msgs)-1]; last.Kind != db.KindEdit || last.Text != "title" || last.User != "bob" {
		t.Fatalf("the entry: %+v", last)
	}
	if c, _ := s.UnseenCount(bPen, eng); c != 1 {
		t.Fatalf("the edit is not new to the lead's writer: %d", c)
	}
	// the form of before that edit
	if err := s.EditNote(eng, n.Num, base, "Mine", "", bPen); !errors.Is(err, ErrBoardStale) {
		t.Fatalf("a stale base: %v", err)
	}
	if err := s.EditNote(eng, n.Num, NoteBase(got), "Stack trace in errors", "", bPen); err != nil {
		t.Fatal(err)
	}
	msgs, _, _ = s.NoteMessages(eng, n.Num, 10, bDir)
	if last := msgs[len(msgs)-1]; last.Text != "host" {
		t.Fatalf("the host's entry: %+v", last)
	}
	// after Make finding the finding names its lead, and the lead takes no edit
	ref, err := s.MakeFinding(eng, n.Num, bPen)
	if err != nil {
		t.Fatal(err)
	}
	if lead, err := s.LeadOf(eng, ref.F.Meta.ID, bDir); err != nil || lead != "L-001" {
		t.Fatalf("the finding's lead: %q %v", lead, err)
	}
	if lead, err := s.LeadOf(eng, "F-999", bDir); err != nil || lead != "" {
		t.Fatalf("a finding without a lead: %q %v", lead, err)
	}
	if lead, _ := s.LeadOf(eng, "pending", bDir); lead != "" {
		t.Fatalf("the claim mark read as a finding: %q", lead)
	}
	if err := s.EditNote(eng, n.Num, "", "After", "", bPen); !errors.Is(err, ErrBoardLocked) {
		t.Fatalf("edit of a finding's lead: %v", err)
	}
	second := boardNote(t, s, "Second", "", "open")
	if err := s.Archive(eng, bDir); err != nil {
		t.Fatal(err)
	}
	if err := s.EditNote(eng, second.Num, "", "After", "", bPen); !errors.Is(err, ErrArchived) {
		t.Fatalf("edit on an archived engagement: %v", err)
	}
}
