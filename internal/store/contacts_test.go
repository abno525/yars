package store

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// contactsNow are the test engagement's contacts as stored.
func contactsNow(t *testing.T, s *Store) []db.Contact {
	t.Helper()
	cs, err := s.db.Contacts(eng)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// auditOf are the audit lines of action, newest first.
func auditOf(t *testing.T, s *Store, action string) (out []db.AuditEntry) {
	t.Helper()
	l, err := s.db.AuditLog(1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range l {
		if a.Action == action {
			a.ID, a.TS = 0, ""
			out = append(out, a)
		}
	}
	return out
}

func TestCleanContacts(t *testing.T) {
	long := strings.Repeat("ä", 200)
	got, err := ContactList.Clean([]db.Contact{{Name: " Zoe\u202e ", Role: "\tCISO", Email: "not an address", Phone: "ask first", Hours: "9\u200e to 17 "}, {}, {Name: " ", Hours: "\u200e"},
		{Name: long, Role: long, Email: long, Phone: long, Hours: long}, {Name: "a\tb"}, {Name: "a\tb"}})
	want := []db.Contact{{Name: "Zoe", Role: "CISO", Email: "not an address", Phone: "ask first", Hours: "9 to 17"},
		{Name: long, Role: long, Email: long, Phone: long, Hours: long}, {Name: "a\tb"}, {Name: "a\tb"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%q %v", got, err)
	}
	const oneLine = "row 2: one line, at most 200 characters"
	for what, tc := range map[string]struct {
		row  db.Contact
		want string
	}{
		"no name":                {db.Contact{Phone: "+1 555 0100"}, "row 2: a name is required"},
		"a line break":           {db.Contact{Name: "a\nb"}, oneLine},
		"a control character":    {db.Contact{Name: "a", Role: "b\x07c"}, oneLine},
		"a line separator":       {db.Contact{Name: "a", Email: "b\u2028c"}, oneLine},
		"a paragraph separator":  {db.Contact{Name: "a", Phone: "b\u2029c"}, oneLine},
		"a field of 201 signs":   {db.Contact{Name: "a", Hours: long + "ä"}, oneLine},
		"a control and no other": {db.Contact{Name: "\x07"}, oneLine},
	} {
		if got, err := ContactList.Clean([]db.Contact{{Name: "a"}, tc.row}); got != nil || !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), ": "+tc.want) {
			t.Errorf("%s: %q %v", what, got, err)
		}
	}
	many := make([]db.Contact, ContactList.Max)
	for i := range many {
		many[i].Name = "c" + strconv.Itoa(i)
	}
	if got, err := ContactList.Clean(append(many, db.Contact{})); err != nil || len(got) != ContactList.Max {
		t.Errorf("%d rows: %d %v", ContactList.Max, len(got), err)
	}
	if _, err := ContactList.Clean(append(many, db.Contact{Name: "x"})); err == nil || !strings.HasSuffix(err.Error(), ": at most 50 rows") {
		t.Errorf("a row more: %v", err)
	}
}

// Text that moves from one field or row to the next is another list.
func TestContactsHash(t *testing.T) {
	seen := map[string]int{}
	for i, rows := range [][]db.Contact{nil, {{Name: "a"}}, {{Role: "a"}}, {{Email: "a"}}, {{Phone: "a"}}, {{Hours: "a"}}, {{Name: "a"}, {Name: "b"}}, {{Name: "b"}, {Name: "a"}}, {{Name: "ab"}}, {{Name: "a", Role: "b"}}} {
		h := ContactList.Hash(rows)
		if j, twice := seen[h]; twice || h == "" {
			t.Errorf("list %d has the hash of list %d: %q", i, j, h)
		}
		seen[h] = i
	}
}

func TestUpdateContacts(t *testing.T) {
	s, dir := withTeam(t)
	none := ContactList.Hash(nil)
	commits := commitCount(t, dir)
	zoe, adam := db.Contact{Name: "Zoe Marker7q", Role: "CISO", Email: "zoe@marker7q.example", Phone: "+1 555 0100", Hours: "9 to 17"}, db.Contact{Name: "Adam"}
	if err := s.UpdateContacts(eng, []db.Contact{{}}, none, uAlice); err != nil || len(auditOf(t, s, "eng.contacts")) != 0 {
		t.Fatalf("an empty list over none: %v", err)
	}
	if err := s.UpdateContacts(eng, []db.Contact{{}, {Name: " Zoe Marker7q ", Role: zoe.Role, Email: zoe.Email, Phone: zoe.Phone, Hours: zoe.Hours}, adam}, none, uAlice); err != nil {
		t.Fatal(err)
	}
	two := []db.Contact{zoe, adam}
	if got, err := s.Contacts(eng, uBob); err != nil || !slices.Equal(got, two) {
		t.Fatalf("stored %+v %v", got, err)
	}
	// who, where and how many, never whom
	line := func(actor, detail string) db.AuditEntry {
		return db.AuditEntry{Actor: actor, Action: "eng.contacts", Target: eng, Detail: detail}
	}
	if got := auditOf(t, s, "eng.contacts"); !slices.Equal(got, []db.AuditEntry{line("alice", "contacts 0 → 2")}) {
		t.Fatalf("audit %+v", got)
	}
	seq, err := s.db.Seq()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateContacts(eng, two, ContactList.Hash(two), uBob); err != nil {
		t.Fatalf("the same rows again: %v", err)
	}
	for what, tc := range map[string]struct {
		eng, base string
		rows      []db.Contact
		want      error
	}{
		"stale":           {eng, none, []db.Contact{adam}, ErrConflict},
		"no base":         {eng, "", []db.Contact{adam}, ErrConflict},
		"stale, the same": {eng, none, two, ErrConflict},
		"a bad row":       {eng, ContactList.Hash(two), []db.Contact{{Role: "CISO"}}, ErrInvalidValue},
		"no engagement":   {"nope", none, []db.Contact{adam}, ErrNotFound},
	} {
		if err := s.UpdateContacts(tc.eng, tc.rows, tc.base, uDora); !errors.Is(err, tc.want) || strings.Contains(strings.ToLower(err.Error()), "marker7q") {
			t.Errorf("%s: %v", what, err)
		}
	}
	if now, _ := s.db.Seq(); now != seq || !slices.Equal(contactsNow(t, s), two) || len(auditOf(t, s, "eng.contacts")) != 1 {
		t.Fatalf("a save that changes nothing or is refused wrote: %+v", contactsNow(t, s))
	}
	if err := s.UpdateContacts(eng, nil, ContactList.Hash(two), uBob); err != nil || contactsNow(t, s) != nil {
		t.Fatalf("emptied: %+v %v", contactsNow(t, s), err)
	}
	if got := auditOf(t, s, "eng.contacts"); len(got) != 2 || got[0] != line("bob", "contacts 2 → 0") {
		t.Fatalf("audit %+v", got)
	}
	if n := commitCount(t, dir); n != commits {
		t.Fatalf("%d commits", n-commits)
	}
	if _, err := s.Contacts("nope", uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("no engagement: %v", err)
	}
}

// The rows and their line in the audit log are one write.
func TestUpdateContactsAuditFails(t *testing.T) {
	s, _ := withTeam(t)
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateContacts(eng, []db.Contact{{Name: "Zoe"}}, ContactList.Hash(nil), uAlice); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatal(err)
	}
	if got := contactsNow(t, s); got != nil {
		t.Fatalf("stored without its line: %+v", got)
	}
}

func TestContactsArchived(t *testing.T) {
	s, _ := withTeam(t)
	rows := []db.Contact{{Name: "Zoe"}}
	if err := s.UpdateContacts(eng, rows, ContactList.Hash(nil), uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	for _, u := range []config.User{uAlice, uDora} {
		if err := s.UpdateContacts(eng, nil, ContactList.Hash(rows), u); !errors.Is(err, ErrArchived) {
			t.Errorf("%s: %v", u.Username, err)
		}
		if got, err := s.Contacts(eng, u); err != nil || !slices.Equal(got, rows) {
			t.Errorf("%s reads %+v %v", u.Username, got, err)
		}
	}
}

func TestContactsTeamOnly(t *testing.T) {
	s, _ := withEngagement(t) // nobody is on the team
	base, rows := ContactList.Hash(nil), []db.Contact{{Name: "Zoe"}}
	if err := s.UpdateContacts(eng, rows, base, uAlice); !errors.Is(err, ErrNotFound) {
		t.Errorf("off the team, a save: %v", err)
	}
	if got, err := s.Contacts(eng, uAlice); got != nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("off the team: %+v %v", got, err)
	}
	admin := config.User{Username: "root", Role: "pentester", IsAdmin: true}
	for _, u := range []config.User{uDora, admin} {
		if err := s.UpdateContacts(eng, rows, base, u); err != nil {
			t.Errorf("%s: %v", u.Username, err)
		}
		if got, err := s.Contacts(eng, u); err != nil || !slices.Equal(got, rows) {
			t.Errorf("%s reads %+v %v", u.Username, got, err)
		}
		base, rows = ContactList.Hash(rows), append(slices.Clone(rows), db.Contact{Name: "Adam"})
	}
}

// Who is taken off the team with the editor open saves nothing.
func TestContactsRemovedMeanwhile(t *testing.T) {
	s, _ := withTeam(t)
	if _, err := s.Contacts(eng, uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMember(eng, "alice", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateContacts(eng, []db.Contact{{Name: "Zoe"}}, ContactList.Hash(nil), uAlice); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if got := contactsNow(t, s); got != nil {
		t.Fatalf("stored %+v", got)
	}
}

func TestContactsSimple(t *testing.T) {
	s, _, _ := simpleDraft(t)
	rows := []db.Contact{{Name: "Zoe"}}
	if err := s.UpdateContacts(eng, rows, ContactList.Hash(nil), sBen); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Contacts(eng, sBen); err != nil || !slices.Equal(got, rows) {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestRetestTakesNoContacts(t *testing.T) {
	s, _ := srcFixture(t)
	rows := []db.Contact{{Name: "Zoe"}}
	if err := s.UpdateContacts(eng, rows, ContactList.Hash(nil), uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Contacts("rt", uDora); err != nil || got != nil {
		t.Fatalf("the retest has %+v %v", got, err)
	}
	if got := contactsNow(t, s); !slices.Equal(got, rows) {
		t.Fatalf("the source has %+v", got)
	}
}

func TestContactsWithoutDatabase(t *testing.T) {
	s, _ := withEngagement(t)
	clone := New(s.repo, s.Config(), nil)
	if _, err := clone.Contacts(eng, uDora); !errors.Is(err, ErrNoDB) {
		t.Errorf("read: %v", err)
	}
	if err := clone.UpdateContacts(eng, nil, ContactList.Hash(nil), uDora); !errors.Is(err, ErrNoDB) {
		t.Errorf("save: %v", err)
	}
}
