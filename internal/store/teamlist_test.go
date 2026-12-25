package store

import (
	"errors"
	"fmt"
	"slices"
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

// testAccountsNow are the test engagement's test accounts as stored.
func testAccountsNow(t *testing.T, s *Store) []db.TestAccount {
	t.Helper()
	as, err := s.db.TestAccounts(eng)
	if err != nil {
		t.Fatal(err)
	}
	return as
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

// listCase is one of the lists a team keeps: how it is read and saved, and what
// it says. Its fields are written out, not made with TeamList.Row, so that a
// field a list leaves out is noticed.
type listCase[T comparable] struct {
	list         TeamList[T]
	read         func(*Store, string, config.User) ([]T, error)
	save         func(*Store, string, []T, string, config.User) error
	stored       func(*testing.T, *Store) []T
	typed, clean T   // a row with every field, as typed and as stored; "marker7q" is in each
	short, other T   // with the required field alone
	single       []T // each field alone, holding "a"
	action, name string
	need, most   string // the refusals of a row without its first field and of a row too many
	untouched    func(*testing.T, *Store) bool
}

func TestContactList(t *testing.T) {
	testList(t, listCase[db.Contact]{
		list: ContactList, read: (*Store).Contacts, save: (*Store).UpdateContacts, stored: contactsNow,
		typed:  db.Contact{Name: " Zoe marker7q\u202e ", Role: "\tCISO marker7q", Email: "not an address marker7q", Phone: "ask marker7q", Hours: "9\u200e to 17 marker7q "},
		clean:  db.Contact{Name: "Zoe marker7q", Role: "CISO marker7q", Email: "not an address marker7q", Phone: "ask marker7q", Hours: "9 to 17 marker7q"},
		short:  db.Contact{Name: "Adam"},
		other:  db.Contact{Name: "Eve"},
		single: []db.Contact{{Name: "a"}, {Role: "a"}, {Email: "a"}, {Phone: "a"}, {Hours: "a"}},
		action: "eng.contacts", name: "contacts", need: "a name is required", most: "at most 50 rows",
		untouched: func(t *testing.T, s *Store) bool { return testAccountsNow(t, s) == nil },
	})
}

func TestTestAccountList(t *testing.T) {
	testList(t, listCase[db.TestAccount]{
		list: TestAccountList, read: (*Store).TestAccounts, save: (*Store).UpdateTestAccounts, stored: testAccountsNow,
		typed:  db.TestAccount{Account: " test-admin marker7q\u202e ", Role: "\tadmin marker7q", Kept: "marker7q\u200e / admin "},
		clean:  db.TestAccount{Account: "test-admin marker7q", Role: "admin marker7q", Kept: "marker7q / admin"},
		short:  db.TestAccount{Account: "test-user"},
		other:  db.TestAccount{Account: "test-guest"},
		single: []db.TestAccount{{Account: "a"}, {Role: "a"}, {Kept: "a"}},
		action: "eng.accounts", name: "test accounts", need: "an account is required", most: "at most 100 rows",
		untouched: func(t *testing.T, s *Store) bool { return contactsNow(t, s) == nil },
	})
}

func testList[T comparable](t *testing.T, c listCase[T]) {
	for name, test := range map[string]func(*testing.T, listCase[T]){
		"clean": listClean[T], "hash": listHash[T], "update": listUpdate[T], "audit fails": listAuditFails[T], "archived": listArchived[T],
		"team only": listTeamOnly[T], "removed meanwhile": listRemovedMeanwhile[T], "simple": listSimple[T], "retest": listRetest[T],
		"without a database": listWithoutDatabase[T],
	} {
		t.Run(name, func(t *testing.T) { test(t, c) })
	}
}

func listClean[T comparable](t *testing.T, c listCase[T]) {
	var empty T
	n := len(c.single)
	// row holds v in field k, and a name when k is not the name
	row := func(k int, v string) T {
		f := make([]string, n)
		f[0] = "a"
		f[k] = v
		return c.list.Row(f)
	}
	full, blank := make([]string, n), make([]string, n)
	long := strings.Repeat("ä", 200)
	for k := range full {
		full[k] = long
	}
	blank[0], blank[n-1] = " ", "\u200e"
	got, err := c.list.Clean([]T{c.typed, empty, c.list.Row(blank), c.list.Row(full), row(0, "a\tb"), row(0, "a\tb")})
	if want := []T{c.clean, c.list.Row(full), row(0, "a\tb"), row(0, "a\tb")}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("%+v %v", got, err)
	}
	const oneLine = "one line, at most 200 characters"
	for what, tc := range map[string]struct {
		row  T
		want string
	}{
		"no first field":         {c.single[1], c.need},
		"a line break":           {row(0, "a\nb"), oneLine},
		"a control character":    {row(1, "b\x07c"), oneLine},
		"a line separator":       {row(n-1, "b\u2028c"), oneLine},
		"a paragraph separator":  {row(n-2, "b\u2029c"), oneLine},
		"a field of 201 signs":   {row(n-1, long+"ä"), oneLine},
		"a control and no other": {row(0, "\x07"), oneLine},
	} {
		if got, err := c.list.Clean([]T{c.short, tc.row}); got != nil || !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), ": row 2: "+tc.want) {
			t.Errorf("%s: %+v %v", what, got, err)
		}
	}
	many := make([]T, c.list.Max)
	for i := range many {
		many[i] = row(0, fmt.Sprint("c", i))
	}
	if got, err := c.list.Clean(append(many, empty)); err != nil || len(got) != c.list.Max {
		t.Errorf("%d rows: %d %v", c.list.Max, len(got), err)
	}
	if _, err := c.list.Clean(append(many, c.short)); err == nil || !strings.HasSuffix(err.Error(), ": "+c.most) {
		t.Errorf("a row more: %v", err)
	}
}

// Text that moves from one field or row to the next is another list.
func listHash[T comparable](t *testing.T, c listCase[T]) {
	texts := func(f ...string) T { return c.list.Row(append(f, make([]string, len(c.single)-len(f))...)) }
	lists := [][]T{nil, {c.short, c.other}, {c.other, c.short}, {texts("ab")}, {texts("a", "b")}}
	for _, row := range c.single {
		lists = append(lists, []T{row})
	}
	seen := map[string]int{}
	for i, rows := range lists {
		h := c.list.Hash(rows)
		if j, twice := seen[h]; twice || h == "" {
			t.Errorf("list %d has the hash of list %d: %q", i, j, h)
		}
		seen[h] = i
	}
}

func listUpdate[T comparable](t *testing.T, c listCase[T]) {
	s, dir := withTeam(t)
	var empty T
	none := c.list.Hash(nil)
	commits := commitCount(t, dir)
	if err := c.save(s, eng, []T{empty}, none, uAlice); err != nil || len(auditOf(t, s, c.action)) != 0 {
		t.Fatalf("an empty list over none: %v", err)
	}
	if err := c.save(s, eng, []T{empty, c.typed, c.short}, none, uAlice); err != nil {
		t.Fatal(err)
	}
	two := []T{c.clean, c.short}
	if got, err := c.read(s, eng, uBob); err != nil || !slices.Equal(got, two) || !slices.Equal(c.stored(t, s), two) {
		t.Fatalf("stored %+v %v", got, err)
	}
	// who, where and how many, never whom
	line := func(actor, count string) db.AuditEntry {
		return db.AuditEntry{Actor: actor, Action: c.action, Target: eng, Detail: c.name + " " + count}
	}
	if got := auditOf(t, s, c.action); !slices.Equal(got, []db.AuditEntry{line("alice", "0 → 2")}) {
		t.Fatalf("audit %+v", got)
	}
	seq, err := s.db.Seq()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.save(s, eng, two, c.list.Hash(two), uBob); err != nil {
		t.Fatalf("the same rows again: %v", err)
	}
	for what, tc := range map[string]struct {
		eng, base string
		rows      []T
		want      error
	}{
		"stale":           {eng, none, []T{c.short}, ErrConflict},
		"no base":         {eng, "", []T{c.short}, ErrConflict},
		"stale, the same": {eng, none, two, ErrConflict},
		"a bad row":       {eng, c.list.Hash(two), []T{c.single[1]}, ErrInvalidValue},
		"no engagement":   {"nope", none, []T{c.short}, ErrNotFound},
	} {
		if err := c.save(s, tc.eng, tc.rows, tc.base, uDora); !errors.Is(err, tc.want) || strings.Contains(err.Error(), "marker7q") {
			t.Errorf("%s: %v", what, err)
		}
	}
	if now, _ := s.db.Seq(); now != seq || !slices.Equal(c.stored(t, s), two) || len(auditOf(t, s, c.action)) != 1 {
		t.Fatalf("a save that changes nothing or is refused wrote: %+v", c.stored(t, s))
	}
	if !c.untouched(t, s) {
		t.Fatal("the other list is changed")
	}
	if err := c.save(s, eng, nil, c.list.Hash(two), uBob); err != nil || c.stored(t, s) != nil {
		t.Fatalf("emptied: %+v %v", c.stored(t, s), err)
	}
	if got := auditOf(t, s, c.action); len(got) != 2 || got[0] != line("bob", "2 → 0") {
		t.Fatalf("audit %+v", got)
	}
	if n := commitCount(t, dir); n != commits {
		t.Fatalf("%d commits", n-commits)
	}
	if _, err := c.read(s, "nope", uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("no engagement: %v", err)
	}
}

// The rows and their line in the audit log are one write.
func listAuditFails[T comparable](t *testing.T, c listCase[T]) {
	s, _ := withTeam(t)
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	if err := c.save(s, eng, []T{c.short}, c.list.Hash(nil), uAlice); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatal(err)
	}
	if got := c.stored(t, s); got != nil {
		t.Fatalf("stored without its line: %+v", got)
	}
}

func listArchived[T comparable](t *testing.T, c listCase[T]) {
	s, _ := withTeam(t)
	rows := []T{c.short}
	if err := c.save(s, eng, rows, c.list.Hash(nil), uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	for _, u := range []config.User{uAlice, uDora} {
		if err := c.save(s, eng, nil, c.list.Hash(rows), u); !errors.Is(err, ErrArchived) {
			t.Errorf("%s: %v", u.Username, err)
		}
		if got, err := c.read(s, eng, u); err != nil || !slices.Equal(got, rows) {
			t.Errorf("%s reads %+v %v", u.Username, got, err)
		}
	}
}

func listTeamOnly[T comparable](t *testing.T, c listCase[T]) {
	s, _ := withEngagement(t)
	noTeam(t, s, eng)
	base, rows := c.list.Hash(nil), []T{c.short}
	if err := c.save(s, eng, rows, base, uAlice); !errors.Is(err, ErrNotFound) {
		t.Errorf("off the team, a save: %v", err)
	}
	if got, err := c.read(s, eng, uAlice); got != nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("off the team: %+v %v", got, err)
	}
	admin := config.User{Username: "root", Role: "pentester", IsAdmin: true}
	for _, u := range []config.User{uDora, admin} {
		if err := c.save(s, eng, rows, base, u); err != nil {
			t.Errorf("%s: %v", u.Username, err)
		}
		if got, err := c.read(s, eng, u); err != nil || !slices.Equal(got, rows) {
			t.Errorf("%s reads %+v %v", u.Username, got, err)
		}
		base, rows = c.list.Hash(rows), append(slices.Clone(rows), c.other)
	}
}

// Who is taken off the team with the editor open saves nothing.
func listRemovedMeanwhile[T comparable](t *testing.T, c listCase[T]) {
	s, _ := withTeam(t)
	if _, err := c.read(s, eng, uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMember(eng, "alice", uDora); err != nil {
		t.Fatal(err)
	}
	if err := c.save(s, eng, []T{c.short}, c.list.Hash(nil), uAlice); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if got := c.stored(t, s); got != nil {
		t.Fatalf("stored %+v", got)
	}
}

func listSimple[T comparable](t *testing.T, c listCase[T]) {
	s, _, _ := simpleDraft(t)
	rows := []T{c.short}
	if err := c.save(s, eng, rows, c.list.Hash(nil), sBen); err != nil {
		t.Fatal(err)
	}
	if got, err := c.read(s, eng, sBen); err != nil || !slices.Equal(got, rows) {
		t.Fatalf("%+v %v", got, err)
	}
}

// A retest does not take the list of its source.
func listRetest[T comparable](t *testing.T, c listCase[T]) {
	s, _ := srcFixture(t)
	rows := []T{c.short}
	if err := c.save(s, eng, rows, c.list.Hash(nil), uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if got, err := c.read(s, "rt", uDora); err != nil || got != nil {
		t.Fatalf("the retest has %+v %v", got, err)
	}
	if got := c.stored(t, s); !slices.Equal(got, rows) {
		t.Fatalf("the source has %+v", got)
	}
}

func listWithoutDatabase[T comparable](t *testing.T, c listCase[T]) {
	s, _ := withEngagement(t)
	clone := New(s.repo, s.Config(), nil)
	if _, err := c.read(clone, eng, uDora); !errors.Is(err, ErrNoDB) {
		t.Errorf("read: %v", err)
	}
	if err := c.save(clone, eng, nil, c.list.Hash(nil), uDora); !errors.Is(err, ErrNoDB) {
		t.Errorf("save: %v", err)
	}
}
