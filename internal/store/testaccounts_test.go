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

// testAccountsNow are the test engagement's test accounts as stored.
func testAccountsNow(t *testing.T, s *Store) []db.TestAccount {
	t.Helper()
	as, err := s.db.TestAccounts(eng)
	if err != nil {
		t.Fatal(err)
	}
	return as
}

func TestCleanAccounts(t *testing.T) {
	long := strings.Repeat("ä", 200)
	got, err := TestAccountList.Clean([]db.TestAccount{{Account: " test-admin\u202e ", Role: "\tadmin", Kept: "ACME\u200e / admin "}, {}, {Account: " ", Kept: "\u200e"},
		{Account: long, Role: long, Kept: long}, {Account: "a\tb"}, {Account: "a\tb"}})
	want := []db.TestAccount{{Account: "test-admin", Role: "admin", Kept: "ACME / admin"}, {Account: long, Role: long, Kept: long}, {Account: "a\tb"}, {Account: "a\tb"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%q %v", got, err)
	}
	const oneLine = "row 2: one line, at most 200 characters"
	for what, tc := range map[string]struct {
		row  db.TestAccount
		want string
	}{
		"no account":             {db.TestAccount{Kept: "ACME / admin"}, "row 2: an account is required"},
		"a line break":           {db.TestAccount{Account: "a\nb"}, oneLine},
		"a control character":    {db.TestAccount{Account: "a", Role: "b\x07c"}, oneLine},
		"a line separator":       {db.TestAccount{Account: "a", Kept: "b\u2028c"}, oneLine},
		"a field of 201 signs":   {db.TestAccount{Account: "a", Kept: long + "ä"}, oneLine},
		"a control and no other": {db.TestAccount{Account: "\x07"}, oneLine},
	} {
		if got, err := TestAccountList.Clean([]db.TestAccount{{Account: "a"}, tc.row}); got != nil || !errors.Is(err, ErrInvalidValue) || !strings.HasSuffix(err.Error(), ": "+tc.want) {
			t.Errorf("%s: %q %v", what, got, err)
		}
	}
	many := make([]db.TestAccount, TestAccountList.Max)
	for i := range many {
		many[i].Account = "u" + strconv.Itoa(i)
	}
	if got, err := TestAccountList.Clean(append(many, db.TestAccount{})); err != nil || len(got) != TestAccountList.Max {
		t.Errorf("%d rows: %d %v", TestAccountList.Max, len(got), err)
	}
	if _, err := TestAccountList.Clean(append(many, db.TestAccount{Account: "x"})); err == nil || !strings.HasSuffix(err.Error(), ": at most 100 rows") {
		t.Errorf("a row more: %v", err)
	}
}

// Text that moves from one field or row to the next is another list.
func TestStoreAccountsHash(t *testing.T) {
	seen := map[string]int{}
	for i, rows := range [][]db.TestAccount{nil, {{Account: "a"}}, {{Role: "a"}}, {{Kept: "a"}}, {{Account: "a"}, {Account: "b"}}, {{Account: "b"}, {Account: "a"}}, {{Account: "ab"}}, {{Account: "a", Role: "b"}}} {
		h := TestAccountList.Hash(rows)
		if j, twice := seen[h]; twice || h == "" {
			t.Errorf("list %d has the hash of list %d: %q", i, j, h)
		}
		seen[h] = i
	}
}

func TestStoreAccountsUpdate(t *testing.T) {
	s, dir := withTeam(t)
	none := TestAccountList.Hash(nil)
	commits := commitCount(t, dir)
	admin, user := db.TestAccount{Account: "admin-marker7q", Role: "admin", Kept: "marker7q / admin"}, db.TestAccount{Account: "test-user"}
	if err := s.UpdateTestAccounts(eng, []db.TestAccount{{}}, none, uAlice); err != nil || len(auditOf(t, s, "eng.accounts")) != 0 {
		t.Fatalf("an empty list over none: %v", err)
	}
	if err := s.UpdateTestAccounts(eng, []db.TestAccount{{}, {Account: " admin-marker7q ", Role: admin.Role, Kept: admin.Kept}, user}, none, uAlice); err != nil {
		t.Fatal(err)
	}
	two := []db.TestAccount{admin, user}
	if got, err := s.TestAccounts(eng, uBob); err != nil || !slices.Equal(got, two) {
		t.Fatalf("stored %+v %v", got, err)
	}
	// who, where and how many, never which
	line := func(actor, detail string) db.AuditEntry {
		return db.AuditEntry{Actor: actor, Action: "eng.accounts", Target: eng, Detail: detail}
	}
	if got := auditOf(t, s, "eng.accounts"); !slices.Equal(got, []db.AuditEntry{line("alice", "test accounts 0 → 2")}) {
		t.Fatalf("audit %+v", got)
	}
	seq, err := s.db.Seq()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateTestAccounts(eng, two, TestAccountList.Hash(two), uBob); err != nil {
		t.Fatalf("the same rows again: %v", err)
	}
	for what, tc := range map[string]struct {
		eng, base string
		rows      []db.TestAccount
		want      error
	}{
		"stale":           {eng, none, []db.TestAccount{user}, ErrConflict},
		"no base":         {eng, "", []db.TestAccount{user}, ErrConflict},
		"stale, the same": {eng, none, two, ErrConflict},
		"a bad row":       {eng, TestAccountList.Hash(two), []db.TestAccount{{Role: "admin"}}, ErrInvalidValue},
		"no engagement":   {"nope", none, []db.TestAccount{user}, ErrNotFound},
	} {
		if err := s.UpdateTestAccounts(tc.eng, tc.rows, tc.base, uDora); !errors.Is(err, tc.want) || strings.Contains(err.Error(), "marker7q") {
			t.Errorf("%s: %v", what, err)
		}
	}
	if now, _ := s.db.Seq(); now != seq || !slices.Equal(testAccountsNow(t, s), two) || len(auditOf(t, s, "eng.accounts")) != 1 {
		t.Fatalf("a save that changes nothing or is refused wrote: %+v", testAccountsNow(t, s))
	}
	if got := contactsNow(t, s); got != nil {
		t.Fatalf("the contacts are %+v", got)
	}
	if err := s.UpdateTestAccounts(eng, nil, TestAccountList.Hash(two), uBob); err != nil || testAccountsNow(t, s) != nil {
		t.Fatalf("emptied: %+v %v", testAccountsNow(t, s), err)
	}
	if got := auditOf(t, s, "eng.accounts"); len(got) != 2 || got[0] != line("bob", "test accounts 2 → 0") {
		t.Fatalf("audit %+v", got)
	}
	if n := commitCount(t, dir); n != commits {
		t.Fatalf("%d commits", n-commits)
	}
	if _, err := s.TestAccounts("nope", uDora); !errors.Is(err, ErrNotFound) {
		t.Errorf("no engagement: %v", err)
	}
}

func TestStoreAccountsArchived(t *testing.T) {
	s, _ := withTeam(t)
	rows := []db.TestAccount{{Account: "test-user"}}
	if err := s.UpdateTestAccounts(eng, rows, TestAccountList.Hash(nil), uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	for _, u := range []config.User{uAlice, uDora} {
		if err := s.UpdateTestAccounts(eng, nil, TestAccountList.Hash(rows), u); !errors.Is(err, ErrArchived) {
			t.Errorf("%s: %v", u.Username, err)
		}
		if got, err := s.TestAccounts(eng, u); err != nil || !slices.Equal(got, rows) {
			t.Errorf("%s reads %+v %v", u.Username, got, err)
		}
	}
}

func TestStoreAccountsTeamOnly(t *testing.T) {
	s, _ := withEngagement(t) // nobody is on the team
	base, rows := TestAccountList.Hash(nil), []db.TestAccount{{Account: "test-user"}}
	if err := s.UpdateTestAccounts(eng, rows, base, uAlice); !errors.Is(err, ErrNotFound) {
		t.Errorf("off the team, a save: %v", err)
	}
	if got, err := s.TestAccounts(eng, uAlice); got != nil || !errors.Is(err, ErrNotFound) {
		t.Errorf("off the team: %+v %v", got, err)
	}
	admin := config.User{Username: "root", Role: "pentester", IsAdmin: true}
	for _, u := range []config.User{uDora, admin} {
		if err := s.UpdateTestAccounts(eng, rows, base, u); err != nil {
			t.Errorf("%s: %v", u.Username, err)
		}
		if got, err := s.TestAccounts(eng, u); err != nil || !slices.Equal(got, rows) {
			t.Errorf("%s reads %+v %v", u.Username, got, err)
		}
		base, rows = TestAccountList.Hash(rows), append(slices.Clone(rows), db.TestAccount{Account: "test-admin"})
	}
}

// Who is taken off the team with the editor open saves nothing.
func TestStoreAccountsRemovedMeanwhile(t *testing.T) {
	s, _ := withTeam(t)
	if _, err := s.TestAccounts(eng, uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMember(eng, "alice", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateTestAccounts(eng, []db.TestAccount{{Account: "test-user"}}, TestAccountList.Hash(nil), uAlice); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if got := testAccountsNow(t, s); got != nil {
		t.Fatalf("stored %+v", got)
	}
}

func TestStoreAccountsSimple(t *testing.T) {
	s, _, _ := simpleDraft(t)
	rows := []db.TestAccount{{Account: "test-user"}}
	if err := s.UpdateTestAccounts(eng, rows, TestAccountList.Hash(nil), sBen); err != nil {
		t.Fatal(err)
	}
	if got, err := s.TestAccounts(eng, sBen); err != nil || !slices.Equal(got, rows) {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestRetestTakesNoAccounts(t *testing.T) {
	s, _ := srcFixture(t)
	rows := []db.TestAccount{{Account: "test-user"}}
	if err := s.UpdateTestAccounts(eng, rows, TestAccountList.Hash(nil), uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if got, err := s.TestAccounts("rt", uDora); err != nil || got != nil {
		t.Fatalf("the retest has %+v %v", got, err)
	}
	if got := testAccountsNow(t, s); !slices.Equal(got, rows) {
		t.Fatalf("the source has %+v", got)
	}
}

func TestStoreAccountsWithoutDatabase(t *testing.T) {
	s, _ := withEngagement(t)
	clone := New(s.repo, s.Config(), nil)
	if _, err := clone.TestAccounts(eng, uDora); !errors.Is(err, ErrNoDB) {
		t.Errorf("read: %v", err)
	}
	if err := clone.UpdateTestAccounts(eng, nil, TestAccountList.Hash(nil), uDora); !errors.Is(err, ErrNoDB) {
		t.Errorf("save: %v", err)
	}
}
