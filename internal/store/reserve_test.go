package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/logs"
)

// withTeam is withEngagement with alice and bob on its team.
func withTeam(t *testing.T) (*Store, string) {
	t.Helper()
	s, dir := withEngagement(t)
	if err := s.db.AddMembers(eng, "alice", "bob"); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func reserveIDs(t *testing.T, s *Store, n int, u config.User) []string {
	t.Helper()
	ids, err := s.ReserveIDs(eng, n, u)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

// holders is who has the reserved numbers of the test engagement.
func holders(t *testing.T, s *Store) map[int]string {
	t.Helper()
	got, err := s.db.Reserved(eng)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestFolderNum(t *testing.T) {
	for id, want := range map[string]int{"F-001": 1, "F-12": 12, "F-012-xss": 12, "F-012x": 12, "F-1000000000": 1000000000, "F-" + strings.Repeat("9", 18): 999999999999999999, "F-" + strings.Repeat("0", 30) + "12-xss": 12} {
		if n, ok := FolderNum(id); !ok || n != want {
			t.Errorf("%s: %d %v", id, n, ok)
		}
	}
	for _, id := range []string{"", "F-", "f-001", "xF-001", "F--1", "F-+1", " F-1", "F-" + strings.Repeat("9", 19)} {
		if n, ok := FolderNum(id); ok {
			t.Errorf("%q is number %d", id, n)
		}
	}
}

// A number of nine digits and more is counted on from; one too long to count
// is passed over.
func TestNextNumberLong(t *testing.T) {
	s, dir := withTeam(t)
	fd := filepath.Join(dir, "engagements", eng, "findings")
	for _, name := range []string{"F-999999999-x", "F-99999999999999999999-x"} {
		if err := os.MkdirAll(filepath.Join(fd, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []string{"F-1000000000", "F-1000000001"} {
		if got := reserveIDs(t, s, 1, uAlice); !slices.Equal(got, []string{want}) {
			t.Fatalf("reserved %v, want %s", got, want)
		}
	}
	ref, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil || ref.F.Meta.ID != "F-1000000002" {
		t.Fatalf("created %+v %v", ref, err)
	}
}

// After the last number of 18 digits, which a push can bring, the lowest free
// ones are next: one finding does not stop all new ones.
func TestNextNumberAfterLast(t *testing.T) {
	s, dir := withTeam(t)
	for _, name := range []string{"F-002-x", "F-" + strings.Repeat("9", 17) + "8-x"} {
		if err := os.MkdirAll(filepath.Join(dir, "engagements", eng, "findings", name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	last := "F-" + strings.Repeat("9", 18)
	if got := reserveIDs(t, s, 3, uAlice); !slices.Equal(got, []string{last, "F-001", "F-003"}) {
		t.Fatalf("reserved %v", got)
	}
	ref, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil || ref.F.Meta.ID != "F-004" {
		t.Fatalf("created %+v %v", ref, err)
	}
}

// A findings folder that does not read is an error: the numbers would start
// at 1 again. One that is not there has no finding.
func TestNextNumberUnreadable(t *testing.T) {
	s, dir := withTeam(t)
	fd := filepath.Join(dir, "engagements", eng, "findings")
	if err := os.RemoveAll(fd); err != nil {
		t.Fatal(err)
	}
	if got := reserveIDs(t, s, 1, uAlice); !slices.Equal(got, []string{"F-001"}) {
		t.Fatalf("without a findings folder: %v", got)
	}
	if err := os.WriteFile(fd, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.ReserveIDs(eng, 1, uAlice); err == nil {
		t.Fatalf("reserved %v", ids)
	}
	if ref, err := s.CreateFinding(eng, "XSS", alice); err == nil {
		t.Fatalf("created %s", ref.Dir)
	}
}

// The next numbers pass by the findings, a deleted finding that has chat, and
// what others reserved. The reservation is in the audit log, and is no event.
func TestReserveSkipsTaken(t *testing.T) {
	s, _ := withTeam(t)
	if _, err := s.CreateFinding(eng, "SQLi", alice); err != nil {
		t.Fatal(err)
	}
	if err := s.db.TxFor(eng, func(tx *db.Tx) error {
		return tx.AddMessage(eng, "F-003", chat.Message{ID: "m1", User: "bob", Text: "gone"})
	}); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	if got := reserveIDs(t, s, 1, uBob); !slices.Equal(got, []string{"F-002"}) {
		t.Fatalf("bob got %v", got)
	}
	if got := reserveIDs(t, s, 2, uAlice); !slices.Equal(got, []string{"F-004", "F-005"}) {
		t.Fatalf("alice got %v", got)
	}
	l, err := s.db.AuditLog(1)
	if err != nil || len(l) != 1 || l[0].Action != "finding.reserve" || l[0].Actor != "alice" || l[0].Target != eng || l[0].Detail != "F-004, F-005" {
		t.Fatalf("audit %+v %v", l, err)
	}
	if got := rec.kinds(); len(got) != 0 {
		t.Fatalf("events %v", got)
	}
}

// Numbers whose audit row fails are reserved all the same, and the log says
// so.
func TestReserveUnaudited(t *testing.T) {
	s, _ := withTeam(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	if _, err := s.db.Exec("DROP TABLE audit"); err != nil {
		t.Fatal(err)
	}
	if got := reserveIDs(t, s, 2, uAlice); !slices.Equal(got, []string{"F-001", "F-002"}) || len(holders(t, s)) != 2 {
		t.Fatalf("got %v", got)
	}
	if recs := out.With("reserve: the numbers are not in the audit log"); len(recs) != 1 || recs[0].Str("ids") != "F-001, F-002" || recs[0].Str("user") != "alice" {
		t.Fatalf("log:\n%s", out.Text())
	}
}

// Calls at the same time never get the same number.
func TestReserveAtOnce(t *testing.T) {
	s, _ := withTeam(t)
	var mu sync.Mutex
	got := map[string]bool{}
	var wg sync.WaitGroup
	for range 10 {
		for _, u := range []config.User{uAlice, uBob} {
			wg.Go(func() {
				ids, err := s.ReserveIDs(eng, 1, u)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				got[ids[0]] = true
				mu.Unlock()
			})
		}
	}
	wg.Wait()
	if len(got) != 20 || !got["F-001"] || !got["F-020"] {
		t.Fatalf("%d numbers: %v", len(got), got)
	}
}

// The website and a finding made from a template pass by a reserved number,
// the account's own too.
func TestCreateSkipsReserved(t *testing.T) {
	s, _ := withTeam(t)
	reserveIDs(t, s, 1, uBob)
	reserveIDs(t, s, 1, uAlice)
	ref, err := s.CreateFinding(eng, "SQLi", alice)
	if err != nil || ref.F.Meta.ID != "F-003" {
		t.Fatalf("created %+v %v", ref, err)
	}
	if err := s.SaveTemplate("xss", alice, func(*finding.Finding) (*finding.Finding, error) { return s.NewTemplate("XSS"), nil }); err != nil {
		t.Fatal(err)
	}
	if got := reserveIDs(t, s, 1, uBob); !slices.Equal(got, []string{"F-004"}) {
		t.Fatalf("bob got %v", got)
	}
	if ref, err = s.CreateFindingFrom(eng, "XSS", "xss", alice); err != nil || ref.F.Meta.ID != "F-005" {
		t.Fatalf("from a template %+v %v", ref, err)
	}
}

// In a clone the number comes from the server (NumberFrom). One the clone has
// already is asked for again; without an answer it is the clone's next, and
// the finding says so. With a database nobody is asked.
func TestCreateNumberFrom(t *testing.T) {
	s, _ := withTeam(t)
	answers, asked := []int{}, 0
	from := func(id string) (int, error) {
		if asked++; id != eng {
			t.Errorf("asked for %q", id)
		}
		if len(answers) == 0 {
			return 0, errors.New("no answer")
		}
		n := answers[0]
		answers = answers[1:]
		return n, nil
	}
	s.NumberFrom = from
	ref, err := s.CreateFinding(eng, "SQLi", alice)
	if err != nil || ref.F.Meta.ID != "F-001" || ref.LocalNumber || asked != 0 {
		t.Fatalf("on the server: %+v %v, asked %d times", ref, err, asked)
	}
	if err := s.SaveTemplate("xss", alice, func(*finding.Finding) (*finding.Finding, error) { return s.NewTemplate("XSS"), nil }); err != nil {
		t.Fatal(err)
	}

	c := New(s.repo, config.Default(), nil)
	c.NumberFrom = from
	for _, tc := range []struct {
		what    string
		answers []int
		id      string
		local   bool
		asks    int
	}{
		{"the server's number", []int{7}, "F-007", false, 1},
		{"numbers the clone has", []int{1, 7, 9}, "F-009", false, 3},
		{"no answer", nil, "F-010", true, 1},
		{"a number the clone has, then no answer", []int{9}, "F-011", true, 2},
		{"only numbers the clone has", []int{1, 1, 1, 1, 1, 20}, "F-012", true, 5},
	} {
		answers, asked = tc.answers, 0
		ref, err := c.CreateFinding(eng, "XSS", alice)
		if err != nil || ref.F.Meta.ID != tc.id || ref.LocalNumber != tc.local || asked != tc.asks {
			t.Errorf("%s: %+v %v, asked %d times", tc.what, ref, err, asked)
		}
	}
	answers = []int{30}
	if ref, err = c.CreateFindingFrom(eng, "XSS", "xss", alice); err != nil || ref.F.Meta.ID != "F-030" || ref.LocalNumber {
		t.Errorf("from a template: %+v %v", ref, err)
	}
	// nothing is asked for a finding that is not made
	asked = 0
	for title, id := range map[string]string{"": eng, "two\nlines": eng, "XSS": "nosuch"} {
		if ref, err := c.CreateFinding(id, title, alice); err == nil {
			t.Errorf("%s, title %q: created %s", id, title, ref.Dir)
		}
	}
	if asked != 0 {
		t.Errorf("asked %d times for findings that are not made", asked)
	}
	c.NumberFrom = nil
	if ref, err = c.CreateFinding(eng, "XSS", alice); err != nil || ref.F.Meta.ID != "F-031" || !ref.LocalNumber {
		t.Errorf("with nobody to ask: %+v %v", ref, err)
	}
}

func TestReserveRefused(t *testing.T) {
	s, _ := withTeam(t)
	refused := func(what string, n int, u config.User, want error) error {
		t.Helper()
		was := holders(t, s)
		ids, err := s.ReserveIDs(eng, n, u)
		if !errors.Is(err, want) {
			t.Errorf("%s: %v %v, want %v", what, ids, err, want)
		}
		if now := holders(t, s); len(now) != len(was) {
			t.Errorf("%s: rows %v, were %v", what, now, was)
		}
		return err
	}
	refused("not on the team", 1, uCarol, ErrNotFound)
	refused("none", 0, uAlice, ErrInvalidValue)
	refused("less than none", -1, uAlice, ErrInvalidValue)
	refused("too many at once", 21, uAlice, ErrInvalidValue)
	reserveIDs(t, s, 1, uAlice)
	if err := refused("one over", 20, uAlice, ErrInvalidValue); err != nil && !strings.Contains(err.Error(), "1 number is reserved for you already: F-001; at most 20 at a time") {
		t.Errorf("one over: %v", err)
	}
	ids := append([]string{"F-001"}, reserveIDs(t, s, 19, uAlice)...)
	if err := refused("the 21st", 1, uAlice, ErrInvalidValue); err != nil && !strings.Contains(err.Error(), "20 numbers are reserved for you already: "+strings.Join(ids, ", ")) {
		t.Errorf("the 21st: %v", err)
	}
	// another account has its own twenty
	reserveIDs(t, s, 20, uBob)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	refused("archived", 1, uDora, ErrArchived)
	if _, err := New(s.repo, config.Default(), nil).ReserveIDs(eng, 1, uAlice); !errors.Is(err, ErrNoDB) {
		t.Errorf("in a clone: %v", err)
	}
}

// A director sees every engagement, also one that is not there.
func TestReserveUnknownEngagement(t *testing.T) {
	s, _ := withTeam(t)
	for _, id := range []string{"nosuch", "../x", ""} {
		if ids, err := s.ReserveIDs(id, 1, uDora); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v %v", id, ids, err)
		}
	}
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM id_reservations").Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d rows, %v", n, err)
	}
}

// Rows whose numbers are findings do not count: a stop between a push that
// landed and its clean-up leaves them.
func TestReserveAfterCutOff(t *testing.T) {
	s, dir := withTeam(t)
	for _, id := range reserveIDs(t, s, 20, uAlice) {
		if err := os.MkdirAll(filepath.Join(dir, "engagements", eng, "findings", id+"-x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if got := reserveIDs(t, s, 1, uAlice); !slices.Equal(got, []string{"F-021"}) {
		t.Fatalf("got %v", got)
	}
	if got := holders(t, s); len(got) != 1 || got[21] != "alice" {
		t.Fatalf("rows %v", got)
	}
}

// pushFinding is a push of a new finding of alice's that lands.
func pushFinding(t *testing.T, s *Store, dir, id string) {
	t.Helper()
	ed := filepath.Join(dir, "engagements", eng)
	s.ReceivePush(eng, uAlice, func() {
		p := filepath.Join(ed, "findings", id+"-xss")
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "finding.md"), finding.New(id, "XSS", "alice", s.Config().Sections).Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		git(t, ed, "add", "-A")
		git(t, ed, "commit", "-qm", id+": create")
	})
}

// A number is a finding's once the push landed: its row goes, the others
// stay.
func TestPushDropsReservation(t *testing.T) {
	s, dir := withTeam(t)
	reserveIDs(t, s, 3, uAlice)
	s.ReceivePush(eng, uAlice, func() {}) // refused: nothing landed
	if got := holders(t, s); len(got) != 3 {
		t.Fatalf("after a push that did not land: %v", got)
	}
	pushFinding(t, s, dir, "F-002")
	if got := holders(t, s); len(got) != 2 || got[1] != "alice" || got[3] != "alice" {
		t.Fatalf("after the push: %v", got)
	}
	if got := reserveIDs(t, s, 1, uBob); !slices.Equal(got, []string{"F-004"}) {
		t.Fatalf("the next number: %v", got)
	}
}

// A push that changes a finding the server has drops no reservation.
func TestPushOfEditKeepsOthers(t *testing.T) {
	s, dir := withTeam(t)
	ref, err := s.CreateFinding(eng, "SQLi", alice)
	if err != nil {
		t.Fatal(err)
	}
	reserveIDs(t, s, 2, uAlice)
	// a row of the finding's own number, as only a stop leaves one
	if err := s.db.Reserve(eng, "bob", []int{1}); err != nil {
		t.Fatal(err)
	}
	ed := filepath.Join(dir, "engagements", eng)
	s.ReceivePush(eng, uAlice, func() {
		p := filepath.Join(ed, "findings", ref.Dir, "finding.md")
		ref.F.SetSection("Impact", "one")
		if err := os.WriteFile(p, ref.F.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		git(t, ed, "commit", "-qam", "edit")
	})
	if got := fmt.Sprint(holders(t, s)); got != "map[1:bob 2:alice 3:alice]" {
		t.Fatalf("after the edit: %s", got)
	}
}
