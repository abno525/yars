package store

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/db"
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

// wantNext makes findings of alice's and wants these IDs for them.
func wantNext(t *testing.T, s *Store, ids ...string) {
	t.Helper()
	for _, want := range ids {
		ref, err := s.CreateFinding(eng, "XSS", alice)
		if err != nil {
			t.Fatal(err)
		}
		if ref.F.Meta.ID != want {
			t.Fatalf("created %s, want %s", ref.F.Meta.ID, want)
		}
	}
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
	s, dir := withEngagement(t)
	fd := filepath.Join(dir, "engagements", eng, "findings")
	for _, name := range []string{"F-999999999-x", "F-99999999999999999999-x"} {
		if err := os.MkdirAll(filepath.Join(fd, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	wantNext(t, s, "F-1000000000", "F-1000000001")
}

// After the last number of 18 digits, which a push can bring, the lowest free
// ones are next: one finding does not stop all new ones.
func TestNextNumberAfterLast(t *testing.T) {
	s, dir := withEngagement(t)
	for _, name := range []string{"F-002-x", "F-" + strings.Repeat("9", 17) + "8-x"} {
		if err := os.MkdirAll(filepath.Join(dir, "engagements", eng, "findings", name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	wantNext(t, s, "F-"+strings.Repeat("9", 18), "F-001", "F-003", "F-004")
}

// A findings folder that does not read is an error: the numbers would start
// at 1 again. One that is not there has no finding.
func TestNextNumberUnreadable(t *testing.T) {
	s, dir := withEngagement(t)
	fd := filepath.Join(dir, "engagements", eng, "findings")
	if err := os.RemoveAll(fd); err != nil {
		t.Fatal(err)
	}
	wantNext(t, s, "F-001")
	if err := os.RemoveAll(fd); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fd, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ref, err := s.CreateFinding(eng, "XSS", alice); err == nil {
		t.Fatalf("created %s", ref.Dir)
	}
}

// The next number passes by a deleted finding that has chat.
func TestNextNumberSkipsUsed(t *testing.T) {
	s, _ := withEngagement(t)
	wantNext(t, s, "F-001")
	if err := s.db.TxFor(eng, func(tx *db.Tx) error {
		return tx.AddMessage(eng, "F-003", chat.Message{ID: "m1", User: "bob", Text: "gone"})
	}); err != nil {
		t.Fatal(err)
	}
	wantNext(t, s, "F-002", "F-004")
}

// Findings made at the same time never get the same number.
func TestCreateAtOnce(t *testing.T) {
	s, _ := withEngagement(t)
	var mu sync.Mutex
	got := map[string]bool{}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			ref, err := s.CreateFinding(eng, "XSS", alice)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			got[ref.F.Meta.ID] = true
			mu.Unlock()
		})
	}
	wg.Wait()
	if len(got) != 10 || !got["F-001"] || !got["F-010"] {
		t.Fatalf("%d numbers: %v", len(got), got)
	}
}
