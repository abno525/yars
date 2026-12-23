package store

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
)

func never() bool { return false }

// aged is a store with four engagements: "a-old" and "b-old", archived 400
// days ago, "c-new", archived 10 days ago, and "d-open". Archived ones are
// deleted after 30 days, since a year ago.
func aged(t *testing.T) (*Store, string) {
	t.Helper()
	s, dir := srcFixture(t)
	for id, days := range map[string]int{"a-old": 400, "b-old": 400, "c-new": 10, "d-open": -1} {
		if err := s.CreateEngagement(Engagement{ID: id, Name: id}, alice); err != nil {
			t.Fatal(err)
		}
		if days >= 0 {
			archiveAgo(t, s, id, days)
		}
	}
	if err := errors.Join(s.SyncPointers(), s.db.SetRetention(db.Retention{ArchiveDays: 30}),
		s.db.SetSetting(db.RetainArchiveFromKey, ago(365))); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func ago(days int) string {
	return time.Now().AddDate(0, 0, -days).UTC().Format(time.RFC3339)
}

func archiveAgo(t *testing.T, s *Store, id string, days int) {
	t.Helper()
	if err := s.Archive(id, uDora); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE engagement_meta SET archived_at = ? WHERE eng = ?", ago(days), id); err != nil {
		t.Fatal(err)
	}
}

// left are the engagements of aged that are still there.
func left(t *testing.T, s *Store) string {
	t.Helper()
	ids, err := s.EngagementIDs()
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)
	return strings.Join(slices.DeleteFunc(ids, func(id string) bool { return id == eng }), " ")
}

func TestDeleteDue(t *testing.T) {
	s, _ := aged(t)
	rec := &recorder{}
	s.OnEvent(rec.add)
	dates, err := s.DeleteDates()
	if err != nil {
		t.Fatal(err)
	}
	if ids := slices.Sorted(maps.Keys(dates)); !slices.Equal(ids, []string{"a-old", "b-old", "c-new"}) {
		t.Errorf("dates %v", dates)
	}
	if on := dates["c-new"].Sub(time.Now()).Hours() / 24; on < 19 || on > 21 {
		t.Errorf("c-new goes in %.1f days", on)
	}
	if n := s.DeleteDue(time.Now(), never); n != 2 || left(t, s) != "c-new d-open" {
		t.Fatalf("%d deleted, left %s", n, left(t, s))
	}
	for _, id := range []string{"a-old", "b-old"} {
		if r, ok, err := s.db.DeletedEngagement(id); err != nil || !ok || r.DeletedBy != "yars" || r.Finished == "" {
			t.Errorf("%s: record %+v %v %v", id, r, ok, err)
		}
	}
	l := auditOf(t, s, "eng.delete")
	if len(l) != 2 || l[0].Actor != "yars" || l[1].Actor != "yars" || l[0].Target == l[1].Target {
		t.Errorf("audit %+v", l)
	}
	if k := rec.kinds(); !slices.Equal(k, []string{EventEngDeleted, EventEngDeleted}) {
		t.Fatalf("events %v", k)
	}
	if e := rec.last(EventEngDeleted); e.Actor != "yars" || e.Token != 0 {
		t.Errorf("event %+v", e)
	}
	if n := s.DeleteDue(time.Now(), never); n != 0 {
		t.Errorf("a second run deleted %d", n)
	}
	if n := s.DeleteDue(time.Now().AddDate(0, 0, 21), never); n != 1 || left(t, s) != "d-open" {
		t.Errorf("three weeks later: %d deleted, left %s", n, left(t, s))
	}
}

func TestDeleteDueKeeps(t *testing.T) {
	const all = "a-old b-old c-new d-open"
	set := func(t *testing.T, s *Store, days int) {
		if err := s.db.SetRetention(db.Retention{ArchiveDays: days}); err != nil {
			t.Error(err)
		}
	}
	// onceIn runs do in the deletion of the first one
	onceIn := func(s *Store, do func()) {
		s.deleteHook = func(step string) error {
			if step == "files" && do != nil {
				f := do
				do = nil
				f()
			}
			return nil
		}
	}
	for what, tc := range map[string]struct {
		do   func(*testing.T, *Store) (stop func() bool)
		want string
	}{
		"no number":           {func(t *testing.T, s *Store) func() bool { set(t, s, 0); return never }, all},
		"another number":      {func(t *testing.T, s *Store) func() bool { set(t, s, 31); return never }, all},
		"the server is ended": {func(*testing.T, *Store) func() bool { return func() bool { return true } }, all},
		"the server ends meanwhile": {func(_ *testing.T, s *Store) func() bool {
			stopped := false
			onceIn(s, func() { stopped = true })
			return func() bool { return stopped }
		}, "b-old c-new d-open"},
		"0 is saved meanwhile": {func(t *testing.T, s *Store) func() bool {
			onceIn(s, func() { set(t, s, 0) })
			return never
		}, "b-old c-new d-open"},
		"reopened meanwhile": {func(t *testing.T, s *Store) func() bool {
			onceIn(s, func() {
				if err := s.Unarchive("b-old", uDora); err != nil {
					t.Error(err)
				}
			})
			return never
		}, "b-old c-new d-open"},
		"archived again meanwhile": {func(t *testing.T, s *Store) func() bool {
			onceIn(s, func() {
				if err := errors.Join(s.Unarchive("b-old", uDora), s.Archive("b-old", uDora)); err != nil {
					t.Error(err)
				}
			})
			return never
		}, "b-old c-new d-open"},
	} {
		t.Run(what, func(t *testing.T) {
			s, _ := aged(t)
			lg, out := logs.NewRecorder()
			s.Logger = lg
			stop := tc.do(t, s)
			gone := strings.Count(all, " ") - strings.Count(tc.want, " ")
			if n := s.DeleteDue(time.Now(), stop); n != gone || left(t, s) != tc.want {
				t.Errorf("%d deleted, left %s, want %s", n, left(t, s), tc.want)
			}
			for _, r := range out.Records() {
				if r.Msg != "engagement deleted" {
					t.Errorf("logged:\n%s", out.Text())
				}
			}
		})
	}
}

// The wait for the lock can be long: the number is asked again after it.
func TestDeleteDueWaits(t *testing.T) {
	for what, do := range map[string]func(*Store) error{
		"0":        func(s *Store) error { return s.db.SetRetention(db.Retention{}) },
		"the stop": nil,
	} {
		t.Run(what, func(t *testing.T) {
			s, _ := aged(t)
			unlock := s.LockEngagement("a-old")
			stop, done := make(chan struct{}), make(chan int, 1)
			go func() {
				done <- s.DeleteDue(time.Now(), func() bool {
					select {
					case <-stop:
						return true
					default:
						return false
					}
				})
			}()
			waitFor(t, s, "a-old", 1)
			if do == nil {
				close(stop)
			} else if err := do(s); err != nil {
				t.Fatal(err)
			}
			unlock()
			if n := <-done; n != 0 || left(t, s) != "a-old b-old c-new d-open" {
				t.Errorf("%d deleted, left %s", n, left(t, s))
			}
		})
	}
}

// One that cannot be deleted does not hold up the next, and one whose folder
// is gone is passed over.
func TestDeleteDueGoesOn(t *testing.T) {
	s, dir := aged(t)
	archiveAgo(t, s, "d-open", 400)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	if err := os.WriteFile(filepath.Join(dir, "engagements", "a-old", "engagement.yaml"), []byte("name: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(dir, "engagements", "b-old")); err != nil {
		t.Fatal(err)
	}
	s.Invalidate("a-old")
	s.Invalidate("b-old")
	if dates, err := s.DeleteDates(); err != nil || !dates["b-old"].IsZero() {
		t.Errorf("one without a folder has a date: %v %v", dates, err)
	}
	if n := s.DeleteDue(time.Now(), never); n != 1 || left(t, s) != "a-old c-new" {
		t.Errorf("%d deleted, left %s", n, left(t, s))
	}
	l := out.With("retention: an archived engagement is not deleted; the next daily run tries again")
	if len(l) != 1 || l[0].Str("eng") != "a-old" || l[0].Str("err") == "" {
		t.Errorf("logged:\n%s", out.Text())
	}
}

// The record of a deletion reads as an archive: an engagement that somebody
// put back by hand would be a year old at once.
func TestDeleteDueLeavesOnePutBack(t *testing.T) {
	s, dir := aged(t)
	from := filepath.Join(dir, "engagements", "a-old")
	saved := filepath.Join(t.TempDir(), "copy")
	if err := os.CopyFS(saved, os.DirFS(from)); err != nil {
		t.Fatal(err)
	}
	if n := s.DeleteDue(time.Now(), never); n != 2 {
		t.Fatalf("%d deleted", n)
	}
	if _, err := s.db.Exec("UPDATE deleted_engagements SET deleted_at = ?", ago(365)); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(from, os.DirFS(saved)); err != nil {
		t.Fatal(err)
	}
	s.Invalidate("a-old")
	if m, err := s.EngMeta("a-old"); err != nil || !m.Archived {
		t.Fatalf("meta %+v %v", m, err)
	}
	if dates, err := s.DeleteDates(); err != nil || len(dates) != 1 {
		t.Errorf("dates %v %v", dates, err)
	}
	if n := s.DeleteDue(time.Now(), never); n != 0 || left(t, s) != "a-old c-new d-open" {
		t.Errorf("%d deleted, left %s", n, left(t, s))
	}
}
