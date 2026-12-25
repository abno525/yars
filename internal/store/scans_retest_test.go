package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/logs"
)

const rtDir = "F-001-issue-10"

// scanRetest is a store whose engagement has the issues 10 and 20 of a file
// with three hosts, 10 as the finding F-001, and rt, a retest of F-001.
func scanRetest(t *testing.T, s *Store) {
	t.Helper()
	importScan(t, s, nessusFile(3, "10", "20"))
	draftScans(t, s, scanList(t, s)[0].ID)
	whileComplete(t, s, eng, "F-001", func() {
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{rtDir}, "", uDora); err != nil {
			t.Fatal(err)
		}
	})
}

func importRetest(t *testing.T, s *Store, file string, u config.User) ScanImport {
	t.Helper()
	im, err := s.ImportScan(context.Background(), "rt", "again.nessus", strings.NewReader(file), u, nil)
	if err != nil {
		t.Fatal(err)
	}
	return im
}

// issueOf is the issue key of the retest.
func issueOf(t *testing.T, s *Store, key string) ScanIssue {
	t.Helper()
	l, err := s.ScanIssues("rt", uDora)
	if err != nil {
		t.Fatal(err)
	}
	for _, is := range l {
		if is.Key == key {
			return is
		}
	}
	return ScanIssue{}
}

func notSeen(t *testing.T, s *Store, is ScanIssue) string {
	t.Helper()
	as, ok, err := s.ScanNotSeen("rt", is, uDora)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return "-"
	}
	var out []string
	for _, a := range as {
		out = append(out, strings.TrimSuffix(a.Host, ".internal.example.test"))
	}
	return strings.Join(out, " ")
}

// The file of a retest finds the copies of the findings its issues became.
func TestScanRetest(t *testing.T) {
	for _, name := range []string{"full", "simple"} {
		t.Run(name, func(t *testing.T) {
			var s *Store
			var dir string
			if name == "simple" {
				s, dir = newSimpleStore(t)
			} else {
				s, dir = withEngagement(t)
			}
			scanRetest(t, s)
			before := git(t, filepath.Join(dir, "engagements", "rt"), "log", "--format=%H")
			// host-2 is fixed, host-0 and host-1 are not
			im := importRetest(t, s, nessusFile(2, "10", "20"), uDora)
			if im.NewIssues != 2 || im.NewAssets != 4 {
				t.Errorf("the import %+v", im)
			}
			is := issueOf(t, s, "10")
			if is.State != "finding" || is.Ref != rtDir || is.Assets != 2 || is.Fresh != 0 {
				t.Errorf("the issue of the finding: %+v", is)
			}
			if got := notSeen(t, s, is); got != "host-2" {
				t.Errorf("not seen: %q", got)
			}
			if o := issueOf(t, s, "20"); o.State != "new" || o.Ref != "" || notSeen(t, s, o) != "-" {
				t.Errorf("an issue without a finding: %+v", o)
			}
			// a host that is not in the finding is new to it
			importRetest(t, s, strings.ReplaceAll(nessusFile(3, "10"), "host-2", "HOST-7"), uDora)
			if is := issueOf(t, s, "10"); is.Ref != rtDir || is.Assets != 3 || is.Fresh != 1 || notSeen(t, s, is) != "host-2" {
				t.Errorf("after a new host: %+v, not seen %q", is, notSeen(t, s, is))
			}
			// and one that is, seen later, is none
			importRetest(t, s, nessusFile(3, "10"), uDora)
			if is := issueOf(t, s, "10"); is.Assets != 4 || is.Fresh != 1 || notSeen(t, s, is) != "" {
				t.Errorf("after all hosts: %+v, not seen %q", is, notSeen(t, s, is))
			}
			// the result stays a person's to set, and nothing is committed
			ref, err := s.Finding("rt", rtDir)
			if err != nil || ref.F.Meta.Retest == nil || ref.F.Meta.Retest.Result != "" {
				t.Errorf("the copy: %+v, %v", ref.F.Meta, err)
			}
			if git(t, filepath.Join(dir, "engagements", "rt"), "log", "--format=%H") != before {
				t.Error("an import made a commit")
			}
			// what the copy lacks goes to it
			got, err := s.AddScanAssets("rt", []int64{is.ID}, uDora)
			if err != nil || len(got) != 1 || got[0].Err != nil || issueOf(t, s, "10").Fresh != 0 {
				t.Errorf("add assets: %+v, %v", got, err)
			}
			if ref, err := s.Finding("rt", rtDir); err != nil || len(ref.F.Meta.Assets) != 4 {
				t.Errorf("the copy has %d assets, %v", len(ref.F.Meta.Assets), err)
			}
			// the source's issues are what they were
			for _, is := range scanList(t, s) {
				if is.Assets != 3 || is.Fresh != 0 {
					t.Errorf("the source's %+v", is)
				}
			}
		})
	}
}

// The issue of a finding that was merged into another finds the copy of that
// one, in a retest and when the copies are merged there, also for a merge from
// before issues went along.
func TestScanRetestMerged(t *testing.T) {
	merge := func(t *testing.T, s *Store, e, from, to string) {
		t.Helper()
		if err := s.Merge(e, from, to, uDora); err != nil {
			t.Fatal(err)
		}
	}
	for _, old := range []bool{false, true} {
		s, _ := withEngagement(t)
		importScan(t, s, nessusFile(2, "10", "20"))
		l := scanList(t, s)
		fd := draftScans(t, s, l[0].ID, l[1].ID)
		merge(t, s, eng, fd[1].Ref, fd[0].Ref)
		if old {
			if _, err := s.DB().Exec("UPDATE scan_issues SET ref = ? WHERE key = '20'", fd[1].Ref); err != nil {
				t.Fatal(err)
			}
		}
		whileComplete(t, s, eng, "F-001", func() {
			if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{fd[0].Ref}, "", uDora); err != nil {
				t.Fatal(err)
			}
		})
		importRetest(t, s, nessusFile(2, "10", "20"), uDora)
		for _, key := range []string{"10", "20"} {
			if is := issueOf(t, s, key); is.State != "finding" || is.Ref != rtDir || is.Fresh != 0 {
				t.Errorf("old %v: issue %s of the retest: %+v", old, key, is)
			}
		}
	}

	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(2, "10", "20"))
	l := scanList(t, s)
	fd := draftScans(t, s, l[0].ID, l[1].ID)
	whileComplete(t, s, eng, "F-001", func() {
		whileComplete(t, s, eng, "F-002", func() {
			if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{fd[0].Ref, fd[1].Ref}, "", uDora); err != nil {
				t.Fatal(err)
			}
		})
	})
	merge(t, s, "rt", fd[1].Ref, fd[0].Ref)
	importRetest(t, s, nessusFile(2, "10", "20"), uDora)
	if is := issueOf(t, s, "20"); is.State != "finding" || is.Ref != rtDir {
		t.Errorf("merged in the retest: %+v", is)
	}
}

// Who does not see the source engagement gets a new issue.
func TestScanRetestTeam(t *testing.T) {
	s, _ := withEngagement(t)
	scanRetest(t, s)
	if err := s.AddMembers("rt", []string{"bob"}, uDora); err != nil {
		t.Fatal(err)
	}
	if s.CanSee(uBob, eng) || !s.CanSee(uBob, "rt") {
		t.Fatal("bob is to see the retest alone")
	}
	importRetest(t, s, nessusFile(2, "10"), uBob)
	if is := issueOf(t, s, "10"); is.State != "new" || is.Ref != "" || notSeen(t, s, is) != "-" {
		t.Errorf("without the source: %+v", is)
	}
	// a director who is a pentester once the file is there does not see it
	now := uDora
	now.Role = "pentester"
	if _, err := s.ImportScan(context.Background(), "rt", "a.nessus", strings.NewReader(nessusFile(2, "10")), uDora, func() (config.User, error) { return now, nil }); err != nil {
		t.Fatal(err)
	}
	if is := issueOf(t, s, "10"); is.State != "new" {
		t.Errorf("with the role of before: %+v", is)
	}
	// the same file by someone who does
	if err := s.AddMembers(eng, []string{"bob"}, uDora); err != nil {
		t.Fatal(err)
	}
	importRetest(t, s, nessusFile(2, "10"), uBob)
	if is := issueOf(t, s, "10"); is.State != "finding" || is.Ref != rtDir || is.Fresh != 0 {
		t.Errorf("with the source: %+v", is)
	}
}

// What a person decided in the retest stays, and only the copy of the issue's
// own finding is linked.
func TestScanRetestLeaves(t *testing.T) {
	link := func(t *testing.T, before func(s *Store, dir string)) ScanIssue {
		t.Helper()
		s, dir := withEngagement(t)
		scanRetest(t, s)
		before(s, dir)
		importRetest(t, s, nessusFile(2, "10"), uDora)
		return issueOf(t, s, "10")
	}
	// alice cannot see the source, so her import leaves the issue new
	alone := func(t *testing.T, s *Store) int64 {
		t.Helper()
		importRetest(t, s, nessusFile(1, "10"), uAlice)
		return issueOf(t, s, "10").ID
	}
	t.Run("skipped", func(t *testing.T) {
		is := link(t, func(s *Store, _ string) {
			if _, err := s.SkipScanIssues("rt", []int64{alone(t, s)}, true); err != nil {
				t.Fatal(err)
			}
		})
		if is.State != "skipped" {
			t.Errorf("%+v", is)
		}
	})
	t.Run("lead", func(t *testing.T) {
		is := link(t, func(s *Store, _ string) {
			if _, err := s.LeadScanIssues("rt", []int64{alone(t, s)}, uAlice); err != nil {
				t.Fatal(err)
			}
		})
		if is.State != "lead" || is.Ref != "L-001" {
			t.Errorf("%+v", is)
		}
	})
	t.Run("another finding", func(t *testing.T) {
		is := link(t, func(s *Store, _ string) {
			if _, err := s.DraftScanIssues("rt", []int64{alone(t, s)}, uAlice); err != nil {
				t.Fatal(err)
			}
		})
		if is.State != "finding" || is.Ref != "F-002-issue-10" || is.Fresh != 1 {
			t.Errorf("%+v", is)
		}
	})
	t.Run("the source's finding is gone", func(t *testing.T) {
		is := link(t, func(s *Store, dir string) {
			dropFinding(t, dir, rtDir)
			// a number that has a copy is not used again
			if got, err := s.CreateFinding(eng, "Another issue", bob); err != nil || got.F.Meta.ID != "F-002" {
				t.Fatalf("%+v, %v", got, err)
			}
		})
		if is.State != "new" {
			t.Errorf("%+v", is)
		}
	})
	t.Run("the source is deleted", func(t *testing.T) {
		lg, out := logs.NewRecorder()
		is := link(t, func(s *Store, dir string) {
			s.Logger = lg
			if err := os.RemoveAll(filepath.Join(dir, "engagements", eng)); err != nil {
				t.Fatal(err)
			}
		})
		if is.State != "new" || strings.Contains(out.Text(), "not linked") {
			t.Errorf("%+v\n%s", is, out.Text())
		}
	})
	t.Run("the source is archived", func(t *testing.T) {
		is := link(t, func(s *Store, _ string) {
			if err := s.Archive(eng, uDora); err != nil {
				t.Fatal(err)
			}
		})
		if is.State != "finding" || is.Ref != rtDir { // it is only read
			t.Errorf("%+v", is)
		}
	})
	t.Run("the copy cannot be read", func(t *testing.T) {
		s, dir := withEngagement(t)
		scanRetest(t, s)
		im := importRetest(t, s, nessusFile(1, "10"), uDora)
		if err := os.WriteFile(filepath.Join(dir, "engagements", "rt", "findings", rtDir, "finding.md"), []byte("no front matter"), 0o600); err != nil {
			t.Fatal(err)
		}
		is := issueOf(t, s, "10")
		if got := notSeen(t, s, is); is.Ref != rtDir || got != "-" {
			t.Errorf("%+v, not seen %q", is, got)
		}
		importRetest(t, s, nessusFile(1, "30"), uDora)
		if err := s.RemoveScan("rt", im.ID+1, uDora); err != nil {
			t.Error(err)
		}
	})
	t.Run("the copy is gone", func(t *testing.T) {
		is := link(t, func(s *Store, dir string) {
			ed := filepath.Join(dir, "engagements", "rt")
			git(t, ed, "rm", "-rq", "findings/"+rtDir)
			git(t, ed, "commit", "-qm", "drop")
		})
		if is.State != "new" {
			t.Errorf("%+v", is)
		}
	})
}

// An import that linked issues can be taken back like any other: its issues
// go, and those of an earlier one keep their finding.
func TestScanRetestRemove(t *testing.T) {
	s, _ := withEngagement(t)
	scanRetest(t, s)
	first := importRetest(t, s, nessusFile(1, "10"), uDora)
	second := importRetest(t, s, strings.ReplaceAll(nessusFile(3, "10"), "host-2", "host-7"), uDora)
	if is := issueOf(t, s, "10"); is.Assets != 3 || is.Fresh != 1 {
		t.Fatalf("both files: %+v", is)
	}
	if err := s.RemoveScan("rt", second.ID, uDora); err != nil {
		t.Fatal(err)
	}
	if is := issueOf(t, s, "10"); is.State != "finding" || is.Ref != rtDir || is.Assets != 1 || is.Fresh != 0 || notSeen(t, s, is) != "host-1 host-2" {
		t.Errorf("after the second: %+v, not seen %q", is, notSeen(t, s, is))
	}
	if err := s.RemoveScan("rt", first.ID, uDora); err != nil {
		t.Fatal(err)
	}
	if l, err := s.ScanIssues("rt", uDora); err != nil || len(l) != 0 {
		t.Errorf("after the first: %+v, %v", l, err)
	}
	if ref, err := s.Finding("rt", rtDir); err != nil || len(ref.F.Meta.Assets) != 3 {
		t.Errorf("the copy: %v", err)
	}
	// a finding that was made of an issue in the retest keeps it
	im := importRetest(t, s, nessusFile(1, "20"), uDora)
	if _, err := s.DraftScanIssues("rt", []int64{issueOf(t, s, "20").ID}, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveScan("rt", im.ID, uDora); err != nil {
		t.Fatal(err)
	}
	if is := issueOf(t, s, "20"); is.State != "finding" || is.Assets != 1 {
		t.Errorf("a draft's issue: %+v", is)
	}
}

// What a person did with a linked issue outlives the removal of an import: the
// assets they put into the finding, and those they took out of it.
func TestScanRetestRemoveKeeps(t *testing.T) {
	add := func(t *testing.T, s *Store) {
		t.Helper()
		got, err := s.AddScanAssets("rt", []int64{issueOf(t, s, "10").ID}, uDora)
		if err != nil || len(got) != 1 || got[0].Err != nil {
			t.Fatalf("%+v, %v", got, err)
		}
	}
	remove := func(t *testing.T, s *Store, im ScanImport) {
		t.Helper()
		if err := s.RemoveScan("rt", im.ID, uDora); err != nil {
			t.Fatal(err)
		}
	}
	more := func(host string) string { return strings.ReplaceAll(nessusFile(3, "10"), "host-2", host) }
	t.Run("added", func(t *testing.T) {
		s, _ := withEngagement(t)
		scanRetest(t, s)
		importRetest(t, s, nessusFile(1, "10"), uDora)
		im := importRetest(t, s, more("host-7"), uDora)
		add(t, s)
		remove(t, s, im)
		if is := issueOf(t, s, "10"); is.Ref != rtDir || is.Assets != 3 || is.Fresh != 0 || notSeen(t, s, is) != "host-2" {
			t.Errorf("%+v, not seen %q", is, notSeen(t, s, is))
		}
	})
	t.Run("added to an issue the import brought", func(t *testing.T) {
		s, _ := withEngagement(t)
		scanRetest(t, s)
		im := importRetest(t, s, more("host-7"), uDora)
		add(t, s)
		remove(t, s, im)
		if is := issueOf(t, s, "10"); is.Ref != rtDir || is.Assets != 3 || is.Fresh != 0 {
			t.Errorf("%+v", is)
		}
	})
	t.Run("not added", func(t *testing.T) {
		s, _ := withEngagement(t)
		scanRetest(t, s)
		importRetest(t, s, nessusFile(1, "10"), uDora)
		importRetest(t, s, more("host-7"), uDora)
		add(t, s)
		im := importRetest(t, s, strings.ReplaceAll(nessusFile(3, "10"), "host-1", "host-8"), uDora)
		remove(t, s, im) // host-2, which the finding has, and host-8 go again
		if is := issueOf(t, s, "10"); is.Assets != 3 || is.Fresh != 0 || notSeen(t, s, is) != "host-2" {
			t.Errorf("%+v, not seen %q", is, notSeen(t, s, is))
		}
	})
	t.Run("taken out", func(t *testing.T) {
		s, _ := withEngagement(t)
		scanRetest(t, s)
		importRetest(t, s, more("host-8"), uDora)
		add(t, s)
		ref, err := s.Finding("rt", rtDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UpdateAssets("rt", rtDir, ref.F.Meta.Assets[:1], "", uDora); err != nil {
			t.Fatal(err)
		}
		remove(t, s, importRetest(t, s, nessusFile(1, "30"), uDora))
		if is := issueOf(t, s, "10"); is.Assets != 3 || is.Fresh != 0 {
			t.Errorf("%+v", is)
		}
	})
	t.Run("a host of the copy taken out", func(t *testing.T) {
		s, _ := withEngagement(t)
		scanRetest(t, s)
		importRetest(t, s, nessusFile(2, "10"), uDora)
		ref, err := s.Finding("rt", rtDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UpdateAssets("rt", rtDir, ref.F.Meta.Assets[:1], "", uDora); err != nil {
			t.Fatal(err)
		}
		remove(t, s, importRetest(t, s, nessusFile(1, "30"), uDora))
		if is := issueOf(t, s, "10"); is.Assets != 2 || is.Fresh != 0 {
			t.Errorf("%+v", is)
		}
	})
}

// Two issues in one finding are looked for together, and assets a person wrote
// in the list count, but only in the copy of a finding.
func TestScanNotSeen(t *testing.T) {
	s, _ := withEngagement(t)
	importScan(t, s, nessusFile(2, "10"))
	importScan(t, s, strings.ReplaceAll(nessusFile(2, "20"), "host-", "other-"))
	l := scanList(t, s)
	ref, err := s.MergeScanIssues(eng, []int64{l[0].ID, l[1].ID}, bPen)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateAssets(eng, ref.Dir, append(ref.F.Meta.Assets, finding.Asset{Host: "by-hand"}), "", bPen); err != nil {
		t.Fatal(err)
	}
	whileComplete(t, s, eng, "F-001", func() {
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{ref.Dir}, "", uDora); err != nil {
			t.Fatal(err)
		}
	})
	importRetest(t, s, nessusFile(1, "10", "30"), uDora)
	importRetest(t, s, strings.ReplaceAll(nessusFile(1, "20"), "host-", "other-"), uDora)
	for _, key := range []string{"10", "20"} {
		is := issueOf(t, s, key)
		if got := notSeen(t, s, is); is.Ref != ref.Dir || got != "host-1 other-1 by-hand" {
			t.Errorf("%s: %+v, not seen %q", key, is, got)
		}
	}
	id := issueOf(t, s, "30").ID
	got, err := s.DraftScanIssues("rt", []int64{id}, uDora)
	if err != nil || got[0].Err != nil {
		t.Fatalf("%+v, %v", got, err)
	}
	if err := s.UpdateAssets("rt", got[0].Ref, []finding.Asset{{Host: "x"}}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if got := notSeen(t, s, issueOf(t, s, "30")); got != "-" {
		t.Errorf("a finding of the retest's own: %q", got)
	}
	if _, ok, err := s.ScanNotSeen(eng, scanList(t, s)[0], uDora); ok || err != nil {
		t.Errorf("no retest: %v, %v", ok, err)
	}
}
