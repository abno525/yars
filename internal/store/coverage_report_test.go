package store

import (
	"slices"
	"testing"
)

// A report names the finding a merged one went into, once, through further
// merges. A duplicate made by hand stays what it is, and so does a finding that
// is gone. The file is not rewritten.
func TestReportCoverageMerged(t *testing.T) {
	s, dir := withEngagement(t)
	refs := map[string]FindingRef{}
	for _, title := range []string{"One", "Two", "Three", "Four"} {
		ref, err := s.CreateFinding(eng, title, alice)
		if err != nil {
			t.Fatal(err)
		}
		refs[title] = ref
	}
	rows := []CoverageRow{
		{Test: "WSTG-INFO-01", State: CoverageTested, Findings: []string{"F-003", "F-001", "F-002"}},
		{Test: "WSTG-INFO-02", State: CoverageTested, Findings: []string{"F-004", "F-099"}},
		{Test: "WSTG-INFO-03", State: CoverageTested, Note: "nothing found"},
	}
	if err := s.UpdateCoverage(eng, "INFO", rows, "", m17Dir); err != nil {
		t.Fatal(err)
	}
	file := coverageNow(t, dir)
	want := func(what string, ids ...[]string) {
		t.Helper()
		c, err := s.ReportCoverage(eng)
		if err != nil || len(c.Tests) != len(ids) || c.WSTG != "4.2" {
			t.Fatalf("%s: %+v %v", what, c, err)
		}
		for i, r := range c.Tests {
			if !slices.Equal(r.Findings, ids[i]) {
				t.Errorf("%s: %s names %q, want %q", what, r.Test, r.Findings, ids[i])
			}
			if r.State != rows[i].State || r.Note != rows[i].Note {
				t.Errorf("%s: %+v", what, r)
			}
		}
	}
	want("nothing merged", []string{"F-003", "F-001", "F-002"}, []string{"F-004", "F-099"}, nil)
	if err := s.Merge(eng, refs["Three"].Dir, refs["Two"].Dir, m17Dir); err != nil {
		t.Fatal(err)
	}
	want("one merge", []string{"F-002", "F-001"}, []string{"F-004", "F-099"}, nil)
	if err := s.Merge(eng, refs["Two"].Dir, refs["One"].Dir, m17Dir); err != nil {
		t.Fatal(err)
	}
	// a reason typed by hand is no merge
	if err := s.Withdraw(eng, refs["Four"].Dir, WithdrawAs{Type: "duplicate", DuplicateOf: refs["One"].Dir}, "merged into F-001", m17Dir, nil); err != nil {
		t.Fatal(err)
	}
	want("a merge on", []string{"F-001"}, []string{"F-004", "F-099"}, nil)
	if got := coverageNow(t, dir); got != file {
		t.Errorf("the file was rewritten:\n%s", got)
	}
}
