package store

import (
	"os"
	"path/filepath"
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

// F-1 typed for F-001 is that finding in a report, once in a row, and follows
// its merge. The file keeps what was typed. Where another finding has the ID
// just as it was typed, it is that one.
func TestReportCoverageOtherZeros(t *testing.T) {
	s, dir := withEngagement(t)
	var dirs []string
	for _, title := range []string{"One", "Two", "Three"} {
		ref, err := s.CreateFinding(eng, title, alice)
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, ref.Dir)
	}
	rows := []CoverageRow{{Test: "WSTG-INFO-01", State: CoverageTested, Findings: []string{"F-1", "F-0002", "F-001", "F-03", "F-9"}}}
	if err := s.UpdateCoverage(eng, "INFO", rows, "", m17Dir); err != nil {
		t.Fatal(err)
	}
	want := func(what string, ids ...string) {
		t.Helper()
		if c, err := s.ReportCoverage(eng); err != nil || len(c.Tests) != 1 || !slices.Equal(c.Tests[0].Findings, ids) {
			t.Errorf("%s: %+v %v, want %q", what, c, err, ids)
		}
	}
	want("nothing merged", "F-001", "F-002", "F-003", "F-9")
	if err := s.Merge(eng, dirs[1], dirs[2], m17Dir); err != nil {
		t.Fatal(err)
	}
	want("a merge", "F-001", "F-003", "F-9")
	if c, err := s.Coverage(eng); err != nil || !sameCoverage(c.Tests, rows) {
		t.Errorf("the file has %+v %v", c, err)
	}
	p := filepath.Join(folderIn(dir, eng, "F-1-short"), "finding.md")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("---\nid: F-1\ntitle: Short\nauthor: alice\n---\n\n## Description\n\nx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	want("with a finding F-1", "F-1", "F-003", "F-001", "F-9")
}
