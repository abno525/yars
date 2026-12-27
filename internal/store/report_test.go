package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportSections(t *testing.T) {
	s, dir := withEngagement(t)
	body, err := s.ReportSection(eng, "Executive summary")
	if err != nil || body != "" {
		t.Fatalf("empty: %q %v", body, err)
	}
	if err := s.UpdateReportSection(eng, "Executive summary", "We found 5 issues.", "", alice); err != nil {
		t.Fatal(err)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|report: edit Executive summary" {
		t.Fatalf("commit %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "engagements", eng, "report", "executive-summary.md")); err != nil {
		t.Fatal(err)
	}
	body, _ = s.ReportSection(eng, "Executive summary")
	if strings.TrimSpace(body) != "We found 5 issues." {
		t.Fatalf("body %q", body)
	}
	if err := s.UpdateReportSection(eng, "Executive summary", "x", BodyHash("stale"), alice); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if err := s.UpdateReportSection(eng, "Executive summary", "## x", "", alice); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("invalid: %v", err)
	}
	if err := s.Archive(eng, m17Dir); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateReportSection(eng, "Scope", "x", "", alice); !errors.Is(err, ErrArchived) {
		t.Fatalf("archived: %v", err)
	}
}

// Save on an unchanged report section writes nothing: one that nobody wrote yet
// gets no file, and one written by hand keeps its layout.
func TestReportSectionUnchangedIsNoop(t *testing.T) {
	s, dir := withEngagement(t)
	ed := filepath.Join(dir, "engagements", eng)
	if err := os.MkdirAll(filepath.Join(ed, "report"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ed, "report", "scope.md"), []byte("\nThe web portal."), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, ed, "add", "report/scope.md")
	git(t, ed, "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qm", "by hand")
	head := last(t, dir, "%H")
	for _, c := range [][2]string{{"Methodology", ""}, {"Methodology", "\r\n"}, {"Scope", "The web portal.\r\n"}} {
		read, err := s.ReportSection(eng, c[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UpdateReportSection(eng, c[0], c[1], BodyHash(read), alice); err != nil {
			t.Fatal(err)
		}
		if got := last(t, dir, "%H"); got != head {
			t.Fatalf("%q in %s made the commit %q", c[1], c[0], last(t, dir, "%s"))
		}
	}
	if _, err := os.Lstat(filepath.Join(ed, "report", "methodology.md")); !os.IsNotExist(err) {
		t.Errorf("a file for the empty section: %v", err)
	}
	// a text that is emptied is a change
	if err := s.UpdateReportSection(eng, "Scope", "", "", alice); err != nil {
		t.Fatal(err)
	}
	if got := last(t, dir, "%s"); got != "report: edit Scope" {
		t.Errorf("commit %q", got)
	}
}

// Report sections whose names slug alike (no Latin letters, a long shared
// prefix) get files of their own; plain names keep their slug.
func TestReportFileNames(t *testing.T) {
	if ReportFile("Executive summary") != "executive-summary" {
		t.Fatalf("plain name %q", ReportFile("Executive summary"))
	}
	long := strings.Repeat("Findings by business unit and severity ", 2)
	for _, pair := range [][2]string{{"Обзор", "Риски"}, {long + "A", long + "B"}} {
		a, b := ReportFile(pair[0]), ReportFile(pair[1])
		if a == b || !ValidID(a) || !ValidID(b) || len(a) > 60 {
			t.Errorf("%q / %q -> %q / %q", pair[0], pair[1], a, b)
		}
	}
	s, _ := withEngagement(t)
	s.UpdateReportSection(eng, "Обзор", "overview", "", alice)
	s.UpdateReportSection(eng, "Риски", "risks", "", alice)
	if b, _ := s.ReportSection(eng, "Обзор"); strings.TrimSpace(b) != "overview" {
		t.Fatalf("first section %q", b)
	}
}

// A report section renamed in Admin › Structure keeps its text: the file
// moves to the new name in every engagement, archived ones too.
func TestRenameReportSections(t *testing.T) {
	s, dir := withEngagement(t)
	if err := s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateReportSection(eng, "Methodology", "OWASP.", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, m17Dir); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameReportSections(map[string]string{"Scope": "Scope and approach", "Methodology": "methodology"}, alice); err != nil {
		t.Fatal(err)
	}
	if body, _ := s.ReportSection(eng, "Scope and approach"); strings.TrimSpace(body) != "The web portal." {
		t.Fatalf("renamed %q", body)
	}
	if body, _ := s.ReportSection(eng, "Scope"); body != "" {
		t.Fatalf("old name still has %q", body)
	}
	if body, _ := s.ReportSection(eng, "methodology"); strings.TrimSpace(body) != "OWASP." {
		t.Fatalf("same slug %q", body)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|report: rename Scope to Scope and approach" {
		t.Fatalf("commit %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "engagements", eng, "report", "scope.md")); !os.IsNotExist(err) {
		t.Fatalf("old file: %v", err)
	}
}
