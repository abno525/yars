package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// The store itself holds every rule of a structure save, whoever asks for it:
// the right, the names, their users and the file it was made from. A refused
// one commits nothing.
func TestSaveStructure(t *testing.T) {
	s, dir, fd := newFinding(t)
	if err := s.UpdateSection(eng, fd, "Impact", "Data loss.", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice); err != nil {
		t.Fatal(err)
	}
	admin := config.User{Username: "ann", Role: "pentester", IsAdmin: true}
	change := func(edit func(*StructureChange)) StructureChange {
		raw, err := os.ReadFile(config.ConfigPath(dir))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		was := s.Config()
		ch := StructureChange{Was: was, Now: was, Base: BodyHash(string(raw))}
		ch.Now.Sections, ch.Now.ReportSections = slices.Clone(was.Sections), slices.Clone(was.ReportSections)
		edit(&ch)
		return ch
	}
	rename := func(names []string, o, n string) { names[slices.Index(names, o)] = n }
	drop := func(ch *StructureChange) {
		ch.Now.Sections = slices.DeleteFunc(ch.Now.Sections, func(x string) bool { return x == "Impact" })
	}
	both := func(ch *StructureChange) {
		rename(ch.Now.Sections, "Impact", "Business impact")
		rename(ch.Now.ReportSections, "Scope", "Reach")
		ch.Renames = StructureNames{Sections: map[string]string{"Impact": "Business impact"}, Reports: map[string]string{"Scope": "Reach"}}
	}

	head := last(t, dir, "%H")
	if _, err := s.SaveStructure(change(both), config.User{Username: "dan", Role: "director"}); !denied(err) {
		t.Errorf("a director: %v", err)
	}
	if _, err := s.SaveStructure(change(func(ch *StructureChange) { ch.Now.Sections = nil }), admin); err == nil {
		t.Error("a structure without sections is saved")
	}
	var used *NameInUse
	if _, err := s.SaveStructure(change(drop), admin); !errors.As(err, &used) || used.Use.Name != "Impact" {
		t.Errorf("a name in use: %v", err)
	}
	if _, err := s.SaveStructure(change(func(ch *StructureChange) { both(ch); ch.Base = "0" }), admin); !errors.Is(err, ErrConflict) {
		t.Errorf("another config.yaml: %v", err)
	}
	if now := last(t, dir, "%H"); now != head {
		t.Fatalf("a refused save committed %q", last(t, dir, "%s"))
	}

	saved, err := s.SaveStructure(change(both), admin)
	if err != nil || saved.Findings != 1 || saved.Head == "" || saved.Head == head {
		t.Fatalf("saved %+v, %v", saved, err)
	}
	if c := s.Config(); !slices.Contains(c.Sections, "Business impact") || slices.Contains(c.Sections, "Impact") {
		t.Errorf("sections in use: %q", c.Sections)
	}
	ref, err := s.Finding(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := ref.F.Section("Business impact"); body == "" {
		t.Error("the finding's section is not renamed")
	}
	if body, _ := s.ReportSection(eng, "Reach"); body == "" {
		t.Error("the report's section is not renamed")
	}
}

// saveStruct saves the structure as an admin's page does: edit changes the one
// there is.
func saveStruct(t *testing.T, s *Store, dir string, edit func(*StructureChange)) error {
	t.Helper()
	raw, err := os.ReadFile(config.ConfigPath(dir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	was := s.Config()
	ch := StructureChange{Was: was, Now: was, Base: BodyHash(string(raw))}
	edit(&ch)
	_, err = s.SaveStructure(ch, config.User{Username: "ann", Role: "pentester", IsAdmin: true})
	return err
}

// reportList is an edit for saveStruct: the report sections are names, and of
// them those in renames (old → new) had another one.
func reportList(renames map[string]string, names ...string) func(*StructureChange) {
	return func(ch *StructureChange) { ch.Now.ReportSections, ch.Renames.Reports = names, renames }
}

// Two report sections whose names have one file name are one name here too: a
// row cannot take the file of another in the save that renames or removes that
// one. A row's own name in another spelling is a rename like any other.
func TestSaveStructureReportFileOfAnotherRow(t *testing.T) {
	s, dir := withEngagement(t)
	if err := errors.Join(s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice),
		s.UpdateReportSection(eng, "Methodology", "OWASP.", "", alice)); err != nil {
		t.Fatal(err)
	}
	for what, edit := range map[string]func(*StructureChange){
		"renamed":   reportList(map[string]string{"Methodology": "Work", "Scope": "methodology"}, "methodology", "Work"),
		"removed":   reportList(map[string]string{"Scope": "Methodology."}, "Methodology."),
		"added for": reportList(map[string]string{"Methodology": "Work"}, "Scope", "Work", "METHODOLOGY"),
	} {
		if err := saveStruct(t, s, dir, edit); err == nil || !strings.Contains(err.Error(), "is still the name of another row") {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := saveStruct(t, s, dir, reportList(map[string]string{"Scope": "SCOPE"}, "SCOPE", "Methodology")); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ReportSection(eng, "SCOPE"); got != "The web portal.\n" {
		t.Errorf("the section reads %q", got)
	}
}

// A report section renamed to a name that an earlier one had keeps its own text
// in every engagement, also where it has none: what the earlier one left there
// is on no page, and only git keeps it.
func TestReportRenameToANameUsedBefore(t *testing.T) {
	s, dir := withEngagement(t)
	for id, texts := range map[string]map[string]string{
		eng:       {"Scope": "The old scope.", "Methodology": "What we agreed to test."},
		"blank":   {"Scope": "", "Methodology": "What we agreed to test."},
		"unwrit":  {"Scope": "The old scope."},
		"nothing": {},
	} {
		if id != eng {
			if err := s.CreateEngagement(Engagement{ID: id, Name: id}, alice); err != nil {
				t.Fatal(err)
			}
		}
		for name, text := range texts {
			if err := errors.Join(s.UpdateReportSection(id, name, "First.", "", alice), s.UpdateReportSection(id, name, text, "", alice)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := errors.Join(
		saveStruct(t, s, dir, reportList(nil, "Executive summary", "Methodology")),
		saveStruct(t, s, dir, reportList(map[string]string{"Methodology": "Scope"}, "Executive summary", "Scope"))); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{eng: "What we agreed to test.\n", "blank": "What we agreed to test.\n", "unwrit": "", "nothing": ""} {
		ed := filepath.Join(dir, "engagements", id)
		if got, err := s.ReportSection(id, "Scope"); err != nil || got != want {
			t.Errorf("%s: Scope reads %q, %v; want %q", id, got, err, want)
		}
		if got, _ := s.ReportSection(id, "Methodology"); got != "" {
			t.Errorf("%s: the old name still has %q", id, got)
		}
		if st := git(t, ed, "status", "--porcelain", "--untracked-files=all"); st != "" {
			t.Errorf("%s: not committed: %s", id, st)
		}
		if id == "nothing" {
			continue
		}
		if got := logOf(t, ed, "%an|%s"); got != "ann|report: rename Methodology to Scope" {
			t.Errorf("%s: commit %q", id, got)
		}
		if id != "blank" {
			if got := git(t, ed, "show", "HEAD^:report/scope.md"); got != "The old scope." {
				t.Errorf("%s: git has %q", id, got)
			}
		}
	}
}

// A rename of the report sections that stops in one engagement goes on in the
// others and in the findings, and is said. Renamed back, the section has its
// text again everywhere, also where the rename had stopped.
func TestReportRenameStopped(t *testing.T) {
	s, dir, fd := newFinding(t)
	if err := errors.Join(s.CreateEngagement(Engagement{ID: "beta", Name: "Beta"}, alice),
		s.UpdateSection(eng, fd, "Impact", "Data loss.", "", alice),
		s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice),
		s.UpdateReportSection("beta", "Scope", "The mobile app.", "", alice)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{eng, "beta"} { // each stops once
		lock := filepath.Join(dir, "engagements", id, ".git", "index.lock")
		if err := os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		err := saveStruct(t, s, dir, reportList(map[string]string{"Scope": "Reach"}, "Executive summary", "Reach"))
		var stopped *RenameStopped
		var at *PlaceError
		if !errors.As(err, &stopped) || !errors.As(err, &at) || at.Eng != id {
			t.Fatalf("%s: %v", id, err)
		}
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
		// another save between, as an admin makes who looks for the cause
		if err := errors.Join(
			saveStruct(t, s, dir, reportList(nil, "Reach", "Executive summary")),
			saveStruct(t, s, dir, reportList(map[string]string{"Reach": "Scope"}, "Scope", "Executive summary"))); err != nil {
			t.Fatal(err)
		}
		for id, want := range map[string]string{eng: "The web portal.\n", "beta": "The mobile app.\n"} {
			if got, _ := s.ReportSection(id, "Scope"); got != want {
				t.Errorf("%s renamed back reads %q", id, got)
			}
		}
	}

	lock := filepath.Join(dir, "engagements", "beta", ".git", "index.lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := saveStruct(t, s, dir, func(ch *StructureChange) {
		reportList(map[string]string{"Scope": "Reach"}, "Executive summary", "Reach")(ch)
		ch.Now.Sections = []string{"Description", "Business impact"}
		ch.Renames.Sections = map[string]string{"Impact": "Business impact"}
	})
	var stopped *RenameStopped
	if !errors.As(err, &stopped) {
		t.Fatalf("the report stops: %v", err)
	}
	if got, _ := load(t, s, fd).F.Section("Business impact"); SectionText(got) != "Data loss." {
		t.Errorf("the finding's section reads %q", got)
	}
}
