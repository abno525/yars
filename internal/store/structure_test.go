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

// A report section that has text in an engagement, an archived one too, is not
// taken off the list: the text would be on no page and in no report. An empty one
// is, and so is one whose file another row of the list has.
func TestReportSectionInUse(t *testing.T) {
	s, dir := withEngagement(t)
	if err := errors.Join(s.CreateEngagement(Engagement{ID: "beta", Name: "Beta"}, alice),
		s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice),
		s.UpdateReportSection("beta", "Scope", "The mobile app.", "", alice),
		s.UpdateReportSection("beta", "Methodology", "OWASP.", "", alice), s.UpdateReportSection("beta", "Methodology", " \n\n ", "", alice),
		s.Archive("beta", uDora)); err != nil {
		t.Fatal(err)
	}
	main := mainLast(t, dir, "%H")
	for what, edit := range map[string]func(*StructureChange){
		"taken off":                    reportList(nil, "Executive summary", "Methodology"),
		"with another in its place":    reportList(nil, "Executive summary", "Methodology", "Reach"),
		"while another one is renamed": reportList(map[string]string{"Methodology": "Approach"}, "Executive summary", "Approach"),
	} {
		var used *NameInUse
		if err := saveStruct(t, s, dir, edit); !errors.As(err, &used) || err.Error() != `report section "Scope" is still used by: engagement `+eng+`, engagement beta. Change those engagements first, then remove the name.` {
			t.Errorf("%s: %v", what, err)
		}
	}
	if mainLast(t, dir, "%H") != main {
		t.Error("a refused save made a commit")
	}
	// Methodology has a file in beta, and blanks in it: the Report tab shows none
	if err := saveStruct(t, s, dir, reportList(nil, "Executive summary", "SCOPE")); err != nil {
		t.Fatal(err)
	}
	reads(t, s, eng, "SCOPE", "The web portal.\n")
	if err := errors.Join(s.UpdateReportSection(eng, "SCOPE", "", "", alice), s.Unarchive("beta", uDora), s.UpdateReportSection("beta", "SCOPE", "", "", alice),
		saveStruct(t, s, dir, reportList(nil, "Executive summary"))); err != nil {
		t.Fatal(err)
	}
}

// A save can wait for the main repository, behind a backup for example. What is
// written meanwhile under a name it takes off is in use too.
func TestNameInUseWhenTheMainLockIsFree(t *testing.T) {
	s, dir, fd := newFinding(t)
	for what, c := range map[string]struct {
		write func() error
		edit  func(*StructureChange)
	}{
		"a report section": {func() error { return s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice) },
			reportList(nil, "Executive summary")},
		"a section": {func() error { return s.UpdateSection(eng, fd, "Impact", "Data loss.", "", alice) },
			func(ch *StructureChange) { ch.Now.Sections = []string{"Description"} }},
	} {
		main := mainLast(t, dir, "%H")
		unlock := s.LockMain()
		done := make(chan error, 1)
		go func() { done <- saveStruct(t, s, dir, c.edit) }()
		untilWait(t, s, unlock, 1)
		werr := c.write()
		unlock()
		var used *NameInUse
		if err := <-done; !errors.As(err, &used) || werr != nil || mainLast(t, dir, "%H") != main {
			t.Errorf("%s: %v (%v)", what, err, werr)
		}
	}
}

// The other way round, a text waits for its engagement while its section is taken
// off the list: it is refused, for no page would show it.
func TestReportSectionTakenOffMeanwhile(t *testing.T) {
	s, dir := withEngagement(t)
	unlock := s.LockEngagement(eng)
	done := make(chan error, 1)
	go func() { done <- s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice) }()
	untilWaiting(t, s, unlock, done)
	serr := saveStruct(t, s, dir, reportList(nil, "Executive summary"))
	unlock()
	if err := <-done; !denied(err) || err.Error() != `not saved: there is no report section "Scope" any more` || serr != nil {
		t.Errorf("%v (%v)", err, serr)
	}
	reads(t, s, eng, "Scope", "")
}

// A page that is out of date is refused as that, and not for a name it never
// showed.
func TestSaveStructureOutOfDate(t *testing.T) {
	s, dir := withEngagement(t)
	names := slices.Clone(s.Config().ReportSections)
	if err := errors.Join(saveStruct(t, s, dir, reportList(nil, append(slices.Clone(names), "Tools")...)),
		s.UpdateReportSection(eng, "Tools", "Burp.", "", alice)); err != nil {
		t.Fatal(err)
	}
	for what, to := range map[string]string{"taken off": "", "beside a rename": "Reach", "the new name of a row": "Tools"} {
		err := saveStruct(t, s, dir, func(ch *StructureChange) {
			reportList(nil, names...)(ch)
			if to != "" {
				reportList(map[string]string{"Scope": to}, "Executive summary", to, "Methodology", "Limitations")(ch)
			}
			ch.Base = BodyHash("")
		})
		if !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", what, err)
		}
	}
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
		if err := saveStruct(t, s, dir, edit); err == nil || !strings.Contains(err.Error(), "is still another row's name") {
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

// A report section renamed to a name that an emptied one had (blanks count as
// none) keeps its own text in every engagement, also where it has none.
func TestReportRenameToANameUsedBefore(t *testing.T) {
	s, dir := withEngagement(t)
	for id, names := range map[string][]string{eng: {"Scope", "Methodology"}, "unwrit": {"Scope"}, "nothing": nil} {
		if id != eng {
			if err := s.CreateEngagement(Engagement{ID: id, Name: id}, alice); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range names {
			if err := s.UpdateReportSection(id, name, "What we agreed to test.", "", alice); err != nil {
				t.Fatal(err)
			}
		}
		if names != nil {
			if err := s.UpdateReportSection(id, "Scope", " ", "", alice); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := errors.Join(
		saveStruct(t, s, dir, reportList(nil, "Executive summary", "Methodology")),
		saveStruct(t, s, dir, reportList(map[string]string{"Methodology": "Scope"}, "Executive summary", "Scope"))); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]struct{ text, commit string }{
		eng:       {"What we agreed to test.\n", "ann|report: rename Methodology to Scope"},
		"unwrit":  {" \n", "alice|report: edit Scope"},
		"nothing": {"", "alice|engagement nothing: create"},
	} {
		ed := repoOf(dir, id)
		reads(t, s, id, "Scope", want.text)
		reads(t, s, id, "Methodology", "")
		wantClean(t, ed)
		if got := logOf(t, ed, "%an|%s"); got != want.commit {
			t.Errorf("%s: commit %q", id, got)
		}
	}
}

// textByHand puts a text under the name of a report section, as somebody does on
// the server: the store takes none for a name that is not on the list.
func textByHand(t *testing.T, dir, name, text string) {
	t.Helper()
	p := filepath.Join(dir, reportPath(eng, name))
	if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(text), 0o600)); err != nil {
		t.Fatal(err)
	}
}

// A text that somebody put under a name of no row, on the server, refuses the
// rename of a section to that name and stays.
func TestReportRenameToANameWithTextByHand(t *testing.T) {
	s, dir := withEngagement(t)
	if err := saveStruct(t, s, dir, reportList(nil, "Executive summary", "Methodology")); err != nil {
		t.Fatal(err)
	}
	textByHand(t, dir, "Scope", "The old scope.\n")
	refusedAt(t, s, dir, eng, "Scope", reportList(map[string]string{"Methodology": "Scope"}, "Executive summary", "Scope"))
	reads(t, s, eng, "Scope", "The old scope.\n")
}

// The text of a report section that a stop left in no commit is renamed with its
// section like any other.
func TestReportRenameOfTextInNoCommit(t *testing.T) {
	s, dir := withEngagement(t)
	textByHand(t, dir, "Scope", "The web portal.\n")
	if err := errors.Join(
		saveStruct(t, s, dir, reportList(nil, "Scope")),
		saveStruct(t, s, dir, reportList(map[string]string{"Scope": "Reach"}, "Reach"))); err != nil {
		t.Fatal(err)
	}
	reads(t, s, eng, "Reach", "The web portal.\n")
	reads(t, s, eng, "Scope", "")
	wantClean(t, repoOf(dir, eng))
	if got := logOf(t, repoOf(dir, eng), "%an|%s"); got != "ann|report: rename Scope to Reach" {
		t.Errorf("commit %q", got)
	}
}

// reads checks the text of report section name in engagement id.
func reads(t *testing.T, s *Store, id, name, want string) {
	t.Helper()
	if got, err := s.ReportSection(id, name); err != nil || got != want {
		t.Errorf("%s: %s reads %q, %v; want %q", id, name, got, err, want)
	}
}

// refusedAt checks that a save of the structure is refused for the text that
// engagement id still has under name, and that it saves nothing.
func refusedAt(t *testing.T, s *Store, dir, id, name string, edit func(*StructureChange)) {
	t.Helper()
	main, head := mainLast(t, dir, "%H"), logOf(t, repoOf(dir, id), "%H")
	err := saveStruct(t, s, dir, edit)
	var at *PlaceError
	var stopped *RenameStopped
	if !errors.As(err, &at) || at.Eng != id || errors.As(err, &stopped) || !strings.Contains(err.Error(), name+" still has text") {
		t.Errorf("%s has text under %s: %v", id, name, err)
	}
	if mainLast(t, dir, "%H") != main || logOf(t, repoOf(dir, id), "%H") != head {
		t.Errorf("%s has text under %s: the refused save made a commit", id, name)
	}
}

// A rename to a name used before that stops at an engagement leaves the section
// its own text there: renamed back, and forth again, the section reads the same.
func TestReportRenameToANameUsedBeforeStops(t *testing.T) {
	s, dir := withEngagement(t)
	const text = "What we agreed to test.\n"
	if err := errors.Join(s.UpdateReportSection(eng, "Scope", "The old scope.", "", alice), s.UpdateReportSection(eng, "Scope", "", "", alice),
		s.UpdateReportSection(eng, "Methodology", text, "", alice),
		saveStruct(t, s, dir, reportList(nil, "Executive summary", "Methodology"))); err != nil {
		t.Fatal(err)
	}
	rename := func(o, n string) error {
		return saveStruct(t, s, dir, reportList(map[string]string{o: n}, "Executive summary", n))
	}
	undo := lockIndex(t, repoOf(dir, eng))
	err := rename("Methodology", "Scope")
	var at *PlaceError
	var stopped *RenameStopped
	if !errors.As(err, &at) || at.Eng != eng || !errors.As(err, &stopped) || !slices.Contains(s.Config().ReportSections, "Scope") {
		t.Fatalf("%v; the report sections are %q", err, s.Config().ReportSections)
	}
	reads(t, s, eng, "Methodology", text)
	undo()
	for _, r := range [][2]string{{"Scope", "Methodology"}, {"Methodology", "Scope"}, {"Scope", "Methodology"}} {
		if err := rename(r[0], r[1]); err != nil {
			t.Fatal(err)
		}
		reads(t, s, eng, r[1], text)
		reads(t, s, eng, r[0], "")
	}
	wantClean(t, repoOf(dir, eng))
}

// Where a rename stopped, the section's text is still under its old name. The
// section gets it back with that name, also after another rename. Another
// section cannot take the name before somebody has seen the text and emptied it:
// added as a row the page shows it, and the row stays while it has the text.
func TestReportRenameKeepsWhatAStopLeft(t *testing.T) {
	s, dir := withEngagement(t)
	if err := errors.Join(s.CreateEngagement(Engagement{ID: "beta", Name: "Beta"}, alice),
		s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice),
		s.UpdateReportSection("beta", "Scope", "The mobile app.", "", alice),
		s.UpdateReportSection(eng, "Methodology", "OWASP.", "", alice)); err != nil {
		t.Fatal(err)
	}
	save := func(renames map[string]string, names ...string) {
		t.Helper()
		if err := saveStruct(t, s, dir, reportList(renames, names...)); err != nil {
			t.Fatal(err)
		}
	}
	stop := func() {
		t.Helper()
		defer lockIndex(t, repoOf(dir, "beta"))()
		var stopped *RenameStopped
		if err := saveStruct(t, s, dir, reportList(map[string]string{"Scope": "Reach"}, "Reach", "Methodology")); !errors.As(err, &stopped) {
			t.Fatalf("the rename does not stop: %v", err)
		}
	}
	stop()
	save(map[string]string{"Reach": "Extent"}, "Extent", "Methodology")
	save(map[string]string{"Extent": "Scope"}, "Scope", "Methodology")
	reads(t, s, eng, "Scope", "The web portal.\n")
	reads(t, s, "beta", "Scope", "The mobile app.\n")

	stop()
	other := reportList(map[string]string{"Methodology": "Scope"}, "Reach", "Scope")
	refusedAt(t, s, dir, "beta", "Scope", other) // Methodology has no text there
	if err := s.UpdateReportSection("beta", "Methodology", "OWASP MASVS.", "", alice); err != nil {
		t.Fatal(err)
	}
	refusedAt(t, s, dir, "beta", "Scope", other)
	save(nil, "Reach", "Methodology", "Scope")
	reads(t, s, "beta", "Scope", "The mobile app.\n")
	var used *NameInUse
	if err := saveStruct(t, s, dir, reportList(nil, "Reach", "Methodology")); !errors.As(err, &used) || !slices.Equal(used.Use.Findings, []string{"engagement beta"}) {
		t.Errorf("taken off with its text: %v", err)
	}
	if err := s.UpdateReportSection("beta", "Scope", "", "", alice); err != nil {
		t.Fatal(err)
	}
	save(nil, "Reach", "Methodology")
	save(map[string]string{"Methodology": "Scope"}, "Reach", "Scope")
	reads(t, s, eng, "Scope", "OWASP.\n")
	reads(t, s, "beta", "Scope", "OWASP MASVS.\n")
}

// A section that takes an earlier name back and has text under both names is
// refused: neither text goes without a word.
func TestReportRenameBackTextUnderBoth(t *testing.T) {
	s, dir := withEngagement(t)
	list := func(o, n string) func(*StructureChange) {
		return reportList(map[string]string{o: n}, "Executive summary", n)
	}
	if err := s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice); err != nil {
		t.Fatal(err)
	}
	undo := lockIndex(t, repoOf(dir, eng))
	var stopped *RenameStopped
	if err := saveStruct(t, s, dir, list("Scope", "Reach")); !errors.As(err, &stopped) {
		t.Fatalf("the rename does not stop: %v", err)
	}
	undo()
	if err := s.UpdateReportSection(eng, "Reach", "Typed again.", "", alice); err != nil {
		t.Fatal(err)
	}
	refusedAt(t, s, dir, eng, "Scope", list("Reach", "Scope"))
	reads(t, s, eng, "Scope", "The web portal.\n")
	reads(t, s, eng, "Reach", "Typed again.\n")
	// emptied, the section has no text but the one under the old name
	if err := s.UpdateReportSection(eng, "Reach", "", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := saveStruct(t, s, dir, list("Reach", "Scope")); err != nil {
		t.Fatal(err)
	}
	reads(t, s, eng, "Scope", "The web portal.\n")
	if st := git(t, repoOf(dir, eng), "ls-files", "report"); st != "report/scope.md" {
		t.Errorf("the report has %q", st)
	}

	// 1.3 took off a section with its text, saved a rename to its name, and printed
	// that text. The section's own is there again with its earlier name as a row
	byHand(t, s, dir, true, "Executive summary, Methodology")
	if err := s.UpdateReportSection(eng, "Methodology", "OWASP.", "", alice); err != nil {
		t.Fatal(err)
	}
	byHand(t, s, dir, true, "Executive summary, Scope")
	refusedAt(t, s, dir, eng, "Methodology", list("Scope", "Methodology"))
	if err := errors.Join(saveStruct(t, s, dir, reportList(nil, "Executive summary", "Scope", "Methodology")),
		s.UpdateReportSection(eng, "Scope", "", "", alice),
		saveStruct(t, s, dir, reportList(nil, "Executive summary", "Methodology"))); err != nil {
		t.Fatal(err)
	}
	reads(t, s, eng, "Methodology", "OWASP.\n")
}

// byHand writes config.yaml with nothing but the report sections names (as YAML
// lists them), as somebody does on the server or an earlier version did.
func byHand(t *testing.T, s *Store, dir string, commit bool, names string) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(config.ConfigPath(dir)), 0o755),
		os.WriteFile(config.ConfigPath(dir), []byte("report_sections: ["+names+"]\n"), 0o644)); err != nil {
		t.Fatal(err)
	}
	if commit {
		git(t, dir, "add", configFile)
		git(t, dir, "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-qm", "by hand")
	}
	s.ReloadConfig() // one that cannot be read is not in use
}

// A name changed by hand in config.yaml, and back on the page: the text is still
// there, also when no commit has the change, when the page saved another one in
// between, and when the file could not be read for a time. With two names changed
// at once nobody can tell which section had the name.
func TestReportRenameByHandTakenBack(t *testing.T) {
	const names = "Executive summary, Reach, Methodology, Limitations"
	for what, c := range map[string]struct {
		edit    func(*testing.T, *Store, string)
		refused bool
	}{
		"without a commit": {edit: func(t *testing.T, s *Store, dir string) { byHand(t, s, dir, false, names) }},
		"committed with another change": {edit: func(t *testing.T, s *Store, dir string) {
			byHand(t, s, dir, false, names)
			if err := saveStruct(t, s, dir, reportList(map[string]string{"Methodology": "Approach"}, "Executive summary", "Reach", "Approach")); err != nil {
				t.Fatal(err)
			}
		}},
		"after a file that cannot be read": {edit: func(t *testing.T, s *Store, dir string) {
			byHand(t, s, dir, true, "[")
			byHand(t, s, dir, true, names)
		}},
		"two at once": {func(t *testing.T, s *Store, dir string) {
			byHand(t, s, dir, true, "Executive summary, Reach, Approach, Limitations")
		}, true},
	} {
		t.Run(what, func(t *testing.T) {
			s, dir := withEngagement(t)
			if err := s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice); err != nil {
				t.Fatal(err)
			}
			c.edit(t, s, dir)
			back := reportList(map[string]string{"Reach": "Scope"}, "Scope", "Limitations")
			if c.refused {
				refusedAt(t, s, dir, eng, "Scope", back)
			} else if err := saveStruct(t, s, dir, back); err != nil {
				t.Fatal(err)
			}
			reads(t, s, eng, "Scope", "The web portal.\n")
		})
	}
}

// The lists alone do not tell a name that was taken off from one whose row took
// the name of another: 1.3 saved Methodology removed and Scope renamed to it as
// a list without Scope. So no section gets a text after such a change. The name
// added as a row has its text again.
func TestReportRenameAfterANameLeftByHand(t *testing.T) {
	s, dir := withEngagement(t)
	if err := errors.Join(s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice),
		s.UpdateReportSection(eng, "Methodology", "OWASP.", "", alice)); err != nil {
		t.Fatal(err)
	}
	byHand(t, s, dir, true, "Executive summary, Methodology, Limitations")
	refusedAt(t, s, dir, eng, "Scope", reportList(map[string]string{"Methodology": "Scope"}, "Executive summary", "Scope", "Limitations"))
	refusedAt(t, s, dir, eng, "Scope", reportList(map[string]string{"Limitations": "Scope"}, "Executive summary", "Methodology", "Scope"))
	if err := saveStruct(t, s, dir, reportList(nil, "Executive summary", "Scope", "Methodology", "Limitations")); err != nil {
		t.Fatal(err)
	}
	reads(t, s, eng, "Methodology", "OWASP.\n")
	reads(t, s, eng, "Scope", "The web portal.\n")
}

// One save can change several names, and the text under each stays the text of
// the section that had it: no other one gets it by a rename, not with a name in
// between, not after a stop, and not when it came in that same save. The section
// itself has it back with its name.
func TestReportRenameAfterASaveOfSeveralNames(t *testing.T) {
	const scope, method = "The web portal.\n", "OWASP.\n"
	for what, c := range map[string]struct {
		texts   map[string]string
		renames map[string]string
		names   []string
		stops   bool
		back    map[string]string
	}{
		"one renamed, one taken off": {map[string]string{"Methodology": method},
			map[string]string{"Scope": "Reach"}, []string{"Reach"}, false, map[string]string{"Reach": "Scope"}},
		"one renamed, one taken off, and it stops": {map[string]string{"Scope": scope, "Methodology": method},
			map[string]string{"Scope": "Reach"}, []string{"Reach"}, true, map[string]string{"Reach": "Scope"}},
		"both renamed, and it stops": {map[string]string{"Scope": scope, "Methodology": method},
			map[string]string{"Scope": "Reach", "Methodology": "Approach"}, []string{"Reach", "Approach"}, true, map[string]string{"Reach": "Scope", "Approach": "Methodology"}},
		"one added, one taken off": {map[string]string{"Scope": scope, "Methodology": method},
			nil, []string{"Scope", "Reach"}, false, nil},
	} {
		t.Run(what, func(t *testing.T) {
			s, dir := withEngagement(t)
			if err := saveStruct(t, s, dir, reportList(nil, "Scope", "Methodology")); err != nil {
				t.Fatal(err)
			}
			// a section with a text does not leave the list: one that does gets it
			// after, by hand
			write := func(after bool) {
				t.Helper()
				for name, text := range c.texts {
					_, renamed := c.renames[name]
					if left := !renamed && !slices.Contains(c.names, name); left != after {
						continue
					}
					if after {
						textByHand(t, dir, name, text)
						commitIn(t, s, dir, eng, "by hand")
					} else if err := s.UpdateReportSection(eng, name, text, "", alice); err != nil {
						t.Fatal(err)
					}
				}
			}
			write(false)
			undo := func() {}
			if c.stops {
				undo = lockIndex(t, repoOf(dir, eng))
			}
			var stopped *RenameStopped
			if err := saveStruct(t, s, dir, reportList(c.renames, c.names...)); errors.As(err, &stopped) != c.stops || err != nil && !c.stops {
				t.Fatal(err)
			}
			undo()
			write(true)

			names := slices.Clone(c.names)
			names[slices.Index(names, "Reach")] = "Methodology"
			refusedAt(t, s, dir, eng, "Methodology", reportList(map[string]string{"Reach": "Methodology"}, names...))
			reads(t, s, eng, "Methodology", method)
			if c.back == nil {
				return
			}
			names = nil
			for _, x := range c.names {
				names = append(names, c.back[x])
			}
			if err := saveStruct(t, s, dir, reportList(c.back, names...)); err != nil {
				t.Fatal(err)
			}
			reads(t, s, eng, "Scope", c.texts["Scope"])
			reads(t, s, eng, "Methodology", method)
		})
	}
}

// The commit of a save that changes the report sections says what they were and
// which of them it renames, for the next save. The audit log has its subject.
func TestSaveStructureSaysTheReportRenames(t *testing.T) {
	s, dir := withEngagement(t)
	const subject = "config: report structure"
	for _, c := range []struct {
		edit func(*StructureChange)
		want string
	}{
		{reportList(map[string]string{"Scope": "Reach"}, "Executive summary", "Reach", "Tools"),
			subject + "\n\nReport-Sections-Before: executive-summary scope>reach methodology limitations"},
		{func(ch *StructureChange) { ch.Now.DetailsRows = []string{"Location"} }, subject},
	} {
		if err := saveStruct(t, s, dir, c.edit); err != nil {
			t.Fatal(err)
		}
		if got := mainLast(t, dir, "%B"); strings.TrimSpace(got) != c.want {
			t.Errorf("commit %q, want %q", got, c.want)
		}
		if l, err := s.db.AuditLog(1); err != nil || len(l) != 1 || l[0].Detail != subject {
			t.Errorf("audit %+v, %v", l, err)
		}
	}
}

// A text under a name that no list ever had is not deleted: nobody knows whose
// it is.
func TestReportRenameToANameNoListHad(t *testing.T) {
	s, dir := withEngagement(t)
	textByHand(t, dir, "Tools", "Written by hand.\n")
	commitIn(t, s, dir, eng, "by hand")
	refusedAt(t, s, dir, eng, "Tools", reportList(map[string]string{"Methodology": "Tools"}, "Executive summary", "Tools"))
	reads(t, s, eng, "Tools", "Written by hand.\n")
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
