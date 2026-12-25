package store

import (
	"errors"
	"os"
	"slices"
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
