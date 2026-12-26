package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// commitCount counts the commits of the test engagement's repository.
func commitCount(t *testing.T, dir string) int {
	t.Helper()
	n, err := strconv.Atoi(git(t, filepath.Join(dir, "engagements", eng), "rev-list", "--count", "HEAD"))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Save all: the parts of a finding its editors change are written in one
// commit, each checked against its own bases, and the commit names them.
func TestEditPartsOneCommit(t *testing.T) {
	s, dir, fd := newFinding(t)
	ref := load(t, s, fd)
	m := ref.F.Meta
	impact, _ := ref.F.Section("Impact")
	before := commitCount(t, dir)
	vec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	err := s.EditParts(eng, fd, []Part{
		TitleEdit{Title: " Blind SQL injection ", Base: TitleHash(m)},
		DetailsEdit{Values: map[string]string{"Location": "/login"}, Bases: map[string]string{"Location": RowHash("")}},
		AssetsEdit{Rows: []finding.Asset{{Host: "app.example"}}, Base: AssetsHash(m)},
		CVSSChange{Vector: &vec, Table: CVSSHash(m)},
		SectionEdit{Name: "Impact", Body: "Database read", Base: BodyHash(impact)},
	}, bob)
	if err != nil {
		t.Fatal(err)
	}
	if n := commitCount(t, dir); n != before+1 {
		t.Fatalf("%d commits, want %d", n-before, 1)
	}
	if got := last(t, dir, "%an|%s"); got != "bob|F-001: edit title, edit details, edit assets, set CVSS 9.8, edit Impact" {
		t.Fatalf("commit %q", got)
	}
	now := load(t, s, fd)
	body, _ := now.F.Section("Impact")
	if nm := now.F.Meta; nm.Title != "Blind SQL injection" || nm.Details["Location"] != "/login" || len(nm.Assets) != 1 || nm.Assets[0].Host != "app.example" ||
		nm.CVSS != vec || nm.Severity != "critical" || strings.TrimSpace(body) != "Database read" || now.Dir != fd {
		t.Fatalf("stored %+v, Impact %q", nm, body)
	}
}

// One refused part writes nothing: the refusals come back together by the
// part's place, a conflict among them is found by errors.Is, and the parts
// that would have been written are not.
func TestEditPartsRefusedWritesNothing(t *testing.T) {
	s, dir, fd := newFinding(t)
	ref := load(t, s, fd)
	m := ref.F.Meta
	impact, _ := ref.F.Section("Impact")
	if err := s.UpdateSection(eng, fd, "Impact", "bob's text", "", bob); err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	err := s.EditParts(eng, fd, []Part{
		TitleEdit{Title: "Mine", Base: TitleHash(m)},
		SectionEdit{Name: "Impact", Body: "alice's text", Base: BodyHash(impact)},
		AssetsEdit{Rows: []finding.Asset{{Host: "app.example", Port: "99999"}}, Base: AssetsHash(m)},
	}, alice)
	var pe PartErrors
	if !errors.As(err, &pe) || len(pe) != 2 || !errors.Is(pe[1], ErrConflict) || !errors.Is(pe[2], ErrInvalidValue) || !errors.Is(err, ErrConflict) {
		t.Fatalf("err %v", err)
	}
	if last(t, dir, "%H") != head || load(t, s, fd).F.Meta.Title != "SQL injection" {
		t.Fatal("a refused edit wrote")
	}
	// an invalid value alone: no conflict
	err = s.EditParts(eng, fd, []Part{
		TitleEdit{Title: "Mine", Base: TitleHash(m)},
		TitleEdit{Title: "", Base: TitleHash(m)},
	}, alice)
	if !errors.As(err, &pe) || len(pe) != 1 || pe[1] == nil || errors.Is(err, ErrConflict) || !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("err %v", err)
	}
	if last(t, dir, "%H") != head {
		t.Fatal("an invalid edit wrote")
	}
}

// A part refused before it reached the store (its editor's form: a Details
// row no longer there, a vector with a metric unpicked) holds its place:
// nothing is written, and the other parts are still checked, so every
// refusal comes back together.
func TestEditPartsRefusedBefore(t *testing.T) {
	s, dir, fd := newFinding(t)
	ref := load(t, s, fd)
	m := ref.F.Meta
	impact, _ := ref.F.Section("Impact")
	if err := s.UpdateSection(eng, fd, "Impact", "bob's text", "", bob); err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	gone := fmt.Errorf("%w: Details rows changed", ErrConflict)
	err := s.EditParts(eng, fd, []Part{
		Refused{Err: gone},
		TitleEdit{Title: "Mine", Base: TitleHash(m)},
		SectionEdit{Name: "Impact", Body: "alice's text", Base: BodyHash(impact)},
	}, alice)
	var pe PartErrors
	if !errors.As(err, &pe) || len(pe) != 2 || pe[0] != gone || !errors.Is(pe[2], ErrConflict) {
		t.Fatalf("err %v", err)
	}
	if last(t, dir, "%H") != head || load(t, s, fd).F.Meta.Title != "SQL injection" {
		t.Fatal("a refused edit wrote")
	}
	// alone, with a part that would write: still nothing
	if err := s.EditParts(eng, fd, []Part{Refused{Err: ErrInvalidValue}, TitleEdit{Title: "Mine"}}, alice); !errors.Is(err, ErrInvalidValue) || last(t, dir, "%H") != head {
		t.Fatalf("err %v", err)
	}
}

// A part whose value is the stored one writes nothing, also over a base
// that no longer holds: its editor just closes. With one part changed the
// commit is that part's own.
func TestEditPartsUnchanged(t *testing.T) {
	s, dir, fd := newFinding(t)
	ref := load(t, s, fd)
	m := ref.F.Meta
	impact, _ := ref.F.Section("Impact")
	// bob wrote what alice types, while her editors were open
	if err := s.UpdateSection(eng, fd, "Impact", "Database read", "", bob); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateDetails(eng, fd, map[string]string{"Location": "/login"}, "", bob); err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	same := []Part{
		TitleEdit{Title: "SQL injection", Base: TitleHash(m)},
		SectionEdit{Name: "Impact", Body: "Database read", Base: BodyHash(impact)},
		AssetsEdit{Base: AssetsHash(m)},
		DetailsEdit{Values: map[string]string{"Location": "/login"}, Bases: map[string]string{"Location": RowHash("")}},
	}
	if err := s.EditParts(eng, fd, same, alice); err != nil {
		t.Fatal(err)
	}
	if last(t, dir, "%H") != head {
		t.Fatal("unchanged parts made a commit")
	}
	if err := s.EditParts(eng, fd, append(same, TitleEdit{Title: "New", Base: TitleHash(m)}), alice); err != nil {
		t.Fatal(err)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|F-001: edit title" {
		t.Fatalf("commit %q", got)
	}
}

// The references are a part as the assets are: written in the one commit,
// refused with the others, and left alone when nothing changed.
func TestEditPartsReferences(t *testing.T) {
	s, dir, fd := newFinding(t)
	none := ReferencesHash(load(t, s, fd).F.Meta)
	if err := s.EditParts(eng, fd, []Part{TitleEdit{Title: "Blind SQL injection"}, ReferencesEdit{Rows: []string{"cwe-89"}, Base: none}}, alice); err != nil {
		t.Fatal(err)
	}
	if got := last(t, dir, "%s"); got != "F-001: edit title, edit classification" {
		t.Fatalf("commit %q", got)
	}
	head := last(t, dir, "%H")
	// the stored list over a base that no longer holds
	if err := s.EditParts(eng, fd, []Part{ReferencesEdit{Rows: []string{"CWE-89", ""}, Base: none}}, alice); err != nil || last(t, dir, "%H") != head {
		t.Fatalf("unchanged: %v, commit %q", err, last(t, dir, "%s"))
	}
	var pe PartErrors
	err := s.EditParts(eng, fd, []Part{TitleEdit{Title: "Mine"}, ReferencesEdit{Rows: []string{"CWE-79"}, Base: none}, ReferencesEdit{Rows: []string{"x"}}}, alice)
	if !errors.As(err, &pe) || len(pe) != 2 || !errors.Is(pe[1], ErrConflict) || !errors.Is(pe[2], ErrInvalidValue) || last(t, dir, "%H") != head {
		t.Fatalf("refused: %v", err)
	}

	// an editor left as it opened
	texts := finding.Meta{References: finding.NewReferences("cwe-89", "a\nb")}
	for _, c := range []struct {
		name string
		e    ReferencesEdit
		want bool
	}{
		{"none, one empty row", ReferencesEdit{Rows: []string{""}, Base: none}, true},
		{"a row more", ReferencesEdit{Rows: []string{"CWE-89"}, Base: none}, false},
		{"texts that are no IDs", ReferencesEdit{Rows: []string{"cwe-89", "ab"}, Base: ReferencesHash(texts)}, true},
		{"one of them changed", ReferencesEdit{Rows: []string{"cwe-89", "b"}, Base: ReferencesHash(texts)}, false},
		{"no base", ReferencesEdit{}, false},
	} {
		if got := c.e.AsRead(); got != c.want {
			t.Errorf("%s: as read %v", c.name, got)
		}
	}
}

// A section the file lacks is stored empty (the page shows it as "—"): an
// empty text for it writes nothing, so no heading is added and no sign-off
// is voided. A text in it is written.
func TestEditPartsAbsentSectionEmpty(t *testing.T) {
	s, dir, fd := newFinding(t)
	if _, ok := load(t, s, fd).F.Section("Proof"); ok {
		t.Fatal("the finding has Proof")
	}
	head := last(t, dir, "%H")
	for _, body := range []string{"", "\r\n", "\n\n"} {
		for _, base := range []string{BodyHash(""), ""} {
			if err := s.EditParts(eng, fd, []Part{SectionEdit{Name: "Proof", Body: body, Base: base}}, alice); err != nil {
				t.Fatal(err)
			}
			if last(t, dir, "%H") != head {
				t.Fatalf("%q over %q: commit %q", body, base, last(t, dir, "%s"))
			}
		}
	}
	if err := s.EditParts(eng, fd, []Part{SectionEdit{Name: "Proof", Body: "Screenshot 1", Base: BodyHash("")}}, alice); err != nil {
		t.Fatal(err)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|F-001: edit Proof" {
		t.Fatalf("commit %q", got)
	}
}
