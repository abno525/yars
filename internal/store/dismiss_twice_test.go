package store

import (
	"errors"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// A result that is dismissed is not dismissed again: who did it and why
// stay, and no second row is written. A restore of a result that is not
// there is refused, one of a result that counts already is not.
func TestDismissTwice(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, checkRules)
	checked(t, s, fd)
	if err := s.DismissWhy(eng, fd, "no-sql", "title", "SQL", "first reason", uBob); err != nil {
		t.Fatal(err)
	}
	if err := s.DismissWhy(eng, fd, "no-sql", "title", "SQL", "second reason", uDora); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "dismissed already") {
		t.Fatalf("a second dismissal: %v", err)
	}
	ds, err := s.Dismissals(eng, load(t, s, fd).F.Meta.ID)
	if d := ds[db.DismissKey("no-sql", ViolationHash("title", "SQL"))]; err != nil || d.By != "bob" || d.Reason != "first reason" {
		t.Fatalf("dismissals %+v %v", ds, err)
	}
	if l := checkAudit(t, s); len(l) != 1 {
		t.Fatalf("audit %+v", l)
	}
	for _, c := range [][3]string{{"no-sql", "title", "SQLX"}, {"no-sql", "", "SQLX"}, {"no-sql", "section:Impact", "SQL"}, {"nope", "", ""}} {
		if err := s.Undismiss(eng, fd, c[0], c[1], c[2], uBob); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("restore %q: %v", c, err)
		}
	}
	for range 2 {
		if err := s.Undismiss(eng, fd, "no-sql", "title", "SQL", uBob); err != nil {
			t.Fatal(err)
		}
	}
}

// A result without a quote is found by its rule in its one place too; in
// several the caller names the place.
func TestDismissFindsThePlaceWithoutAQuote(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: one\n  check: not-empty\n  target: section:Impact\n  message: empty\n"+
		"- id: many\n  check: not-empty\n  target: sections\n  message: empty\n"+
		"- id: tee\n  target: section:Description\n  regex_forbid: 'T\\d+'\n  message: no T numbers\n")
	for sec, body := range map[string]string{"Impact": "", "Remediation": "", "Description": "T1 T2 T3 T4 T5 T6 T7 T8 T9 T10 T11 T12 T13 T14 T15 T16 T17 T18 T19 T20 T21 T22"} {
		if err := s.UpdateSection(eng, fd, sec, body, "", alice); err != nil {
			t.Fatal(err)
		}
	}
	checked(t, s, fd)
	fid := load(t, s, fd).F.Meta.ID
	if err := s.DismissWhy(eng, fd, "one", "", "", "fine", uBob); err != nil {
		t.Fatal(err)
	}
	ds, _ := s.Dismissals(eng, fid)
	if _, ok := ds[db.DismissKey("one", ViolationHash("section:Impact", ""))]; !ok || len(ds) != 1 {
		t.Fatalf("dismissals %+v", ds)
	}
	if err := s.Undismiss(eng, fd, "one", "", "", uBob); err != nil {
		t.Fatal(err)
	}
	if ds, _ := s.Dismissals(eng, fid); len(ds) != 0 {
		t.Fatalf("not restored: %+v", ds)
	}
	if err := s.DismissWhy(eng, fd, "many", "", "", "fine", uBob); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "name the place") {
		t.Fatalf("several places: %v", err)
	}
	// a forgotten quote is not the row that counts the rest
	if err := s.DismissWhy(eng, fd, "tee", "", "", "fine", uBob); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "no violation tee without a quote") {
		t.Fatalf("no quote: %v", err)
	}
}
