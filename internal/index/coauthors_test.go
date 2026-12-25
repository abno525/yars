package index

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The author filter finds what somebody wrote with others too, and a value
// that is no username is no co-author.
func TestAuthorFilterCoAuthor(t *testing.T) {
	ix, s := fixture(t)
	refs, err := s.ListFindings("acme")
	if err != nil {
		t.Fatal(err)
	}
	er, err := s.EngRepo("acme")
	if err != nil {
		t.Fatal(err)
	}
	f := refs[1] // B, a draft
	if err := f.F.SetMeta("co_authors", []string{"eve", "the team"}); err != nil {
		t.Fatal(err)
	}
	if err := f.F.SetMeta("found_by", []string{"bob", "the scanner"}); err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join("findings", f.Dir, "finding.md")
	if err := os.WriteFile(filepath.Join(er.Dir, rel), f.F.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := er.Commit([]string{rel}, "co-authors", alice); err != nil {
		t.Fatal(err)
	}
	s.Invalidate("acme")
	for author, want := range map[string]string{"alice": "A,B,C", "eve": "B", "the team": "", "bob": ""} {
		rows, err := ix.Rows(Query{EngID: "acme", Author: author})
		if err != nil || titles(rows) != want {
			t.Errorf("%s: %q %v, want %q", author, titles(rows), err, want)
		}
	}
	// who found it: the named finder, else the author
	for finder, want := range map[string]string{"alice": "A,C", "bob": "B", "eve": "", "the scanner": ""} {
		rows, err := ix.Rows(Query{EngID: "acme", Finder: finder})
		if err != nil || titles(rows) != want {
			t.Errorf("found by %s: %q %v, want %q", finder, titles(rows), err, want)
		}
	}
	rows, _ := ix.Rows(Query{EngID: "acme", Author: "eve"})
	if len(rows) != 1 || rows[0].Author != "alice" || !slices.Equal(rows[0].CoAuthors, []string{"eve"}) || !slices.Equal(rows[0].Finders, []string{"bob"}) {
		t.Errorf("rows %+v", rows)
	}
}
