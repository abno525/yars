package index

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// Template use is counted from the findings' "template" key, across
// engagements, once per table generation.
func TestTemplateUse(t *testing.T) {
	ix, s := fixture(t)
	err := s.SaveTemplate("hsts", alice, func(*finding.Finding) (*finding.Finding, error) { return s.NewTemplate("HSTS"), nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, eng := range []string{"acme", "acme", "other"} {
		if _, err := s.CreateFindingFrom(eng, "Missing HSTS", "hsts", alice); err != nil {
			t.Fatal(err)
		}
	}
	use, err := ix.TemplateUse()
	if err != nil {
		t.Fatal(err)
	}
	if use["hsts"] != 3 || len(use) != 1 {
		t.Fatalf("use %v", use)
	}
}

// By version too, from the recorded commit; a finding without one is in the
// whole count only.
func TestTemplateUseByVersion(t *testing.T) {
	ix, s := fixture(t)
	save := func(impact string) {
		t.Helper()
		err := s.SaveTemplate("hsts", alice, func(*finding.Finding) (*finding.Finding, error) {
			f := s.NewTemplate("HSTS")
			f.SetSection("Impact", impact)
			return f, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	create := func(engs ...string) {
		t.Helper()
		for _, eng := range engs {
			if _, err := s.CreateFindingFrom(eng, "Missing HSTS", "hsts", alice); err != nil {
				t.Fatal(err)
			}
		}
	}
	save("first")
	create("acme", "acme")
	save("second")
	create("other")
	// a text that is in no commit yet: no version
	if err := os.WriteFile(filepath.Join(s.Repo().Dir, ".yars", "templates", "new.md"), []byte("---\ntitle: New\n---\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateFindingFrom("acme", "New", "new", alice); err != nil {
		t.Fatal(err)
	}
	hs, err := s.TemplateHistories()
	if err != nil {
		t.Fatal(err)
	}
	use, err := ix.TemplateUse()
	if err != nil || use["hsts"] != 3 || use["new"] != 1 {
		t.Fatalf("use %v %v", use, err)
	}
	by, err := ix.TemplateUseByVersion()
	if err != nil {
		t.Fatal(err)
	}
	if v := by["hsts"]; len(by) != 1 || len(v) != 2 || v[hs["hsts"][1].Hash] != 2 || v[hs["hsts"][0].Hash] != 1 {
		t.Fatalf("by version %v", by)
	}
	// both follow a new finding
	create("other")
	if by, _ = ix.TemplateUseByVersion(); by["hsts"][hs["hsts"][0].Hash] != 2 {
		t.Fatalf("after one more: %v", by)
	}
}
