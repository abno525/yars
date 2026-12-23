package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// SectionsOf reads a finding's sections by its exact folder, with no
// database and no engagement.yaml.
func TestSectionsOf(t *testing.T) {
	s, dir := withEngagement(t)
	f, err := s.CreateFinding(eng, "SQL injection", alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSection(eng, f.Dir, "Impact", "Full DB read.", "", alice); err != nil {
		t.Fatal(err)
	}
	impact := func(secs []finding.Section) string {
		for _, sec := range secs {
			if sec.Name == "Impact" {
				return strings.TrimSpace(sec.Body)
			}
		}
		return ""
	}
	secs, err := s.SectionsOf(eng, f.Dir)
	if err != nil || impact(secs) != "Full DB read." {
		t.Fatalf("%q %v", secs, err)
	}
	for _, id := range [][2]string{{eng, "F-099-none"}, {eng, "F-001"}, {eng, ".."}, {eng, "a/b"}, {"..", f.Dir}, {"a/b", f.Dir}, {"none", f.Dir}} {
		if secs, err := s.SectionsOf(id[0], id[1]); !errors.Is(err, ErrNotFound) || secs != nil {
			t.Errorf("%s %s: %q %v", id[0], id[1], secs, err)
		}
	}
	s.db = nil // a local clone
	if secs, err := s.SectionsOf(eng, f.Dir); err != nil || impact(secs) != "Full DB read." {
		t.Fatalf("without a database: %q %v", secs, err)
	}
	file := filepath.Join(dir, "engagements", eng, "findings", f.Dir, "finding.md")
	if err := os.WriteFile(file, []byte("## Impact\n\ntext\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = s.SectionsOf(eng, f.Dir)
	var ue *UnreadableError
	if !errors.As(err, &ue) || ue.Eng != eng || ue.Dir != f.Dir {
		t.Fatalf("without front matter: %v", err)
	}
}
