package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/logs"
)

// One commit goes into one repository: paths of two engagements, or of an
// engagement and the main repository, are refused (and put back) rather
// than routed by the first (backlog, M11).
func TestCommitRefusesTwoRepos(t *testing.T) {
	s, dir := newStore(t)
	for _, id := range []string{"acme", "other"} {
		if err := s.CreateEngagement(Engagement{ID: id, Name: id}, alice); err != nil {
			t.Fatal(err)
		}
	}
	for _, pair := range [][2]string{
		{"engagements/acme/a.txt", "engagements/other/b.txt"},
		{"engagements/acme/a.txt", ".yars/b.txt"},
	} {
		prev := map[string][]byte{}
		for _, rel := range pair {
			s.root.MkdirAll(filepath.Dir(rel), 0o755)
			s.writeFile(rel, []byte("new"))
			prev[rel] = nil
		}
		if err := s.commit(prev, "x", alice, ""); err == nil || !strings.Contains(err.Error(), "spans two repositories") {
			t.Fatalf("%v: %v", pair, err)
		}
		for _, rel := range pair {
			if _, err := os.Stat(filepath.Join(dir, rel)); err == nil {
				t.Fatalf("%v: %s stayed behind", pair, rel)
			}
		}
	}
}

// A commit fails and the file cannot be put back as it was: a full or a
// read-only disk does both. The page shows a text that is in no commit then, so
// the log says it, once a save, with the IDs and the system's own words alone.
func TestFailedRestoreIsLogged(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into a read-only folder")
	}
	s, dir, fd := newFinding(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	if err := errors.Join(s.UpdateReportSection(eng, "Scope", "The web portal.", "", alice),
		s.EditSettings("save", alice, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
			return []SettingsFile{{Path: ".yars/brands/acme-bank.yaml", Data: []byte("name: One\n")}}, nil
		}, nil)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, folder, eng, fid string // folder: of the file, in the data folder
		save                   func() error
	}{
		{"a section", "engagements/" + eng + "/findings/" + fd, eng, "F-001", func() error {
			return s.UpdateSection(eng, fd, "Impact", "Full DB read.", "", alice)
		}},
		{"a report section", "engagements/" + eng + "/report", eng, "", func() error {
			return s.UpdateReportSection(eng, "Scope", "The mobile app.", "", alice)
		}},
		{"a settings file", ".yars/brands", "", "", func() error {
			return s.EditSettings("save", alice, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
				return []SettingsFile{{Path: ".yars/brands/acme-bank.yaml", Data: []byte("name: Two\n")}}, nil
			}, nil)
		}},
	} {
		folder := filepath.Join(dir, c.folder)
		before := len(out.Records())
		// a save that could write nothing has nothing to take back
		if err := os.Chmod(folder, 0o500); err != nil {
			t.Fatal(err)
		}
		err := c.save()
		if cerr := os.Chmod(folder, 0o755); cerr != nil {
			t.Fatal(cerr)
		}
		if err == nil || len(out.Records()) != before {
			t.Errorf("%s: into a read-only folder: %v, the log:\n%s", c.name, err, out.Text())
		}
		hook := filepath.Join(dir, ".git", "hooks", "pre-commit")
		if c.eng != "" {
			hook = filepath.Join(dir, "engagements", eng, ".git", "hooks", "pre-commit")
		}
		if err := errors.Join(os.MkdirAll(filepath.Dir(hook), 0o755), os.WriteFile(hook, []byte("#!/bin/sh\nchmod 500 "+folder+"\nexit 1\n"), 0o755)); err != nil {
			t.Fatal(err)
		}
		before = len(out.Records())
		err = c.save()
		if cerr := errors.Join(os.Chmod(folder, 0o755), os.Remove(hook)); cerr != nil {
			t.Fatal(cerr)
		}
		if err == nil {
			t.Errorf("%s: saved", c.name)
		}
		recs := out.With("a save failed and what it wrote could not be taken back")
		if len(recs) == 0 || len(out.Records()) != before+1 {
			t.Errorf("%s: the log:\n%s", c.name, out.Text())
			continue
		}
		r := recs[len(recs)-1]
		if r.Str("eng") != c.eng || r.Str("finding") != c.fid || !strings.Contains(r.Str("err"), "permission denied") {
			t.Errorf("%s: the log:\n%s", c.name, out.Text())
		}
	}
	for _, private := range []string{strings.TrimPrefix(fd, "F-001-"), "scope", "acme-bank", ".md", "portal"} {
		if strings.Contains(out.Text(), private) {
			t.Errorf("the log names %q:\n%s", private, out.Text())
		}
	}
}

// commit restores what it was given on every failure, also when the
// engagement's repository cannot be opened: the file written for it does
// not stay behind (backlog, M11).
func TestCommitRollsBackWithoutRepo(t *testing.T) {
	s, dir := newStore(t)
	rel := "engagements/ghost/findings/F-001-x/finding.md"
	if err := s.root.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.writeFile(rel, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := s.commit(map[string][]byte{rel: nil}, "x", alice, ""); err == nil {
		t.Fatal("committed into an engagement with no repository")
	}
	if _, err := os.Stat(filepath.Join(dir, rel)); err == nil {
		t.Fatal("the file stayed behind")
	}
}
