package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/rules"
)

func TestEditSettingsCommits(t *testing.T) {
	s, dir := withEngagement(t)
	err := s.EditSettings("rules: save r", alice, func(read func(string) ([]byte, error)) ([]SettingsFile, error) {
		if _, err := read(".yars/rules/r.yaml"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read of a missing file: %v", err)
		}
		return []SettingsFile{
			{Path: ".yars/rules/r.yaml", Data: []byte("- id: r\n  check: not-empty\n")},
			{Path: ".yars/rules/r.sh", Data: []byte("#!/bin/sh\necho '[]'\n"), Exec: true},
		}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := mainLast(t, dir, "%an|%s"); got != "alice|rules: save r" {
		t.Fatalf("commit %q", got)
	}
	if out := git(t, dir, "ls-files", "-s", ".yars/rules/r.sh"); !strings.HasPrefix(out, "100755") {
		t.Fatalf("script mode: %s", out)
	}
	if st := git(t, dir, "status", "--porcelain", ".yars"); st != "" {
		t.Fatalf("tree not clean: %s", st)
	}
	// reading sees the committed file; nil data removes it
	err = s.EditSettings("rules: delete r", alice, func(read func(string) ([]byte, error)) ([]SettingsFile, error) {
		b, err := read(".yars/rules/r.yaml")
		if err != nil || !strings.Contains(string(b), "id: r") {
			t.Fatalf("read %q %v", b, err)
		}
		return []SettingsFile{{Path: ".yars/rules/r.yaml"}}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".yars", "rules", "r.yaml")); !os.IsNotExist(err) {
		t.Fatal("file not removed")
	}
	if got := mainLast(t, dir, "%s"); got != "rules: delete r" {
		t.Fatalf("commit %q", got)
	}
}

// A save whose files are as they are already is no commit (git refuses an
// empty one) and no error: nothing is written and nothing audited. check
// still runs, on the files as they are.
func TestEditSettingsUnchanged(t *testing.T) {
	s, dir := withEngagement(t)
	put := func(files ...SettingsFile) (checked bool, err error) {
		err = s.EditSettings("save", alice, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
			return files, nil
		}, func() error {
			checked = true
			return nil
		})
		return checked, err
	}
	rule := SettingsFile{Path: ".yars/rules/r.yaml", Data: []byte("- id: r\n")}
	script := SettingsFile{Path: ".yars/rules/r.sh", Data: []byte("#!/bin/sh\n"), Exec: true}
	if _, err := put(rule, script); err != nil {
		t.Fatal(err)
	}
	head := mainLast(t, dir, "%H")
	audited, _ := s.db.AuditLog(100)
	for _, files := range [][]SettingsFile{{rule}, {rule, script}, {{Path: ".yars/rules/gone.yaml"}}} {
		checked, err := put(files...)
		if err != nil || !checked {
			t.Fatalf("%s: err %v, checked %v", files[0].Path, err, checked)
		}
		if mainLast(t, dir, "%H") != head {
			t.Fatalf("%s: a commit", files[0].Path)
		}
	}
	if l, _ := s.db.AuditLog(100); len(l) != len(audited) {
		t.Fatalf("audited %d rows, want %d", len(l), len(audited))
	}
	if _, err := os.Stat(filepath.Join(dir, ".yars", "rules", "gone.yaml")); !os.IsNotExist(err) {
		t.Fatalf("a removal of a missing file wrote it: %v", err)
	}
	// the exec bit alone is a change
	script.Exec = false
	if _, err := put(script); err != nil {
		t.Fatal(err)
	}
	if mainLast(t, dir, "%H") == head {
		t.Fatal("the script's mode change is not committed")
	}
}

// A settings file that is in no commit, because a stop came before it or
// somebody put the file there, gets one when it is saved as it is. The next Save
// finds nothing to do.
func TestEditSettingsFileInNoCommit(t *testing.T) {
	s, dir := withEngagement(t)
	saveRule := func(s *Store, old string) error {
		r, _ := rules.Load(rules.DirFor(s.repo.Dir)).Find("left")
		r.ID, r.Check = "left", "not-empty"
		return s.SaveRule(old, "", r, nil, uAdmin)
	}
	there, thereDir := withEngagement(t) // where a save wrote the rule
	if err := errors.Join(saveRule(there, ""), saveRule(there, "left")); err != nil {
		t.Fatal(err)
	}
	rule, err := os.ReadFile(filepath.Join(thereDir, ".yars", "rules", "left.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, file, text, commit string
		save                     func() error
	}{
		{"a settings file", "brands/left.yaml", "name: Left\n", "save", func() error {
			return s.EditSettings("save", alice, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
				return []SettingsFile{{Path: ".yars/brands/left.yaml", Data: []byte("name: Left\n")}}, nil
			}, nil)
		}},
		{"a template", "templates/left.md", "---\ntitle: Left\n---\n\n## Impact\n\nData loss.\n", "templates: save left", func() error {
			return s.SaveTemplate("left", alice, func(cur *finding.Finding) (*finding.Finding, error) { return cur, nil })
		}},
		{"a rule", "rules/left.yaml", string(rule), "rules: save left", func() error { return saveRule(s, "left") }},
	} {
		p := filepath.Join(dir, ".yars", c.file)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := c.save(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := git(t, dir, "status", "--porcelain", ".yars"); got != "" {
			t.Errorf("%s: after Save git has %q", c.name, got)
		}
		if got := mainLast(t, dir, "%s"); got != c.commit {
			t.Errorf("%s: commit %q", c.name, got)
		}
		head := mainLast(t, dir, "%H")
		if err := c.save(); err != nil || mainLast(t, dir, "%H") != head {
			t.Errorf("%s: a second Save made a commit (%v)", c.name, err)
		}
	}
}

func TestEditSettingsCheckFailsRestores(t *testing.T) {
	s, dir := withEngagement(t)
	p := filepath.Join(dir, ".yars", "rules", "r.yaml")
	put := func(data string) error {
		return s.EditSettings("save", alice, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
			return []SettingsFile{{Path: ".yars/rules/r.yaml", Data: []byte(data)}}, nil
		}, func() error {
			b, _ := os.ReadFile(p)
			if strings.Contains(string(b), "bad") {
				return errors.New("bad rule")
			}
			return nil
		})
	}
	if err := put("- id: good\n"); err != nil {
		t.Fatal(err)
	}
	head := mainLast(t, dir, "%H")
	if err := put("- id: bad\n"); err == nil || err.Error() != "bad rule" {
		t.Fatalf("err %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "- id: good\n" {
		t.Fatalf("not restored: %q", b)
	}
	if mainLast(t, dir, "%H") != head {
		t.Fatal("committed anyway")
	}
	// a name that only begins like a server's folder is a settings file
	if !settingsPath(".yars/works.yaml") || !settingsPath(".yars/workflow/x") {
		t.Error(".yars/works.yaml is refused as the work folder")
	}
	// only settings under .yars, never the server's private files
	for _, bad := range []string{"engagements/x.yaml", ".yars/yars.db", ".yars/users.yaml", ".yars/Users.yaml", ".yars/issued/acme/1.0.pdf", ".yars/issued", ".yars/evidence/acme/0a1b", ".yars/evidence", ".yars/work/x/yars.db", ".yars/work", ".yars/../x", "/etc/x"} {
		err := s.EditSettings("x", alice, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
			return []SettingsFile{{Path: bad, Data: []byte("x")}}, nil
		}, nil)
		if !errors.Is(err, ErrInvalidValue) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
