package store

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// A content edit through YARS tells what changed (finding.updated).
func TestUpdatedEvent(t *testing.T) {
	s, _ := withEngagement(t)
	ref, err := s.CreateFinding(eng, "SQL injection", alice)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.UpdateSection(eng, ref.Dir, "Impact", "Full read.", "", uAlice); err != nil {
		t.Fatal(err)
	}
	e := rec.last(EventUpdated)
	if e.Actor != "alice" || e.Fid != "F-001" || e.Dir != ref.Dir || !slices.Equal(e.Changed, []string{"Impact"}) {
		t.Fatalf("updated %+v", e)
	}
	s.UpdateSeverity(eng, ref.Dir, "high", "", alice)
	if e := rec.last(EventUpdated); !slices.Equal(e.Changed, []string{"Severity"}) || e.Severity != "high" {
		t.Fatalf("severity %+v", e)
	}
	// nothing changed: no event
	n := len(rec.kinds())
	s.UpdateSection(eng, ref.Dir, "Impact", "Full read.", "", uAlice)
	if len(rec.kinds()) != n {
		t.Fatalf("event for a no-op: %v", rec.kinds())
	}
	if _, err := s.AddAttachment(eng, ref.Dir, "shot.png", []byte("png"), uAlice); err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventUpdated); !slices.Contains(e.Changed, "Attachments") {
		t.Fatalf("attachment %+v", e)
	}
	// the reason of an override is part of the severity
	override(t, s, ref.Dir)
	if _, err := s.UpdateCVSSRows(eng, ref.Dir, CVSSChange{Severity: ptr("medium"), SeverityReason: "test data"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventUpdated); !slices.Equal(e.Changed, []string{"Severity"}) || e.Severity != "medium" {
		t.Fatalf("severity reason %+v", e)
	}
}

// The references have the name of their panel; another layout of the same
// list is no change.
func TestChangedPartsClassification(t *testing.T) {
	none, list, lines := refsFile(t, ""), refsFile(t, "references: [CWE-89]\n"), refsFile(t, "references:\n    - CWE-89\n")
	for _, c := range []struct {
		name     string
		old, cur *finding.Finding
		want     []string
	}{
		{"added", none, list, []string{"Classification"}},
		{"another ID", list, refsFile(t, "references: [CWE-79]\n"), []string{"Classification"}},
		{"a text made a list", refsFile(t, "references: CWE-89\n"), list, []string{"Classification"}},
		{"taken out", list, none, []string{"Classification"}},
		{"after the assets", none, refsFile(t, "assets:\n    - host: a.example\nretest_result: fixed\nreferences: [CWE-89]\n"), []string{"Assets", "Classification", "Retest result"}},
		{"a number made a text", refsFile(t, "references: 89\n"), refsFile(t, "references: \"89\"\n"), []string{"Classification"}},
		{"another layout", list, lines, nil},
	} {
		if got := changedParts(c.old, c.cur); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A title edit rewrites only the title line: a file without severity or
// cvss keys, as one written by hand can be, gets no empty ones added.
func TestTitleEditOnlyTitle(t *testing.T) {
	s, dir := withEngagement(t)
	ref, err := s.CreateFinding(eng, "SQL injection", alice)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "engagements", eng, "findings", ref.Dir, "finding.md")
	os.WriteFile(p, []byte("---\nid: F-001\ntitle: SQL injection\nauthor: alice\n---\n\n## Description\n\nx\n"), 0o644)
	ed := filepath.Join(dir, "engagements", eng)
	git(t, ed, "add", "-A")
	git(t, ed, "-c", "user.name=alice", "-c", "user.email=a@x", "commit", "-qm", "by hand")
	if err := s.UpdateTitle(eng, ref.Dir, "Blind SQL injection", uAlice); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if want := "---\nid: F-001\ntitle: Blind SQL injection\nauthor: alice\n---\n\n## Description\n\nx\n"; string(b) != want {
		t.Fatalf("file after a title edit:\n%s", b)
	}
}

// A .gitignore of a data folder can hold any pattern: YARS commits the paths it
// names even when one ignores them (a new template, a new finding).
func TestCommitIgnoredPaths(t *testing.T) {
	s, dir := withEngagement(t)
	os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(".yars/\n*.md\nengagements/*\n"), 0o644)
	git(t, dir, "add", "-f", ".gitignore")
	git(t, dir, "-c", "user.name=dora", "-c", "user.email=d@x", "commit", "-qm", "ignore all")
	if err := s.SaveTemplate("sqli", alice, func(*finding.Finding) (*finding.Finding, error) { return s.NewTemplate("SQLi"), nil }); err != nil {
		t.Fatalf("template save under an ignoring .gitignore: %v", err)
	}
	ed := filepath.Join(dir, "engagements", eng)
	os.WriteFile(filepath.Join(ed, ".gitignore"), []byte("*.md\n"), 0o644)
	git(t, ed, "add", "-f", ".gitignore")
	git(t, ed, "-c", "user.name=dora", "-c", "user.email=d@x", "commit", "-qm", "ignore md")
	if _, err := s.CreateFinding(eng, "SQL injection", alice); err != nil {
		t.Fatalf("new finding under an ignoring .gitignore: %v", err)
	}
}
