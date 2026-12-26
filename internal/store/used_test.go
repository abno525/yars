package store

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// dropFinding takes a finding's folder out of its repository by hand, as an
// admin of the server does.
func dropFinding(t *testing.T, dir, folder string) {
	t.Helper()
	ed := filepath.Join(dir, "engagements", eng)
	git(t, ed, "rm", "-rq", "findings/"+folder)
	git(t, ed, "commit", "-qm", "drop")
}

// A renamed folder is no deletion: the number stays the finding's, and so does
// the lead.
func TestRenamedFolderKeepsLead(t *testing.T) {
	s, dir := withEngagement(t)
	boardNote(t, s, "S3 bucket", "bucket", "info")
	ref, err := s.MakeFinding(eng, 1, bPen)
	if err != nil {
		t.Fatal(err)
	}
	ed := filepath.Join(dir, "engagements", eng)
	git(t, ed, "mv", "findings/"+ref.Dir, "findings/F-001-other")
	git(t, ed, "commit", "-qm", "rename")
	if _, err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Note(eng, 1, uDora); err != nil || n.Finding != "F-001" {
		t.Errorf("the lead %+v %v", n, err)
	}
}

// A lead whose finding was deleted is a lead again after the next start: it
// takes messages and a new finding, with another number, can be made of it.
func TestDeletedFindingFreesLead(t *testing.T) {
	s, dir := withEngagement(t)
	boardNote(t, s, "S3 bucket", "bucket", "open")
	if err := s.SetNoteState(eng, 1, "open", "confirmed", bRev); err != nil {
		t.Fatal(err)
	}
	ref, err := s.MakeFinding(eng, 1, bPen)
	if err != nil {
		t.Fatal(err)
	}
	dropFinding(t, dir, ref.Dir)
	if _, err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	n, err := s.Note(eng, 1, uDora)
	if err != nil || n.Finding != "" || n.State != "confirmed" {
		t.Fatalf("the lead %+v %v", n, err)
	}
	if msgs, _, err := s.NoteMessages(eng, 1, 50, uDora); err != nil || msgs[len(msgs)-1].Kind != db.KindGone || msgs[len(msgs)-1].Text != "F-001" || msgs[len(msgs)-1].User != System.Name {
		t.Errorf("its thread %+v %v", msgs, err)
	}
	if err := s.PostNote(eng, 1, "real after all", bPen); err != nil {
		t.Errorf("a message: %v", err)
	}
	again, err := s.MakeFinding(eng, 1, bPen)
	if err != nil || again.F.Meta.ID != "F-002" || len(again.F.Meta.Assets) != 1 {
		t.Errorf("a new finding: %+v %v", again, err)
	}
}

// A folder without a finding.md is no finding: the start gives back its lead.
func TestRecoverFreesLeadOfRest(t *testing.T) {
	s, dir := withEngagement(t)
	boardNote(t, s, "S3 bucket", "bucket", "info")
	ref, err := s.MakeFinding(eng, 1, bPen)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAttachment(eng, ref.Dir, "a.txt", []byte("x"), uDora); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Note(eng, 1, uDora); err != nil || n.Finding != "F-001" {
		t.Fatalf("the lead of a finding that is there %+v %v", n, err)
	}
	ed := filepath.Join(dir, "engagements", eng)
	git(t, ed, "rm", "-q", "findings/"+ref.Dir+"/finding.md")
	git(t, ed, "commit", "-qm", "drop")
	if _, err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Note(eng, 1, uDora); err != nil || n.Finding != "" {
		t.Errorf("the lead %+v %v", n, err)
	}
	if again, err := s.MakeFinding(eng, 1, bPen); err != nil || again.F.Meta.ID != "F-002" {
		t.Errorf("a new finding: %s %v", again.Dir, err)
	}
}

// The number of a finding that was moved away is used up however it was
// written: F-1 is F-001.
func TestMovedShortNumberIsUsed(t *testing.T) {
	s, dir := withEngagement(t)
	beside(t, s)
	p := filepath.Join(folderIn(dir, eng, "F-1-short"), "finding.md")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("---\nid: F-1\ntitle: Short\nauthor: alice\n---\n\n## Description\n\nx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	commitIn(t, s, dir, eng, "short")
	moveTo(t, s, eng, "F-1-short", "beta")
	if ref, err := s.CreateFinding(eng, "Next", alice); err != nil || ref.F.Meta.ID != "F-002" {
		t.Errorf("the next finding %s %v", ref.Dir, err)
	}
}

// A start gives back the leads whose finding was deleted before this was done
// at once. A moved finding keeps its lead. An archived engagement stays as it
// is until it is reopened.
func TestRecoverFreesLeads(t *testing.T) {
	s, dir := withEngagement(t)
	for _, title := range []string{"gone", "there", "moved"} {
		boardNote(t, s, title, "a.example.test", "info")
	}
	var refs []FindingRef
	for num := 1; num <= 3; num++ {
		ref, err := s.MakeFinding(eng, num, bPen)
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
	}
	dropFinding(t, dir, refs[0].Dir)
	dropFinding(t, dir, refs[2].Dir)
	if _, err := s.DB().Exec(`INSERT INTO moves(from_eng, from_fid, from_dir, to_eng, to_fid, to_dir, by_user, at, done)
		VALUES (?, 'F-003', ?, 'beta', 'F-001', 'F-001-moved', 'dora', '2026-12-01T00:00:00Z', 1)`, eng, refs[2].Dir); err != nil {
		t.Fatal(err)
	}
	finding := func(num int) string {
		t.Helper()
		n, err := s.Note(eng, num, uDora)
		if err != nil {
			t.Fatal(err)
		}
		return n.Finding
	}
	if err := s.Archive(eng, bDir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	if finding(1) != "F-001" {
		t.Error("a lead of an archived engagement changed")
	}
	told := 0
	s.OnChange(func(c Change) {
		if c.Kind == ChangeBoard {
			told++
		}
	})
	if err := s.Unarchive(eng, bDir); err != nil {
		t.Fatal(err)
	}
	if a, b, c := finding(1), finding(2), finding(3); a != "" || b != "F-002" || c != "F-003" || told != 1 {
		t.Errorf("the leads' findings %q %q %q, the board was told %d times", a, b, c, told)
	}
	if ref, err := s.CreateFinding(eng, "Next", alice); err != nil || ref.F.Meta.ID != "F-004" {
		t.Errorf("the next finding %s %v", ref.Dir, err)
	}
	if k, err := s.DB().Known(eng, "F-001"); err != nil || !k {
		t.Errorf("the number of the deleted one is free: %v", err)
	}
}
