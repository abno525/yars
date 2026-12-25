package store

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// pushDrop deletes a finding's folder with a director's push.
func pushDrop(t *testing.T, s *Store, dir, folder string) {
	t.Helper()
	s.ReceivePush(eng, uDora, func() { dropFinding(t, dir, folder) })
}

// The number of a finding that a push deleted is given to no other one, also
// of a draft nobody did anything with.
func TestDeletedNumberIsUsed(t *testing.T) {
	s, dir := withEngagement(t)
	ref, err := s.CreateFinding(eng, "SQL injection", alice)
	if err != nil {
		t.Fatal(err)
	}
	pushDrop(t, s, dir, ref.Dir)
	if ids, err := s.ReserveIDs(eng, 1, uDora); err != nil || !slices.Equal(ids, []string{"F-002"}) {
		t.Errorf("reserved %v %v", ids, err)
	}
	if ref, err = s.CreateFinding(eng, "XSS", alice); err != nil || ref.F.Meta.ID != "F-003" {
		t.Errorf("the next finding %s %v", ref.Dir, err)
	}
}

// A deleted file that does not parse has its number in the folder's name, and
// F-7 takes the number of F-007.
func TestDeletedNumberOfFolder(t *testing.T) {
	s, dir := withEngagement(t)
	ed := filepath.Join(dir, "engagements", eng)
	for folder, text := range map[string]string{"F-001-broken": "no front matter\n", "F-2-short": "---\nid: F-2\ntitle: Short\nauthor: alice\n---\n\n## Description\n\nx\n"} {
		if err := os.MkdirAll(filepath.Join(ed, "findings", folder), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ed, "findings", folder, "finding.md"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git(t, ed, "add", "-A")
	git(t, ed, "commit", "-qm", "two")
	pushDrop(t, s, dir, "F-001-broken")
	pushDrop(t, s, dir, "F-2-short")
	if ids, err := s.DB().KnownIDs(eng); err != nil || !slices.Equal(ids, []string{"F-001", "F-002"}) {
		t.Errorf("known %v %v", ids, err)
	}
	if ref, err := s.CreateFinding(eng, "XSS", alice); err != nil || ref.F.Meta.ID != "F-003" {
		t.Errorf("the next finding %s %v", ref.Dir, err)
	}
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
	s.ReceivePush(eng, uDora, func() {
		ed := filepath.Join(dir, "engagements", eng)
		git(t, ed, "mv", "findings/"+ref.Dir, "findings/F-001-other")
		git(t, ed, "commit", "-qm", "rename")
	})
	if n, err := s.Note(eng, 1, uDora); err != nil || n.Finding != "F-001" {
		t.Errorf("the lead %+v %v", n, err)
	}
}

// A lead whose finding a push deleted is a lead again: it takes messages and a
// new finding can be made of it, with every host of its scan issue.
func TestDeletedFindingFreesLead(t *testing.T) {
	s, dir := withEngagement(t)
	importScan(t, s, nessusFile(3, "10"))
	if got, err := s.LeadScanIssues(eng, []int64{scanList(t, s)[0].ID}, bPen); err != nil || got[0].Ref != "L-001" {
		t.Fatalf("%+v %v", got, err)
	}
	if err := s.SetNoteState(eng, 1, "open", "confirmed", bRev); err != nil {
		t.Fatal(err)
	}
	ref, err := s.MakeFinding(eng, 1, bPen)
	if err != nil {
		t.Fatal(err)
	}
	told := 0
	s.OnChange(func(c Change) {
		if c.Kind == ChangeBoard {
			told++
		}
	})
	pushDrop(t, s, dir, ref.Dir)
	if told != 1 {
		t.Errorf("the board was told %d times", told)
	}
	n, err := s.Note(eng, 1, uDora)
	if err != nil || n.Finding != "" || n.State != "confirmed" {
		t.Fatalf("the lead %+v %v", n, err)
	}
	if msgs, _, err := s.NoteMessages(eng, 1, 50, uDora); err != nil || msgs[len(msgs)-1].Kind != db.KindGone || msgs[len(msgs)-1].Text != "F-001" || msgs[len(msgs)-1].User != "dora" {
		t.Errorf("its thread %+v %v", msgs, err)
	}
	if l := scanList(t, s); l[0].State != "lead" || l[0].Ref != "L-001" {
		t.Errorf("its issue %+v", l[0])
	}
	if err := s.PostNote(eng, 1, "real after all", bPen); err != nil {
		t.Errorf("a message: %v", err)
	}
	again, err := s.MakeFinding(eng, 1, bPen)
	if err != nil || again.F.Meta.ID != "F-002" || len(again.F.Meta.Assets) != 3 {
		t.Errorf("a new finding: %+v %v", again, err)
	}
}

// A folder that a push left without its finding.md is no finding: the start
// gives back its lead.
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
	if ids, err := s.ReserveIDs(eng, 1, uDora); err != nil || !slices.Equal(ids, []string{"F-002"}) {
		t.Errorf("reserved %v %v", ids, err)
	}
	if ref, err := s.CreateFinding(eng, "Next", alice); err != nil || ref.F.Meta.ID != "F-003" {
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
