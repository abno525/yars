package store

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/workflow"
)

// withEvidence adds a small pcap to the finding and returns its bytes and
// their pointer.
func withEvidence(t *testing.T, s *Store, fd, name string) ([]byte, Pointer) {
	t.Helper()
	data := fileOf(pcapHead, 5000)
	addFile(t, s, fd, name, data, m17Pen)
	return data, pointerTo(data)
}

// purges are the purges in the audit log, newest first.
func purges(t *testing.T, s *Store) []db.AuditEntry {
	t.Helper()
	l, _, err := s.DB().AuditQuery(db.AuditFilter{Action: "attachment.purge", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestOpenEvidence(t *testing.T) {
	s, _, fd := newFinding(t)
	data, p := withEvidence(t, s, fd, "cap.pcap")
	addFile(t, s, fd, "req.txt", []byte("GET / HTTP/1.1\r\n\r\n"), m17Pen)
	for _, at := range []string{fd, "F-001", "1"} { // as Finding takes it
		f, a, err := s.OpenEvidence(eng, at, "cap.pcap", uDora)
		if err != nil {
			t.Fatalf("%s: %v", at, err)
		}
		got, err := io.ReadAll(f)
		f.Close()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%s: %d bytes, %v", at, len(got), err)
		}
		if a.Name != "cap.pcap" || !a.Evidence || a.Purged || a.Size != p.Size || a.SHA256 != p.SHA256 {
			t.Fatalf("%s: %+v", at, a)
		}
	}
	if _, _, err := s.OpenEvidence(eng, fd, "req.txt", uDora); !errors.Is(err, ErrNotEvidence) {
		t.Fatalf("a git file: %v", err)
	}
	for _, at := range [][3]string{{eng, fd, "no.pcap"}, {eng, fd, "../finding.md"}, {eng, "F-009", "cap.pcap"}, {"nope", fd, "cap.pcap"}, {"../x", fd, "cap.pcap"}} {
		if _, _, err := s.OpenEvidence(at[0], at[1], at[2], uDora); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v: %v", at, err)
		}
	}
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.OpenEvidence(eng, fd, "cap.pcap", uDora); !errors.Is(err, ErrNotFound) {
		t.Fatalf("purged: %v", err)
	}
}

// The store itself refuses who may not see the engagement, with the words of
// a file that is not there. A team that cannot be read lets nobody in either.
func TestOpenEvidenceAsksWho(t *testing.T) {
	s, _, fd := newFinding(t)
	withEvidence(t, s, fd, "cap.pcap")
	open := func(name string) error {
		f, _, err := s.OpenEvidence(eng, fd, name, uAlice)
		if f != nil {
			f.Close()
		}
		return err
	}
	if err := s.AddMembers(eng, []string{"alice"}, uDora); err != nil {
		t.Fatal(err)
	}
	if err := open("cap.pcap"); err != nil {
		t.Fatalf("on the team: %v", err)
	}
	if err := s.RemoveMember(eng, "alice", uDora); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cap.pcap", "no.pcap"} {
		if err := open(name); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s, not on the team: %v", name, err)
		}
	}
	if _, err := s.db.Exec("ALTER TABLE engagement_members RENAME TO away"); err != nil {
		t.Fatal(err)
	}
	if err := open("cap.pcap"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("the team cannot be read: %v", err)
	}
}

// A pointer opens the bytes its engagement holds. Bytes of another size are
// none, as on the finding page; a folder that cannot be read is an error, so
// that nobody takes the bytes for purged.
func TestOpenPointer(t *testing.T) {
	s, dir, fd := newFinding(t)
	data, p := withEvidence(t, s, fd, "cap.pcap")
	f, err := s.OpenPointer(eng, p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	f.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
	for name, c := range map[string]struct {
		eng string
		p   Pointer
	}{
		"another size":       {eng, Pointer{p.SHA256, p.Size + 1}},
		"another hash":       {eng, pointerTo([]byte("x"))},
		"no hash":            {eng, Pointer{"../" + p.SHA256, p.Size}},
		"another engagement": {"nope", p},
		"no engagement":      {"../" + eng, p},
	} {
		if f, err := s.OpenPointer(c.eng, c.p); f != nil || !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if os.Geteuid() != 0 { // root reads every folder
		folder := filepath.Join(dir, ".yars", "evidence", eng)
		if err := os.Chmod(folder, 0); err != nil {
			t.Fatal(err)
		}
		_, err := s.OpenPointer(eng, p)
		if err := os.Chmod(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		if err == nil || errors.Is(err, ErrNotFound) || strings.Contains(err.Error(), p.SHA256) {
			t.Errorf("a folder that cannot be read: %v", err)
		}
	}
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenPointer(eng, p); !errors.Is(err, ErrNotFound) {
		t.Fatalf("purged: %v", err)
	}
}

// A purge takes the bytes from every finding that points at them, and tells
// each of their pages. The pointers stay, in git too.
func TestPurgeEvidence(t *testing.T) {
	s, dir, fd := newFinding(t)
	other, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	third, err := s.CreateFinding(eng, "CSRF", alice)
	if err != nil {
		t.Fatal(err)
	}
	withEvidence(t, s, fd, "a.pcap")
	withEvidence(t, s, fd, "b.pcap")
	withEvidence(t, s, other.Dir, "c.pcap")
	kept := []byte("%PDF-1.7 another file")
	addFile(t, s, third.Dir, "r.pdf", kept, m17Pen)
	head := last(t, dir, "%H")
	var told []string
	s.OnChange(func(c Change) { told = append(told, c.Eng+"/"+c.Fid+" "+c.Kind) })

	if err := s.PurgeEvidence(eng, "F-001", "a.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	for _, at := range [][2]string{{fd, "a.pcap"}, {fd, "b.pcap"}, {other.Dir, "c.pcap"}} {
		if a := attachment(t, s, at[0], at[1]); !a.Evidence || !a.Purged || a.Size != 5000 {
			t.Errorf("%v: %+v", at, a)
		}
	}
	if attachment(t, s, third.Dir, "r.pdf").Purged {
		t.Error("another file is purged too")
	}
	if l := evidenceFiles(t, dir, eng); !slices.Equal(l, []string{pointerTo(kept).SHA256}) {
		t.Errorf("evidence folder: %v", l)
	}
	if want := []string{eng + "/F-001 content", eng + "/F-002 content"}; !slices.Equal(told, want) {
		t.Errorf("told %v, want %v", told, want)
	}
	if l := purges(t, s); len(l) != 1 || l[0].Actor != "dora" || l[0].Target != eng+"/F-001/a.pcap" || l[0].Detail != "evidence" {
		t.Errorf("audit %+v", l)
	}
	if now := last(t, dir, "%H"); now != head {
		t.Error("the purge made a commit")
	}
	if st := git(t, filepath.Join(dir, "engagements", eng), "status", "--porcelain"); st != "" {
		t.Errorf("not clean:\n%s", st)
	}

	// what is gone is purged: no second row, at no name of it
	told = nil
	for _, name := range []string{"a.pcap", "b.pcap"} {
		if err := s.PurgeEvidence(eng, fd, name, uDora); err != nil {
			t.Fatalf("%s again: %v", name, err)
		}
	}
	if l := purges(t, s); len(l) != 1 || len(told) != 0 {
		t.Errorf("after a second purge: audit %+v, told %v", l, told)
	}
}

func TestPurgeEvidenceDirectorOnly(t *testing.T) {
	s, dir, fd := newFinding(t)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	addFile(t, s, fd, "req.txt", []byte("GET / HTTP/1.1\r\n\r\n"), m17Pen)
	admin := uBob
	admin.IsAdmin = true
	for _, u := range []struct {
		what string
		err  error
	}{
		{"the author", s.PurgeEvidence(eng, fd, "cap.pcap", uAlice)},
		{"a reviewer", s.PurgeEvidence(eng, fd, "cap.pcap", uBob)},
		{"an admin who is no director", s.PurgeEvidence(eng, fd, "cap.pcap", admin)},
	} {
		if !denied(u.err) || u.err.Error() != "only a director or a lead can purge a file" {
			t.Errorf("%s: %v", u.what, u.err)
		}
	}
	if err := s.PurgeEvidence(eng, fd, "req.txt", uDora); !errors.Is(err, ErrNotEvidence) {
		t.Errorf("a git file: %v", err)
	}
	for _, at := range [][3]string{{eng, fd, "no.pcap"}, {eng, "F-009", "cap.pcap"}, {"nope", fd, "cap.pcap"}, {"../x", fd, "cap.pcap"}} {
		if err := s.PurgeEvidence(at[0], at[1], at[2], uDora); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v: %v", at, err)
		}
	}
	if err := New(s.repo, s.Config(), nil).PurgeEvidence(eng, fd, "cap.pcap", uDora); !errors.Is(err, ErrNoDB) {
		t.Errorf("without a database: %v", err)
	}
	if !EvidenceHeld(dir, eng, p) || len(purges(t, s)) != 0 {
		t.Error("a refused purge removed the bytes or is in the audit log")
	}
}

func TestPurgeEvidenceArchived(t *testing.T) {
	s, dir, fd := newFinding(t)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); !errors.Is(err, ErrArchived) {
		t.Fatalf("err %v", err)
	}
	if !EvidenceHeld(dir, eng, p) || len(purges(t, s)) != 0 {
		t.Fatal("a refused purge removed the bytes or is in the audit log")
	}
}

// A purge changes no file the finding was signed off with: the sign-off
// stays, and the finding is approved as it was read.
func TestPurgeEvidenceKeepsSignOffs(t *testing.T) {
	s, _, fd := ready(t)
	withEvidence(t, s, fd, "cap.pcap")
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	before, err := s.AttachmentsHash(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, fd).F.Meta; m.Status != "verification" || !slices.Equal(m.ClearedBy, []string{"bob"}) {
		t.Fatalf("%s, signed off by %v", m.Status, m.ClearedBy)
	}
	if after, err := s.AttachmentsHash(eng, fd); err != nil || after != before {
		t.Fatalf("the files' hash was %s, is %s (%v)", before, after, err)
	}
	if err := s.Transition(eng, fd, workflow.Approve, "", uDora); err != nil {
		t.Fatal(err)
	}
}

// untilWaiting returns once a call, whose error goes to done, waits for eng's
// lock, which the test holds (unlock).
func untilWaiting(t *testing.T, s *Store, unlock func(), done <-chan error) {
	t.Helper()
	deadline := time.After(30 * time.Second)
	for waiting := false; !waiting; {
		select {
		case err := <-done:
			unlock()
			t.Fatalf("the call ended under someone else's lock: %v", err)
		case <-deadline:
			unlock()
			t.Fatalf("the call does not wait for the lock: %+v", s.LockStates())
		case <-time.After(time.Millisecond):
			st := s.LockStates()
			waiting = len(st) == 1 && st[0].Eng == eng && st[0].Waiting == 1
		}
	}
}

// An upload and a push hold the engagement's lock: the purge is wholly before
// or after them.
func TestPurgeEvidenceWaitsForUpload(t *testing.T) {
	s, dir, fd := newFinding(t)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	unlock := s.LockEngagement(eng)
	done := make(chan error, 1)
	go func() { done <- s.PurgeEvidence(eng, fd, "cap.pcap", uDora) }()
	untilWaiting(t, s, unlock, done)
	if !EvidenceHeld(dir, eng, p) {
		t.Error("the bytes went while the lock was held")
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if EvidenceHeld(dir, eng, p) {
		t.Fatal("the bytes are still there")
	}
}

// The log says where and how much, never the file's name or hash: not when
// the bytes cannot be removed either.
func TestPurgeEvidenceLogsNoName(t *testing.T) {
	s, dir, fd := newFinding(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	_, p := withEvidence(t, s, fd, "zqname7f3kq.pcap")
	if err := s.PurgeEvidence(eng, fd, "zqname7f3kq.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	recs := out.With("evidence purged")
	if len(recs) != 1 || recs[0].Level != slog.LevelInfo || recs[0].Str("eng") != eng || recs[0].Str("finding") != "F-001" || recs[0].Str("bytes") != "5000" {
		t.Fatalf("log:\n%s", out.Text())
	}
	private := []string{"zqname7f3kq", p.SHA256, strings.TrimPrefix(fd, "F-001")}
	for _, word := range private {
		if strings.Contains(out.Text(), word) {
			t.Errorf("the log has %q:\n%s", word, out.Text())
		}
	}

	// a folder in the bytes' place stands for what the system does not remove
	if err := os.MkdirAll(filepath.Join(dir, ".yars", "evidence", eng, p.SHA256, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := s.PurgeEvidence(eng, fd, "zqname7f3kq.pcap", uDora)
	if err == nil {
		t.Fatal("not removed, and not said")
	}
	for _, word := range private {
		if strings.Contains(err.Error(), word) {
			t.Errorf("the error has %q: %v", word, err)
		}
	}
	if l := purges(t, s); len(l) != 1 {
		t.Errorf("audit %+v", l)
	}
}

// Before a purge a director sees who else loses the bytes, and which retests
// keep their own.
func TestEvidenceHolders(t *testing.T) {
	s, _, fd := newFinding(t)
	for _, title := range []string{"XSS", "CSRF"} {
		if _, err := s.CreateFinding(eng, title, alice); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := withEvidence(t, s, fd, "a.pcap")
	withEvidence(t, s, fd, "again.pcap")
	withEvidence(t, s, "F-002-xss", "b.pcap")
	addFile(t, s, "F-003-csrf", "r.pdf", []byte("%PDF-1.7 another file"), m17Pen)
	retestFirst(t, s, "rt1", eng)
	retestFirst(t, s, "rt2", "rt1")
	retestFirst(t, s, "rt3", eng)
	// an engagement of its own with the same file
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "B"}, alice); err != nil {
		t.Fatal(err)
	}
	joins(t, s, "beta", "alice")
	b, err := s.CreateFinding("beta", "SQL injection", alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile("beta", b.Dir, "a.pcap", bytes.NewReader(data), uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeEvidence("rt3", fd, "a.pcap", uDora); err != nil {
		t.Fatal(err)
	}

	names := func(refs []FindingRef) []string {
		var out []string
		for _, r := range refs {
			out = append(out, r.EngID+"/"+r.F.Meta.ID)
		}
		return out
	}
	holders := func(id, dir, name string) (same, retests []string) {
		t.Helper()
		a, b, err := s.EvidenceHolders(id, dir, name)
		if err != nil {
			t.Fatal(err)
		}
		return names(a), names(b)
	}
	if same, rts := holders(eng, "F-001", "a.pcap"); !slices.Equal(same, []string{eng + "/F-002"}) || !slices.Equal(rts, []string{"rt1/F-001", "rt2/F-001"}) {
		t.Errorf("a.pcap: %v %v", same, rts)
	}
	if same, rts := holders("rt1", fd, "a.pcap"); len(same) != 0 || !slices.Equal(rts, []string{"rt2/F-001"}) {
		t.Errorf("in rt1: %v %v", same, rts)
	}
	if same, rts := holders(eng, "F-003-csrf", "r.pdf"); len(same)+len(rts) != 0 {
		t.Errorf("r.pdf: %v %v", same, rts)
	}
	if _, _, err := s.EvidenceHolders(eng, fd, "no.pcap"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such file: %v", err)
	}
	// the purge here leaves the retests theirs
	if err := s.PurgeEvidence(eng, fd, "a.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	if same, rts := holders(eng, fd, "a.pcap"); !slices.Equal(same, []string{eng + "/F-002"}) || !slices.Equal(rts, []string{"rt1/F-001", "rt2/F-001"}) {
		t.Errorf("after the purge: %v %v", same, rts)
	}
}

// In the simple workflow every account is a director.
func TestPurgeEvidenceSimple(t *testing.T) {
	s, _, fd := simpleDraft(t)
	joins(t, s, eng, "alice")
	withEvidence(t, s, fd, "cap.pcap")
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", sBen); err != nil {
		t.Fatal(err)
	}
	if !attachment(t, s, fd, "cap.pcap").Purged {
		t.Fatal("not purged")
	}
	if l := purges(t, s); len(l) != 1 || l[0].Actor != "ben" {
		t.Fatalf("audit %+v", l)
	}
}

// The same file uploaded again gives the older pointer its bytes back.
func TestPurgeThenUploadAgain(t *testing.T) {
	s, dir, fd := newFinding(t)
	data, p := withEvidence(t, s, fd, "cap.pcap")
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	if !attachment(t, s, fd, "cap.pcap").Purged {
		t.Fatal("not purged")
	}
	if got := addFile(t, s, fd, "cap.pcap", data, m17Pen); got.Name != "cap-2.pcap" {
		t.Fatalf("%+v", got)
	}
	for _, name := range []string{"cap.pcap", "cap-2.pcap"} {
		if attachment(t, s, fd, name).Purged {
			t.Errorf("%s reads as purged", name)
		}
	}
	if l := evidenceFiles(t, dir, eng); !slices.Equal(l, []string{p.SHA256}) {
		t.Errorf("evidence folder: %v", l)
	}
}
