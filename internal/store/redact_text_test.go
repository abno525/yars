package store

import (
	"bytes"
	"errors"
	"image/color"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/workflow"
)

// A request with a cookie, and the same one masked.
const (
	reqText   = "GET /login HTTP/1.1\r\nHost: app.example\r\nCookie: sid=4f1d\r\n\r\n"
	reqMasked = "GET /login HTTP/1.1\r\nHost: app.example\r\nCookie: sid=[REDACTED]\r\n\r\n"
)

const sameKind = "a redacted copy must be of the same kind"

// stored is the git file name of finding fd in engagement e.
func stored(t *testing.T, s *Store, e, fd, name string) string {
	t.Helper()
	b, err := s.ReadAttachment(e, fd, "attachments/"+name)
	if err != nil {
		t.Fatalf("%s in %s: %v", name, e, err)
	}
	return string(b)
}

// pushFile replaces the finding's attachment name from outside, as a push does.
func pushFile(t *testing.T, s *Store, dir, fd, name string, data []byte) {
	t.Helper()
	attachFile(t, dir, fd, name, data)
	ed := filepath.Join(dir, "engagements", eng)
	git(t, ed, "add", "-A", "findings")
	git(t, ed, "commit", "-qm", "push")
	s.Invalidate(eng)
}

// A redacted text is a commit of the redactor's, and its original is marked as
// left in the history.
func TestRedactTextMarksHistory(t *testing.T) {
	s, dir, fd := newFinding(t)
	addFile(t, s, fd, "req.txt", []byte(reqText), m17Pen)
	addFile(t, s, fd, "other.txt", []byte(reqText), m17Pen)
	if err := s.ReplaceAttachment(eng, fd, "req.txt", []byte(reqMasked), m17Pen); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, s, eng, fd, "req.txt"); got != reqMasked {
		t.Fatalf("stored:\n%s", got)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|F-001: redact req.txt" {
		t.Fatalf("commit %q", got)
	}
	if !hasOriginal(t, s, fd, "req.txt") || hasOriginal(t, s, fd, "other.txt") {
		t.Fatal("the mark is not on the redacted text only")
	}
	if u, _ := s.DB().Unpurged(eng, "F-001"); !u["req.txt"] {
		t.Fatalf("no row under the finding's id: %v", u)
	}
}

// Purge from history takes the original of a text out as it does a picture's.
func TestRedactTextThenPurge(t *testing.T) {
	s, dir, fd := newFinding(t)
	addFile(t, s, fd, "req.txt", []byte(reqText), m17Pen)
	p := "HEAD:findings/" + fd + "/attachments/req.txt"
	orig := engGit(t, dir, "rev-parse", p)
	if err := s.ReplaceAttachment(eng, fd, "req.txt", []byte(reqMasked), m17Pen); err != nil {
		t.Fatal(err)
	}
	masked := engGit(t, dir, "rev-parse", p)
	if !hasBlob(t, dir, orig) || orig == masked {
		t.Fatal("the original is not in the history before the purge")
	}
	if err := s.PurgeFromHistory(eng, fd, "req.txt", uDora); err != nil {
		t.Fatal(err)
	}
	if hasBlob(t, dir, orig) || !hasBlob(t, dir, masked) {
		t.Fatalf("original kept %v, redacted copy kept %v", hasBlob(t, dir, orig), hasBlob(t, dir, masked))
	}
	if hasOriginal(t, s, fd, "req.txt") || stored(t, s, eng, fd, "req.txt") != reqMasked {
		t.Fatal("still marked, or the redacted copy changed")
	}
}

// A redacted text reaches the retests and theirs, each with a commit and a
// mark of its own; a copy changed since is left alone.
func TestRedactTextReachesRetests(t *testing.T) {
	s, dir := srcFixture(t)
	const fd = "F-003-csrf"
	addFile(t, s, fd, "req.txt", []byte(reqText), alice)
	if err := s.DB().AddMembers(eng, "alice", "bob"); err != nil {
		t.Fatal(err)
	}
	retestOf(t, s, "rt1", eng)
	retestOf(t, s, "rt2", "rt1")
	retestOf(t, s, "rt3", eng)
	if err := s.ReplaceAttachment("rt3", fd, "req.txt", []byte("GET /logout HTTP/1.1\r\n\r\n"), uAlice); err != nil {
		t.Fatal(err)
	}
	rd, err := s.RedactAttachment(eng, fd, "req.txt", []byte(reqMasked), uAlice)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rd, Redaction{Redacted: []string{"rt1", "rt2"}}) {
		t.Fatalf("report %+v", rd)
	}
	for _, id := range rd.Redacted {
		if got := stored(t, s, id, fd, "req.txt"); got != reqMasked {
			t.Errorf("%s holds:\n%s", id, got)
		}
		if got := logOf(t, filepath.Join(dir, "engagements", id), "%an|%s"); got != "alice|F-003: redact req.txt" {
			t.Errorf("%s: commit %q", id, got)
		}
		if u, _ := s.DB().Unpurged(id, "F-003"); !u["req.txt"] {
			t.Errorf("%s: the redaction is not noted", id)
		}
	}
	if got := stored(t, s, "rt3", fd, "req.txt"); got != "GET /logout HTTP/1.1\r\n\r\n" {
		t.Errorf("a copy changed since was redacted:\n%s", got)
	}
}

// A redaction is of the version it was made on: one of another version would
// put back what was masked since. Nothing is written then.
func TestRedactStaleIsConflict(t *testing.T) {
	for _, c := range []struct {
		name                string
		orig, first, second []byte
	}{
		{"shot.png", pngBytes(t, color.White), pngBytes(t, color.Black), pngBytes(t, color.Gray{Y: 64})},
		{"req.txt", []byte(reqText), []byte(reqMasked), []byte("GET /login HTTP/1.1\r\n\r\n")},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, dir, fd := newFinding(t)
			addFile(t, s, fd, c.name, c.orig, m17Pen)
			read := BodyHash(string(c.orig))
			refused := func(base string) {
				t.Helper()
				head, was := last(t, dir, "%H"), stored(t, s, eng, fd, c.name)
				if _, err := s.RedactAttachmentAt(eng, fd, c.name, base, c.second, m17Pen); !errors.Is(err, ErrConflict) {
					t.Fatalf("base %q: %v", base, err)
				}
				if last(t, dir, "%H") != head || stored(t, s, eng, fd, c.name) != was {
					t.Fatalf("base %q: a refused redaction was written", base)
				}
			}
			refused(BodyHash("another file"))
			if hasOriginal(t, s, fd, c.name) {
				t.Fatal("a refused redaction is marked")
			}
			if _, err := s.RedactAttachmentAt(eng, fd, c.name, read, c.first, m17Pen); err != nil {
				t.Fatalf("the version that is stored: %v", err)
			}
			if stored(t, s, eng, fd, c.name) != string(c.first) {
				t.Fatal("not redacted")
			}
			refused(read)
			// the next one starts from what is stored now; no base is no check
			if _, err := s.RedactAttachmentAt(eng, fd, c.name, BodyHash(string(c.first)), c.second, m17Pen); err != nil {
				t.Fatalf("the version of the first redaction: %v", err)
			}
			if _, err := s.RedactAttachmentAt(eng, fd, c.name, "", c.first, m17Pen); err != nil {
				t.Fatalf("without a version: %v", err)
			}
		})
	}
}

// The version is compared under the engagement's lock: a redaction that waits
// for a push is for the file as the push left it.
func TestRedactComparesUnderTheLock(t *testing.T) {
	s, dir, fd := newFinding(t)
	addFile(t, s, fd, "req.txt", []byte(reqText), m17Pen)
	unlock := s.LockEngagement(eng)
	done := make(chan error, 1)
	go func() {
		_, err := s.RedactAttachmentAt(eng, fd, "req.txt", BodyHash(reqText), []byte(reqMasked), m17Pen)
		done <- err
	}()
	untilWaiting(t, s, unlock, done)
	pushFile(t, s, dir, fd, "req.txt", []byte("pushed\n"))
	unlock()
	if err := <-done; !errors.Is(err, ErrConflict) {
		t.Fatalf("err %v", err)
	}
	if got := stored(t, s, eng, fd, "req.txt"); got != "pushed\n" {
		t.Fatalf("stored:\n%s", got)
	}
}

// A picture is redacted with a picture, a text with a text.
func TestRedactKindMustMatch(t *testing.T) {
	s, dir, fd := newFinding(t)
	addFile(t, s, fd, "shot.png", pngBytes(t, color.White), m17Pen)
	addFile(t, s, fd, "req.txt", []byte(reqText), m17Pen)
	head := last(t, dir, "%H")
	for _, c := range []struct {
		what, name string
		data       []byte
	}{
		{"a text over a picture", "shot.png", []byte("text")},
		{"a picture over a text", "req.txt", pngBytes(t, color.Black)},
		{"a PDF over a picture", "shot.png", []byte("%PDF-1.7\n")},
		{"a PDF over a text", "req.txt", []byte("%PDF-1.7\n")},
		{"a pcap so short that it reads as text", "req.txt", []byte(pcapHead[:4])},
		{"a program over a picture", "shot.png", []byte(elfHead)},
		{"a program over a text", "req.txt", []byte(elfHead)},
	} {
		if err := s.ReplaceAttachment(eng, fd, c.name, c.data, m17Pen); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), sameKind) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	if err := s.ReplaceAttachment(eng, fd, "req.txt", bytes.Repeat([]byte("a"), MaxAttachment+1), m17Pen); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a text over 10 MB: %v", err)
	}
	if last(t, dir, "%H") != head {
		t.Fatal("a refused copy made a commit")
	}
}

// Evidence is not redacted: what git has of it is a pointer, and a copy
// written over that would leave bytes nobody can purge. A redacted text does
// not become a pointer either.
func TestRedactRefusesPointer(t *testing.T) {
	s, dir, fd := newFinding(t)
	withEvidence(t, s, fd, "cap.txt")
	pushFile(t, s, dir, fd, "cap.png", pointerTo([]byte("%PDF-1.7 not held")).Bytes())
	addFile(t, s, fd, "req.txt", []byte(reqText), m17Pen)
	head := last(t, dir, "%H")
	refused := func(what, name string, data []byte, words string) {
		t.Helper()
		if err := s.ReplaceAttachment(eng, fd, name, data, m17Pen); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), words) {
			t.Errorf("%s: %v", what, err)
		}
	}
	refused("a pointer", "cap.txt", []byte(reqMasked), sameKind)
	refused("a purged pointer named as a picture", "cap.png", pngBytes(t, color.Black), sameKind)
	refused("a purged pointer named as a picture, with a text", "cap.png", []byte(reqMasked), sameKind)
	held := attachment(t, s, fd, "cap.txt")
	refused("a text that points at held bytes", "req.txt", Pointer{held.SHA256, held.Size}.Bytes(), sameKind)
	refused("a text that points at nothing", "req.txt", pointerTo([]byte("%PDF-1.7 none")).Bytes(), sameKind)
	refused("half a pointer", "req.txt", []byte(pointerVersion+"\nsize 5\n"), "the evidence pointer does not parse")
	if last(t, dir, "%H") != head {
		t.Fatal("a refused redaction made a commit")
	}
	if a := attachment(t, s, fd, "cap.txt"); !a.Evidence || a.Purged || a.HasOriginal {
		t.Fatalf("the evidence: %+v", a)
	}
}

// The same holds for a retest's copy: the name was evidence when the retest
// was made and is a text here since. The copy stays, and the report names it.
func TestRedactLeavesEvidenceInRetest(t *testing.T) {
	s, dir, fd := newFinding(t)
	withEvidence(t, s, fd, "req.txt")
	if err := s.DB().AddMembers(eng, "alice"); err != nil {
		t.Fatal(err)
	}
	retestFirst(t, s, "rt", eng)
	pushFile(t, s, dir, fd, "req.txt", []byte(reqText))
	rd, err := s.RedactAttachment(eng, fd, "req.txt", []byte(reqMasked), uAlice)
	if err != nil || !reflect.DeepEqual(rd, Redaction{Failed: []string{"rt"}}) {
		t.Fatalf("report %+v %v", rd, err)
	}
	if a := attachmentIn(t, s, "rt", fd, "req.txt"); !a.Evidence || a.Purged || a.HasOriginal {
		t.Fatalf("the retest's copy: %+v", a)
	}
}

// A redaction that changes nothing (the mask is there already) is no commit,
// no mark and no error.
func TestRedactSameIsNoChange(t *testing.T) {
	s, dir, fd := newFinding(t)
	addFile(t, s, fd, "req.txt", []byte(reqMasked), m17Pen)
	head := last(t, dir, "%H")
	rd, err := s.RedactAttachmentAt(eng, fd, "req.txt", BodyHash(reqMasked), []byte(reqMasked), m17Pen)
	if err != nil || !reflect.DeepEqual(rd, Redaction{}) {
		t.Fatalf("%+v %v", rd, err)
	}
	if last(t, dir, "%H") != head || hasOriginal(t, s, fd, "req.txt") {
		t.Fatal("a commit or a mark was made")
	}
}

// The file as it is, saved without a box or a mask, changes nothing: no
// commit, no mark, and the sign-offs stay. Also a stored WebP or BMP, which an
// upload would turn into a PNG, and a report picture.
func TestRedactSavedAsItIs(t *testing.T) {
	s, dir, fd := ready(t)
	files := map[string][]byte{"shot.png": pngBytes(t, color.White), "shot.webp": webpBytes(t), "shot.bmp": bmpBytes(t, color.White), "loop.gif": gifBytes(t), "req.txt": []byte(reqText)}
	at := filepath.Join(reportDir(dir), "attachments")
	if err := os.MkdirAll(at, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		attachFile(t, dir, fd, name, data)
		if err := os.WriteFile(filepath.Join(at, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	commitAs(t, dir, "add", "findings", "report")
	commitAs(t, dir, "commit", "-q", "-m", "files")
	s.Invalidate(eng)
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	for name, data := range files {
		if rd, err := s.RedactAttachmentAt(eng, fd, name, BodyHash(string(data)), data, uAlice); err != nil || !reflect.DeepEqual(rd, Redaction{}) {
			t.Errorf("%s: %+v %v", name, rd, err)
		}
		if hasOriginal(t, s, fd, name) {
			t.Errorf("%s: marked", name)
		}
		if name != "req.txt" {
			if err := s.RedactReportAttachment(eng, name, BodyHash(string(data)), data, uAlice); err != nil || reportPic(t, s, name).HasOriginal {
				t.Errorf("the report's %s: %v, marked %v", name, err, reportPic(t, s, name).HasOriginal)
			}
		}
	}
	if last(t, dir, "%H") != head {
		t.Errorf("a commit was made: %s", last(t, dir, "%s"))
	}
	if m := load(t, s, fd).F.Meta; !reflect.DeepEqual(m.ClearedBy, []string{"bob"}) {
		t.Errorf("signed off by %v", m.ClearedBy)
	}
}

// A sign-off is for the text as it was.
func TestRedactTextDropsSignOffs(t *testing.T) {
	s, _, fd := ready(t)
	addFile(t, s, fd, "req.txt", []byte(reqText), uAlice)
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	if c := load(t, s, fd).F.Meta.ClearedBy; !reflect.DeepEqual(c, []string{"bob"}) {
		t.Fatalf("not signed off: %v", c)
	}
	if err := s.ReplaceAttachment(eng, fd, "req.txt", []byte(reqMasked), uAlice); err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, fd).F.Meta; m.Status != "verification" || len(m.ClearedBy) != 0 {
		t.Fatalf("%s, signed off by %v", m.Status, m.ClearedBy)
	}
}
