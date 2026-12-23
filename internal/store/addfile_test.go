package store

import (
	"bytes"
	"errors"
	"fmt"
	"image/color"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/workflow"
)

// fileOf is a file of n bytes that starts with head.
func fileOf(head string, n int) []byte {
	b := bytes.Repeat([]byte("0123456789abcde\n"), n/16+1)
	copy(b, head)
	return b[:n]
}

const (
	pcapHead = "\xd4\xc3\xb2\xa1\x02\x00\x04\x00"
	elfHead  = "\x7fELF\x02\x01\x01\x00"
)

// evidenceFiles lists what engagement e has in its evidence folder, the
// temporary files too.
func evidenceFiles(t *testing.T, dir, e string) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(dir, ".yars", "evidence", e))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// noEvidence checks that no bytes and no temporary file are on disk.
func noEvidence(t *testing.T, dir string) {
	t.Helper()
	if l := evidenceFiles(t, dir, eng); len(l) != 0 {
		t.Fatalf("left in the evidence folder: %v", l)
	}
}

// commits counts the commits of the test engagement.
func commits(t *testing.T, dir string) string {
	t.Helper()
	return git(t, filepath.Join(dir, "engagements", eng), "rev-list", "--count", "HEAD")
}

func addFile(t *testing.T, s *Store, fd, name string, data []byte, a Actor) Added {
	t.Helper()
	got, err := s.AddFile(eng, fd, name, bytes.NewReader(data), a)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return got
}

func heldBytes(t *testing.T, dir string, p Pointer) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, ".yars", "evidence", eng, p.SHA256))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// outsideCommit makes the next write of s meet a repository that moved, as a
// push would.
func outsideCommit(t *testing.T, s *Store, dir string, before func()) {
	t.Helper()
	ed := filepath.Join(dir, "engagements", eng)
	s.beforeWrite = func() {
		if before != nil {
			before()
		}
		os.WriteFile(filepath.Join(ed, "README.md"), []byte("pushed\n"), 0o644)
		git(t, ed, "add", "README.md")
		git(t, ed, "commit", "-qm", "push")
	}
	t.Cleanup(func() { s.beforeWrite = nil })
}

func TestAddFileSmallGoesToGit(t *testing.T) {
	s, dir, fd := newFinding(t)
	img, txt := pngBytes(t, color.White), []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if got := addFile(t, s, fd, "My Shot.png", img, m17Pen); got != (Added{Name: "My-Shot.png", Image: true}) {
		t.Fatalf("png: %+v", got)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|F-001: attach My-Shot.png" {
		t.Fatalf("commit %q", got)
	}
	if got := addFile(t, s, fd, "req.txt", txt, m17Pen); got != (Added{Name: "req.txt"}) {
		t.Fatalf("text: %+v", got)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|F-001: attach req.txt" {
		t.Fatalf("commit %q", got)
	}
	for name, want := range map[string][]byte{"My-Shot.png": img, "req.txt": txt} {
		if b, err := s.ReadAttachment(eng, fd, "attachments/"+name); err != nil || !bytes.Equal(b, want) {
			t.Fatalf("%s: %d bytes, %v", name, len(b), err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ".yars", "evidence")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("an evidence folder was made: %v", err)
	}
}

// A file git would not take is kept beside it: one commit with the pointer,
// and the bytes once, for the service user alone.
func TestAddFileEvidence(t *testing.T) {
	s, dir, fd := newFinding(t)
	data := fileOf(pcapHead, MaxAttachment+1000)
	p, before := pointerTo(data), commits(t, dir)
	if got := addFile(t, s, fd, "../cap.pcap", data, m17Pen); got != (Added{Name: "cap.pcap"}) {
		t.Fatalf("%+v", got)
	}
	if got := last(t, dir, "%an|%s"); got != "alice|F-001: attach cap.pcap" {
		t.Fatalf("commit %q", got)
	}
	ed := filepath.Join(dir, "engagements", eng)
	if n := git(t, ed, "rev-list", "--count", "HEAD~1"); n != before {
		t.Fatalf("%s commits before the last, want %s", n, before)
	}
	if got := git(t, ed, "show", "HEAD:findings/"+fd+"/attachments/cap.pcap"); got+"\n" != string(p.Bytes()) {
		t.Fatalf("in git:\n%s", got)
	}
	if st := git(t, ed, "status", "--porcelain"); st != "" {
		t.Fatalf("not clean:\n%s", st)
	}
	if l := evidenceFiles(t, dir, eng); !slices.Equal(l, []string{p.SHA256}) {
		t.Fatalf("evidence folder: %v", l)
	}
	if !bytes.Equal(heldBytes(t, dir, p), data) {
		t.Fatal("the bytes differ")
	}
	for _, f := range []struct {
		path string
		mode fs.FileMode
	}{{p.SHA256, 0o600}, {"", 0o700}} {
		if fi, err := os.Stat(filepath.Join(dir, ".yars", "evidence", eng, f.path)); err != nil || fi.Mode().Perm() != f.mode {
			t.Fatalf("%q: %v %v", f.path, fi.Mode(), err)
		}
	}
	if a := attachment(t, s, fd, "cap.pcap"); !a.Evidence || a.Purged || a.Size != int64(len(data)) || a.SHA256 != p.SHA256 {
		t.Fatalf("listed as %+v", a)
	}
	// the same name again gets a suffix, as any attachment
	if got := addFile(t, s, fd, "cap.pcap", []byte(pcapHead), m17Pen); got.Name != "cap-2.pcap" {
		t.Fatalf("second %+v", got)
	}
}

func TestAddFileSameBytesOneFile(t *testing.T) {
	s, dir, fd := newFinding(t)
	data := fileOf(pcapHead, 5000)
	p := pointerTo(data)
	addFile(t, s, fd, "a.pcap", data, m17Pen)
	addFile(t, s, fd, "b.pcap", data, m17Pen)
	if l := evidenceFiles(t, dir, eng); !slices.Equal(l, []string{p.SHA256}) {
		t.Fatalf("evidence folder: %v", l)
	}
	for _, name := range []string{"a.pcap", "b.pcap"} {
		if a := attachment(t, s, fd, name); a.SHA256 != p.SHA256 || a.Purged {
			t.Fatalf("%+v", a)
		}
	}
}

// gate says on arrived that the body is read up to it, and ends the body once
// release is closed.
type gate struct {
	arrived chan<- struct{}
	release <-chan struct{}
}

func (g gate) Read([]byte) (int, error) {
	g.arrived <- struct{}{}
	<-g.release
	return 0, io.EOF
}

func TestAddFileSameBytesAtOnce(t *testing.T) {
	const n = 4
	s, dir, fd := newFinding(t)
	data := fileOf(pcapHead, 5000)
	p, before := pointerTo(data), commits(t, dir)
	arrived, release, done := make(chan struct{}, n), make(chan struct{}), make(chan error, n)
	for i := range n {
		go func() {
			_, err := s.AddFile(eng, fd, fmt.Sprintf("cap%d.pcap", i), io.MultiReader(bytes.NewReader(data), gate{arrived, release}), m17Pen)
			done <- err
		}()
	}
	for range n {
		select {
		case <-arrived:
		case err := <-done:
			t.Fatalf("ended before its body did: %v", err)
		}
	}
	// all four are under way at once, each with a file of its own
	if l := evidenceFiles(t, dir, eng); len(l) != n || slices.Contains(l, p.SHA256) {
		t.Errorf("while the bodies are read: %v", l)
	}
	close(release)
	for range n {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if l := evidenceFiles(t, dir, eng); !slices.Equal(l, []string{p.SHA256}) {
		t.Fatalf("evidence folder: %v", l)
	}
	if got := git(t, filepath.Join(dir, "engagements", eng), "rev-list", "--count", fmt.Sprintf("HEAD~%d", n)); got != before {
		t.Fatalf("%s commits before the last %d, want %s", got, n, before)
	}
	as, err := s.Attachments(eng, fd)
	if err != nil || len(as) != n || slices.ContainsFunc(as, func(a Attachment) bool { return a.Purged || !a.Evidence }) {
		t.Fatalf("%+v %v", as, err)
	}
}

// Over what git takes, text is evidence, a picture is too large, and any
// other file is refused for its type.
func TestAddFileLargeText(t *testing.T) {
	s, dir, fd := newFinding(t)
	if _, err := s.AddFile(eng, fd, "big.png", bytes.NewReader(append(pngBytes(t, color.White), make([]byte, MaxAttachment)...)), m17Pen); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("png: %v", err)
	}
	_, err := s.AddFile(eng, fd, "big.bin", bytes.NewReader(fileOf(elfHead, MaxAttachment+1)), m17Pen)
	if !errors.Is(err, ErrInvalidValue) || errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "only images, text, PDF, pcap, ZIP and video files can be attached") {
		t.Fatalf("elf: %v", err)
	}
	noEvidence(t, dir)
	// the largest text git takes, and one byte more
	if got := addFile(t, s, fd, "git.txt", fileOf("", MaxAttachment), m17Pen); got.Name != "git.txt" {
		t.Fatalf("%+v", got)
	}
	noEvidence(t, dir)
	data := fileOf("", MaxAttachment+1)
	if got := addFile(t, s, fd, "big.txt", data, m17Pen); got != (Added{Name: "big.txt"}) {
		t.Fatalf("%+v", got)
	}
	p := pointerTo(data)
	if !bytes.Equal(heldBytes(t, dir, p), data) {
		t.Fatal("the bytes differ")
	}
	if a := attachment(t, s, fd, "big.txt"); !a.Evidence || a.Purged || a.SHA256 != p.SHA256 {
		t.Fatalf("%+v", a)
	}
	if a := attachment(t, s, fd, "git.txt"); a.Evidence {
		t.Fatalf("%+v", a)
	}
}

func TestAddFileOverLimit(t *testing.T) {
	s, dir, fd := newFinding(t)
	c := s.Config()
	c.Attachments.EvidenceMaxMB = 1
	s.SetConfig(c)
	head := last(t, dir, "%H")
	if _, err := s.AddFile(eng, fd, "r.pdf", bytes.NewReader(fileOf("%PDF-1.7\n", 1<<20+1)), m17Pen); !errors.Is(err, ErrEvidenceTooLarge) || !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("one byte over: %v", err)
	}
	noEvidence(t, dir)
	if last(t, dir, "%H") != head {
		t.Fatal("a commit was made")
	}
	if got := addFile(t, s, fd, "r.pdf", fileOf("%PDF-1.7\n", 1<<20), m17Pen); got.Name != "r.pdf" {
		t.Fatalf("at the limit: %+v", got)
	}
}

// A body that breaks off leaves nothing, and its own error comes back: the
// website tells a body over its cap from one that ended early.
func TestAddFileBrokenBody(t *testing.T) {
	s, dir, fd := newFinding(t)
	head := last(t, dir, "%H")
	broken := errors.New("the line is gone")
	for name, read := range map[string][]byte{
		"r.pdf":     fileOf("%PDF-1.7\n", 1<<20),
		"short.pdf": []byte("%PDF-1.7\n"), // before the type is known
		"req.txt":   fileOf("GET / HTTP/1.1\r\n", 5000),
		"big.txt":   fileOf("", MaxAttachment+5000),
	} {
		if _, err := s.AddFile(eng, fd, name, io.MultiReader(bytes.NewReader(read), iotest.ErrReader(broken)), m17Pen); !errors.Is(err, broken) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	noEvidence(t, dir)
	if last(t, dir, "%H") != head {
		t.Fatal("a commit was made")
	}
}

// Who adds the file is asked once, when all of it is read and nothing is
// stored, into git or beside it. A refusal leaves nothing.
func TestAddFileByAsksAfterTheFile(t *testing.T) {
	s, dir, fd := newFinding(t)
	head, gone := last(t, dir, "%H"), errors.New("the account is gone")
	for name, data := range map[string][]byte{
		"cap.pcap": fileOf(pcapHead, 50<<10),
		"req.txt":  fileOf("GET / HTTP/1.1\r\n", 50<<10),
		"big.txt":  fileOf("", MaxAttachment+5000),
	} {
		body, asked := bytes.NewReader(data), 0
		if _, err := s.AddFileBy(eng, fd, name, body, func() (Actor, error) {
			if asked++; body.Len() != 0 || slices.ContainsFunc(evidenceFiles(t, dir, eng), sha256Re.MatchString) {
				t.Errorf("%s: asked with %d bytes to read and %v stored", name, body.Len(), evidenceFiles(t, dir, eng))
			}
			return nil, gone
		}); !errors.Is(err, gone) || asked != 1 {
			t.Fatalf("%s: %v, asked %d times", name, err, asked)
		}
	}
	noEvidence(t, dir)
	if last(t, dir, "%H") != head {
		t.Fatal("a commit was made")
	}
}

// The bytes are in place before the pointer is written, and go again when it
// is not committed.
func TestAddFileFailedCommitRemovesNewBytes(t *testing.T) {
	s, dir, fd := newFinding(t)
	data := fileOf(pcapHead, 5000)
	p := pointerTo(data)
	seen := false
	outsideCommit(t, s, dir, func() { seen = EvidenceHeld(dir, eng, p) })
	if _, err := s.AddFile(eng, fd, "cap.pcap", bytes.NewReader(data), m17Pen); !errors.Is(err, ErrConflict) {
		t.Fatalf("err %v", err)
	}
	if !seen {
		t.Fatal("the pointer would have been written before its bytes")
	}
	noEvidence(t, dir)
	if as, err := s.Attachments(eng, fd); err != nil || len(as) != 0 {
		t.Fatalf("%+v %v", as, err)
	}
}

// The bytes are put in place under the engagement's lock, as the commit is: a
// purge of the same file cannot come between the two.
func TestAddFilePlacesBytesUnderTheLock(t *testing.T) {
	s, dir, fd := newFinding(t)
	data := fileOf(pcapHead, 5000)
	p := pointerTo(data)
	unlock := s.LockEngagement(eng)
	done := make(chan error, 1)
	go func() {
		_, err := s.AddFile(eng, fd, "cap.pcap", bytes.NewReader(data), m17Pen)
		done <- err
	}()
	untilWaiting(t, s, unlock, done)
	// the body is read by now, into a file of its own
	if l := evidenceFiles(t, dir, eng); len(l) != 1 || !strings.HasPrefix(l[0], evidenceTmp) {
		t.Errorf("while the lock is held: %v", l)
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if l := evidenceFiles(t, dir, eng); !slices.Equal(l, []string{p.SHA256}) {
		t.Fatalf("evidence folder: %v", l)
	}
}

func TestAddFileFailedCommitKeepsSharedBytes(t *testing.T) {
	s, dir, fd := newFinding(t)
	data := fileOf(pcapHead, 5000)
	p := pointerTo(data)
	addFile(t, s, fd, "a.pcap", data, m17Pen)
	outsideCommit(t, s, dir, nil)
	if _, err := s.AddFile(eng, fd, "b.pcap", bytes.NewReader(data), m17Pen); !errors.Is(err, ErrConflict) {
		t.Fatalf("err %v", err)
	}
	if l := evidenceFiles(t, dir, eng); !slices.Equal(l, []string{p.SHA256}) {
		t.Fatalf("evidence folder: %v", l)
	}
	if attachment(t, s, fd, "a.pcap").Purged {
		t.Fatal("the bytes of another pointer are gone")
	}
}

// An upload that git reports as failed though its commit stands keeps its
// bytes. Here git finds its index.lock gone after it moved the branch.
func TestAddFileKeepsBytesOfStandingCommit(t *testing.T) {
	s, dir, fd := newFinding(t)
	data := fileOf(pcapHead, 5000)
	p := pointerTo(data)
	ed := filepath.Join(dir, "engagements", eng)
	hook := "#!/bin/sh\nif [ \"$1\" = committed ]; then rm -f .git/index.lock; fi\n"
	if err := os.WriteFile(filepath.Join(ed, ".git", "hooks", "reference-transaction"), []byte(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	// the name is not the one that is stored
	if _, err := s.AddFile(eng, fd, "my cap.pcap", bytes.NewReader(data), m17Pen); err == nil {
		t.Fatal("git reported no error")
	}
	if got := git(t, ed, "show", "HEAD:findings/"+fd+"/attachments/my-cap.pcap"); got+"\n" != string(p.Bytes()) {
		t.Fatalf("in git:\n%s", got)
	}
	if !EvidenceHeld(dir, eng, p) {
		t.Fatal("the bytes of a committed pointer are gone")
	}
}

// git can report an error for a commit that stands (a timeout): bytes that
// HEAD names stay, and so do bytes of a repository that cannot be asked.
func TestDropNewBytesKeepsCommitted(t *testing.T) {
	s, dir, fd := newFinding(t)
	data := fileOf(pcapHead, 5000)
	p := pointerTo(data)
	addFile(t, s, fd, "cap.pcap", data, m17Pen)
	s.dropNewBytes(eng, fd, "cap.pcap", p.SHA256)
	if !EvidenceHeld(dir, eng, p) {
		t.Fatal("the bytes of a committed pointer are gone")
	}
	holdBytes(t, dir, "norepo", p, data)
	s.dropNewBytes("norepo", fd, "other.pcap", p.SHA256)
	if !EvidenceHeld(dir, "norepo", p) {
		t.Fatal("bytes are gone whose repository could not be read")
	}
	s.dropNewBytes(eng, fd, "other.pcap", p.SHA256)
	if EvidenceHeld(dir, eng, p) {
		t.Fatal("the bytes of a name HEAD does not have are still there")
	}
}

// Bytes a stop left without a pointer are used by the next upload of the
// same file, unless their size shows that they are not whole.
func TestAddFileUsesOrphanBytes(t *testing.T) {
	s, dir, fd := newFinding(t)
	whole, cut := fileOf(pcapHead, 5000), fileOf(pcapHead, 6000)
	before, err := os.Stat(holdBytes(t, dir, eng, pointerTo(whole), whole))
	if err != nil {
		t.Fatal(err)
	}
	holdBytes(t, dir, eng, pointerTo(cut), cut[:100])
	addFile(t, s, fd, "whole.pcap", whole, m17Pen)
	after, err := os.Stat(filepath.Join(dir, ".yars", "evidence", eng, pointerTo(whole).SHA256))
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("the bytes were written again (%v)", err)
	}
	addFile(t, s, fd, "cut.pcap", cut, m17Pen)
	if !bytes.Equal(heldBytes(t, dir, pointerTo(cut)), cut) {
		t.Fatal("the cut-off bytes were used")
	}
	if l := evidenceFiles(t, dir, eng); len(l) != 2 {
		t.Fatalf("evidence folder: %v", l)
	}
}

func TestAddFileNoDatabase(t *testing.T) {
	s, dir, fd := newFinding(t)
	clone := New(s.repo, config.Default(), nil)
	if _, err := clone.AddFile(eng, fd, "r.pdf", strings.NewReader("%PDF-1.7\n"), alice); !errors.Is(err, ErrNoDB) {
		t.Fatalf("pdf: %v", err)
	}
	if _, err := clone.AddFile(eng, fd, "big.txt", bytes.NewReader(fileOf("", MaxAttachment+1)), alice); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("large text: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".yars", "evidence")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("an evidence folder was made: %v", err)
	}
	if got, err := clone.AddFile(eng, fd, "shot.png", bytes.NewReader(pngBytes(t, color.White)), alice); err != nil || got != (Added{Name: "shot.png", Image: true}) {
		t.Fatalf("png: %+v %v", got, err)
	}
}

// Nothing is made for a finding that is not there.
func TestAddFileUnknownFinding(t *testing.T) {
	s, dir, fd := newFinding(t)
	for _, at := range [][2]string{{"nope", fd}, {eng, "F-009"}, {"../x", fd}, {eng, "../x"}} {
		if _, err := s.AddFile(at[0], at[1], "r.pdf", strings.NewReader("%PDF-1.7\n"), m17Pen); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v: %v", at, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ".yars", "evidence")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("an evidence folder was made: %v", err)
	}
}

func TestAddFileInVerificationDropsSignOffs(t *testing.T) {
	s, _, fd := ready(t)
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	if c := load(t, s, fd).F.Meta.ClearedBy; !slices.Contains(c, "bob") {
		t.Fatalf("not signed off: %v", c)
	}
	addFile(t, s, fd, "cap.pcap", []byte(pcapHead), uAlice)
	if m := load(t, s, fd).F.Meta; m.Status != "verification" || len(m.ClearedBy) != 0 {
		t.Fatalf("%s, signed off by %v", m.Status, m.ClearedBy)
	}
}

func TestAddFileCompleteNeedsDirector(t *testing.T) {
	s, dir, fd := newFinding(t)
	whileComplete(t, s, eng, "F-001", func() {
		if _, err := s.AddFile(eng, fd, "cap.pcap", strings.NewReader(pcapHead), uAlice); !denied(err) {
			t.Fatalf("the author: %v", err)
		}
		noEvidence(t, dir)
		addFile(t, s, fd, "cap.pcap", []byte(pcapHead), uDora)
		if st := load(t, s, fd).F.Meta.Status; st != "complete" {
			t.Fatalf("status %s", st)
		}
	})
}

func TestAddFileArchived(t *testing.T) {
	s, dir, fd := newFinding(t)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile(eng, fd, "cap.pcap", strings.NewReader(pcapHead), uDora); !errors.Is(err, ErrArchived) {
		t.Fatalf("err %v", err)
	}
	noEvidence(t, dir)
}

func TestAddFileSimple(t *testing.T) {
	s, dir, fd := simpleDraft(t)
	addFile(t, s, fd, "cap.pcap", []byte(pcapHead), sAnna)
	if got := last(t, dir, "%an|%s"); got != "anna|F-001: attach cap.pcap" {
		t.Fatalf("commit %q", got)
	}
	if a := attachment(t, s, fd, "cap.pcap"); !a.Evidence || a.Purged {
		t.Fatalf("%+v", a)
	}
}

// A text that is a pointer would list as evidence: it is taken only for bytes
// the engagement holds.
func TestAddAttachmentRefusesUnheldPointer(t *testing.T) {
	s, dir, fd := newFinding(t)
	data := []byte("%PDF-1.7 held")
	p := pointerTo(data)
	_, err := s.AddAttachment(eng, fd, "r.pdf", p.Bytes(), m17Pen)
	if want := "evidence sha256:" + p.SHA256[:4] + "… is not on the server; upload the file on the website"; !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), want) {
		t.Fatalf("not held: %v", err)
	}
	if _, err := s.AddAttachment(eng, fd, "r.pdf", []byte(pointerVersion+"\nsize 5\n"), m17Pen); !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "the evidence pointer does not parse") {
		t.Fatalf("does not parse: %v", err)
	}
	if _, err := s.AddFile(eng, fd, "r.pdf", bytes.NewReader(p.Bytes()), m17Pen); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("not held, as a file: %v", err)
	}
	if as, err := s.Attachments(eng, fd); err != nil || len(as) != 0 {
		t.Fatalf("%+v %v", as, err)
	}
	holdBytes(t, dir, eng, p, data)
	if _, err := s.AddAttachment(eng, fd, "r.pdf", p.Bytes(), m17Pen); err != nil {
		t.Fatalf("held: %v", err)
	}
	if a := attachment(t, s, fd, "r.pdf"); !a.Evidence || a.Purged {
		t.Fatalf("%+v", a)
	}
}

// The start removes what an upload left that a stop cut off. Whole bytes
// without a pointer stay: the same file uploaded again uses them.
func TestRecoverRemovesEvidenceTemps(t *testing.T) {
	s, dir, _ := newFinding(t)
	data := []byte("%PDF-1.7 whole")
	p := pointerTo(data)
	holdBytes(t, dir, eng, p, data)
	for e, n := range map[string]int{eng: 2, "deleted": 1} {
		for i := range n {
			f := filepath.Join(dir, ".yars", "evidence", e, fmt.Sprintf(".tmp-%016x", i))
			if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, []byte("cut off"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	s2, out := restarted(t, s)
	recovered(t, s2)
	if l := evidenceFiles(t, dir, eng); !slices.Equal(l, []string{p.SHA256}) {
		t.Fatalf("evidence folder: %v", l)
	}
	if l := evidenceFiles(t, dir, "deleted"); len(l) != 0 {
		t.Fatalf("the folder of another engagement: %v", l)
	}
	recs := out.With("start: files of uploads that a stop cut off were removed")
	if len(out.Records()) != 1 || len(recs) != 1 || recs[0].Str("count") != "3" {
		t.Fatalf("log:\n%s", out.Text())
	}
	s3, out := restarted(t, s)
	if recovered(t, s3); len(out.Records()) != 0 {
		t.Fatalf("a second start:\n%s", out.Text())
	}
}
