package store

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// retestFirst makes the retest id of source's finding F-001, which is
// complete for the copy only.
func retestFirst(t *testing.T, s *Store, id, source string) {
	t.Helper()
	whileComplete(t, s, source, "F-001", func() {
		if err := s.CreateRetest(Engagement{ID: id, Name: id}, source, []string{"F-001"}, "", uDora); err != nil {
			t.Fatal(err)
		}
	})
}

// evidenceOf reads the bytes of an evidence attachment.
func evidenceOf(t *testing.T, s *Store, e, fd, name string) []byte {
	t.Helper()
	f, _, err := s.OpenEvidence(e, fd, name, uDora)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// noEvidenceDir checks that engagement e has no evidence folder.
func noEvidenceDir(t *testing.T, dir, e string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(dir, ".yars", "evidence", e)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s has an evidence folder (%v): %v", e, err, evidenceFiles(t, dir, e))
	}
}

// A retest has its own name for the bytes: a purge of the original leaves
// them there. The size has no limit, as it is the pointer that git gets.
func TestRetestHoldsItsOwnEvidence(t *testing.T) {
	s, dir, fd := newFinding(t)
	data, p := withEvidence(t, s, fd, "cap.pcap")
	withEvidence(t, s, fd, "same.pcap")
	// larger than a git file a retest takes; a hole, so that nothing is written
	big := Pointer{SHA256: strings.Repeat("ab", 32), Size: maxRead + 1}
	if err := os.Truncate(holdBytes(t, dir, eng, big, nil), big.Size); err != nil {
		t.Fatal(err)
	}
	attachFile(t, dir, fd, "big.pcap", big.Bytes())

	retestFirst(t, s, "rt", eng)
	for name, want := range map[string]Pointer{"cap.pcap": p, "same.pcap": p, "big.pcap": big} {
		if a := attachmentIn(t, s, "rt", fd, name); !a.Evidence || a.Purged || a.SHA256 != want.SHA256 || a.Size != want.Size {
			t.Errorf("the copy: %+v", a)
		}
	}
	if l := evidenceFiles(t, dir, "rt"); !slices.Equal(l, slices.Sorted(slices.Values([]string{p.SHA256, big.SHA256}))) {
		t.Errorf("evidence folder: %v", l)
	}
	rt := filepath.Join(dir, "engagements", "rt")
	if got := git(t, rt, "show", "HEAD:findings/"+fd+"/attachments/cap.pcap"); got+"\n" != string(p.Bytes()) {
		t.Errorf("in git:\n%s", got)
	}
	if st := git(t, rt, "status", "--porcelain"); st != "" {
		t.Errorf("not clean:\n%s", st)
	}
	// no second copy on a disk that has links
	held := func(e string) string { return filepath.Join(dir, ".yars", "evidence", e, p.SHA256) }
	if os.Link(held(eng), filepath.Join(dir, "probe")) == nil {
		a, errA := os.Stat(held(eng))
		b, errB := os.Stat(held("rt"))
		if errA != nil || errB != nil || !os.SameFile(a, b) {
			t.Errorf("the bytes are on disk twice (%v, %v)", errA, errB)
		}
	}

	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	if !attachment(t, s, fd, "cap.pcap").Purged {
		t.Error("the original is not purged")
	}
	if !bytes.Equal(evidenceOf(t, s, "rt", fd, "cap.pcap"), data) {
		t.Error("the retest's bytes differ")
	}
}

// What was purged before the retest is purged there too.
func TestRetestOfPurgedPointer(t *testing.T) {
	s, dir, fd := newFinding(t)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	retestFirst(t, s, "rt", eng)
	if a := attachmentIn(t, s, "rt", fd, "cap.pcap"); !a.Evidence || !a.Purged || a.SHA256 != p.SHA256 {
		t.Fatalf("%+v", a)
	}
	noEvidenceDir(t, dir, "rt")
}

func TestLinkEvidenceSourceGone(t *testing.T) {
	s, dir, _ := newFinding(t)
	p := pointerTo([]byte("%PDF-1.7 gone"))
	if err := s.linkEvidence(eng, "rt", p); err != nil {
		t.Fatal(err)
	}
	noEvidenceDir(t, dir, "rt")
	// purged between the question and the copy
	if err := s.copyEvidence(eng, "rt", p); err != nil {
		t.Fatal(err)
	}
	if l := evidenceFiles(t, dir, "rt"); len(l) != 0 {
		t.Fatalf("left: %v", l)
	}
}

// A disk without hard links gets a copy.
func TestLinkEvidenceCopies(t *testing.T) {
	s, dir, _ := newFinding(t)
	data := fileOf(pcapHead, 5000)
	p := pointerTo(data)
	from := holdBytes(t, dir, eng, p, data)
	if err := s.copyEvidence(eng, "rt", p); err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(dir, ".yars", "evidence", "rt", p.SHA256)
	if b, err := os.ReadFile(to); err != nil || !bytes.Equal(b, data) {
		t.Fatalf("%d bytes, %v", len(b), err)
	}
	if l := evidenceFiles(t, dir, "rt"); !slices.Equal(l, []string{p.SHA256}) {
		t.Fatalf("evidence folder: %v", l)
	}
	a, errA := os.Stat(from)
	b, errB := os.Stat(to)
	if errA != nil || errB != nil || os.SameFile(a, b) || b.Mode().Perm() != 0o600 {
		t.Fatalf("not a copy of its own: %v %v %v", b, errA, errB)
	}
	// bytes that are cut off are no copy
	short := Pointer{SHA256: strings.Repeat("ab", 32), Size: 100}
	holdBytes(t, dir, eng, short, data[:50])
	if err := s.copyEvidence(eng, "rt", short); err == nil || strings.Contains(err.Error(), short.SHA256) {
		t.Fatalf("cut off: %v", err)
	}
	if l := evidenceFiles(t, dir, "rt"); !slices.Equal(l, []string{p.SHA256}) {
		t.Fatalf("evidence folder: %v", l)
	}
}

// A retest that cannot be made leaves no bytes, and the original keeps its
// own.
func TestRetestFailureRemovesEvidence(t *testing.T) {
	s, dir, fd := newFinding(t)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	lock := filepath.Join(dir, ".git", "index.lock") // the last step fails
	if err := os.WriteFile(lock, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	whileComplete(t, s, eng, "F-001", func() {
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{fd}, "", uDora); err == nil {
			t.Fatal("made though the main repository refused")
		}
	})
	noEvidenceDir(t, dir, "rt")
	if st, err := s.db.State("rt", "F-001"); err != nil || st.RetestSource != "" {
		t.Fatalf("a link was left: %+v %v", st, err)
	}
	if !EvidenceHeld(dir, eng, p) {
		t.Fatal("the original's bytes are gone")
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	retestFirst(t, s, "rt", eng)
	if attachmentIn(t, s, "rt", fd, "cap.pcap").Purged {
		t.Fatal("tried again, the copy is purged")
	}
}

func TestRetestOfArchivedSource(t *testing.T) {
	s, _, fd := newFinding(t)
	data, _ := withEvidence(t, s, fd, "cap.pcap")
	whileComplete(t, s, eng, "F-001", func() {
		if err := s.Archive(eng, uDora); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{fd}, "", uDora); err != nil {
			t.Fatal(err)
		}
	})
	if !bytes.Equal(evidenceOf(t, s, "rt", fd, "cap.pcap"), data) {
		t.Fatal("the retest's bytes differ")
	}
}

// What a deleted engagement with the same ID left is not the new one's. An
// engagement that is there keeps its bytes when a second one is refused.
func TestNewEngagementStartsWithoutEvidence(t *testing.T) {
	s, dir, fd := newFinding(t)
	data, p := withEvidence(t, s, fd, "cap.pcap")
	for _, id := range []string{"beta", "gamma", "rt"} {
		holdBytes(t, dir, id, p, data)
	}
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "B"}, alice); err != nil {
		t.Fatal(err)
	}
	noEvidenceDir(t, dir, "beta")
	if err := New(s.repo, s.Config(), nil).CreateEngagement(Engagement{ID: "gamma", Name: "C"}, alice); err != nil {
		t.Fatal(err)
	}
	noEvidenceDir(t, dir, "gamma")
	// a retest of a finding without evidence
	other, err := s.CreateFinding("beta", "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	if other.F.Meta.ID != "F-001" {
		t.Fatalf("the finding is %s", other.F.Meta.ID)
	}
	retestFirst(t, s, "rt", "beta")
	noEvidenceDir(t, dir, "rt")

	if err := s.CreateEngagement(Engagement{ID: eng, Name: "again"}, alice); err == nil {
		t.Fatal("made twice")
	}
	whileComplete(t, s, "beta", "F-001", func() {
		if err := s.CreateRetest(Engagement{ID: eng, Name: "again"}, "beta", []string{"F-001"}, "", uDora); err == nil {
			t.Fatal("made twice, as a retest")
		}
	})
	if !EvidenceHeld(dir, eng, p) {
		t.Fatal("a refused creation removed the bytes")
	}
}

// While the disk does not say whether an engagement is there, its ID is not
// free: a new one is refused, and the rows and the bytes stay.
func TestUnreadableEngagementKeepsEvidence(t *testing.T) {
	s, dir, fd := newFinding(t)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	if err := s.AddMembers(eng, []string{"alice"}, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "B"}, alice); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateFinding("beta", "XSS", alice); err != nil {
		t.Fatal(err)
	}
	// a file in the folder's place: an error that is not "no such file", for
	// root too
	engs := filepath.Join(dir, "engagements")
	fault := func() {
		t.Helper()
		if err := errors.Join(os.Rename(engs, engs+".away"), os.WriteFile(engs, nil, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what string, err error) {
		t.Helper()
		if err := errors.Join(os.Remove(engs), os.Rename(engs+".away", engs)); err != nil {
			t.Fatal(err)
		}
		// the server's fault, not a wrong value of the form
		if err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrInvalidValue) {
			t.Errorf("%s: %v", what, err)
		}
		if m, err := s.db.Members(eng); err != nil || !slices.Contains(m, "alice") {
			t.Errorf("%s: the team is %v (%v)", what, m, err)
		}
		if !EvidenceHeld(dir, eng, p) {
			t.Errorf("%s: the bytes are gone", what)
		}
	}

	// a retest reads its source first: the fault comes while it waits
	unlock := s.LockEngagement(eng)
	done := make(chan error, 1)
	go func() {
		done <- s.CreateRetest(Engagement{ID: eng, Name: "again"}, "beta", []string{"F-001"}, "", uDora)
	}()
	untilWaiting(t, s, unlock, done)
	fault()
	unlock()
	check("a retest", <-done)

	holdBytes(t, dir, eng, p, fileOf(pcapHead, 5000)) // whatever the retest did
	fault()
	check("an engagement", s.CreateEngagement(Engagement{ID: eng, Name: "again"}, alice))
}

// Both findings are in one engagement: the merge copies the pointer, and the
// bytes stay once.
func TestMergeCopiesPointer(t *testing.T) {
	s, dir, fd := newFinding(t)
	src, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	_, p := withEvidence(t, s, src.Dir, "cap.pcap")
	if err := s.Merge(eng, src.Dir, fd, uDora); err != nil {
		t.Fatal(err)
	}
	if a := attachment(t, s, fd, "cap.pcap"); !a.Evidence || a.Purged || a.SHA256 != p.SHA256 || a.Size != p.Size {
		t.Fatalf("%+v", a)
	}
	if l := evidenceFiles(t, dir, eng); !slices.Equal(l, []string{p.SHA256}) {
		t.Fatalf("evidence folder: %v", l)
	}
}

// A start that finds a retest before its first commit lists it when every
// copy is there. For evidence that is the pointer, and the bytes unless the
// original's are purged too.
func TestWholeRetestWithEvidenceStaysListed(t *testing.T) {
	s, _, fd := newFinding(t)
	withEvidence(t, s, fd, "cap.pcap")
	addFile(t, s, fd, "req.txt", []byte("GET / HTTP/1.1\r\n\r\n"), m17Pen)
	addFile(t, s, fd, "old.pdf", []byte("%PDF-1.7 purged before the retest"), m17Pen)
	if err := s.PurgeEvidence(eng, fd, "old.pdf", uDora); err != nil {
		t.Fatal(err)
	}
	retestFirst(t, s, "rt", eng)
	listed := func(when string) {
		t.Helper()
		if hidden, err := s.HideHalfCopied("rt"); err != nil || hidden {
			t.Fatalf("%s: hidden %v, %v", when, hidden, err)
		}
		if _, err := s.Engagement("rt"); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
	}
	listed("whole")
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	listed("purged in the original since")
	if err := s.PurgeEvidence("rt", fd, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	listed("purged in both")
}

func TestRetestWithoutItsEvidenceIsHidden(t *testing.T) {
	for name, lose := range map[string]func(pointer, held string) error{
		"no bytes": func(_, held string) error { return os.Remove(held) },
		"bytes cut off": func(_, held string) error {
			// a file of its own: the original's is the same one
			return errors.Join(os.Remove(held), os.WriteFile(held, []byte(pcapHead), 0o600))
		},
		"no pointer":       func(pointer, _ string) error { return os.Remove(pointer) },
		"an empty pointer": func(pointer, _ string) error { return os.WriteFile(pointer, nil, 0o600) },
		"another pointer": func(pointer, _ string) error {
			return os.WriteFile(pointer, Pointer{SHA256: strings.Repeat("ab", 32), Size: 5000}.Bytes(), 0o600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, dir, fd := newFinding(t)
			_, p := withEvidence(t, s, fd, "cap.pcap")
			retestFirst(t, s, "rt", eng)
			if err := lose(filepath.Join(dir, "engagements", "rt", "findings", fd, "attachments", "cap.pcap"), filepath.Join(dir, ".yars", "evidence", "rt", p.SHA256)); err != nil {
				t.Fatal(err)
			}
			if hidden, err := s.HideHalfCopied("rt"); err != nil || !hidden {
				t.Fatalf("hidden %v, %v", hidden, err)
			}
			if _, err := s.Engagement("rt"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("still listed: %v", err)
			}
			if !EvidenceHeld(dir, eng, p) {
				t.Fatal("the original's bytes are gone")
			}
		})
	}
}
