package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
)

// purged are the targets of the purges in the audit log, sorted.
func purged(t *testing.T, s *Store) (out []string) {
	t.Helper()
	for _, a := range purges(t, s) {
		if a.Actor != "dora" || a.Detail != "evidence" {
			t.Errorf("%+v", a)
		}
		out = append(out, a.Target)
	}
	slices.Sort(out)
	return out
}

// A move leaves the bytes where the finding was. A purge reaches them, however
// often it was moved, also in an engagement that is archived since.
func TestPurgeFollowsMove(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	if err := s.CreateEngagement(Engagement{ID: "gamma", Name: "G"}, alice); err != nil {
		t.Fatal(err)
	}
	_, p := withEvidence(t, s, fd, "cap.pcap")
	ref := moveTo(t, s, eng, fd, "beta")
	ref = moveTo(t, s, "beta", ref.Dir, "gamma")
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{eng, "beta", "gamma"} {
		if !EvidenceHeld(dir, e, p) {
			t.Fatalf("%s does not hold the bytes", e)
		}
	}
	head := commits(t, dir)
	if err := s.PurgeEvidence("gamma", ref.Dir, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{eng, "beta", "gamma"} {
		if l := evidenceFiles(t, dir, e); len(l) != 0 {
			t.Errorf("%s has %v", e, l)
		}
	}
	if got, want := purged(t, s), []string{eng + "/F-001/cap.pcap", "beta/F-001/cap.pcap", "gamma/F-001/cap.pcap"}; !slices.Equal(got, want) {
		t.Errorf("the audit log %v, want %v", got, want)
	}
	if commits(t, dir) != head {
		t.Error("the purge made a commit")
	}
	if err := s.PurgeEvidence("gamma", ref.Dir, "cap.pcap", uDora); err != nil || len(purged(t, s)) != 3 {
		t.Errorf("once more: %v, %v", err, purged(t, s))
	}
}

// Bytes that another finding there points at are its evidence, and stay.
func TestPurgeLeavesBytesInUse(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	data, p := withEvidence(t, s, fd, "cap.pcap")
	other, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	addFile(t, s, other.Dir, "same.pcap", data, m17Pen)
	ref := moveTo(t, s, eng, fd, "beta")
	if err := s.PurgeEvidence("beta", ref.Dir, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	if EvidenceHeld(dir, "beta", p) || !EvidenceHeld(dir, eng, p) || attachment(t, s, other.Dir, "same.pcap").Purged {
		t.Error("purged too little, or too much")
	}
	if got := purged(t, s); !slices.Equal(got, []string{"beta/F-001/cap.pcap"}) {
		t.Errorf("the audit log %v", got)
	}
}

// Another finding of the engagement that has the same file lost it too: the
// purge follows that one's move, under its own name there.
func TestPurgeFollowsTheOthers(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	data, p := withEvidence(t, s, fd, "cap.pcap")
	moveTo(t, s, eng, fd, "beta")
	b, err := s.CreateFinding("beta", "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddFile("beta", b.Dir, "same.pcap", strings.NewReader(string(data)), m17Pen); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeEvidence("beta", b.Dir, "same.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	if EvidenceHeld(dir, eng, p) || EvidenceHeld(dir, "beta", p) {
		t.Error("bytes are left")
	}
	if got := purged(t, s); !slices.Equal(got, []string{eng + "/F-001/cap.pcap", "beta/" + b.F.Meta.ID + "/same.pcap"}) {
		t.Errorf("the audit log %v", got)
	}
}

// When the old copy cannot be removed, the file stays here too, and with it its
// Purge: the next one ends it. Neither the error nor the log names the file.
func TestPurgeFollowsMoveAgain(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	data, p := withEvidence(t, s, fd, "zqname7f3kq.pcap")
	ref := moveTo(t, s, eng, fd, "beta")
	// a folder in the bytes' place stands for what the system does not remove
	old := filepath.Join(dir, ".yars", "evidence", eng, p.SHA256)
	if err := errors.Join(os.Remove(old), os.MkdirAll(filepath.Join(old, "x"), 0o700)); err != nil {
		t.Fatal(err)
	}
	lg, out := logs.NewRecorder()
	s.Logger = lg
	err := s.PurgeEvidence("beta", ref.Dir, "zqname7f3kq.pcap", uDora)
	if err == nil || err.Error() != "the evidence is not purged: a copy of it is left in an engagement the finding was in before; purge it again" {
		t.Fatalf("%v", err)
	}
	if !EvidenceHeld(dir, "beta", p) || len(purged(t, s)) != 0 || len(out.Records()) != 1 || strings.Contains(out.Text(), "zqname7f3kq") || strings.Contains(out.Text(), p.SHA256) {
		t.Errorf("purged %v, log:\n%s", purged(t, s), out.Text())
	}
	if err := errors.Join(os.RemoveAll(old), os.WriteFile(old, data, 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeEvidence("beta", ref.Dir, "zqname7f3kq.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	if EvidenceHeld(dir, "beta", p) || EvidenceHeld(dir, eng, p) || len(purged(t, s)) != 2 {
		t.Errorf("after the second purge: %v", purged(t, s))
	}
}

// While a move is not finished its old copy still points at the bytes: the
// purge of the new one takes them all the same, and the old one has none.
func TestPurgeWhileMoving(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	remove := hookIn(t, dir, eng, "pre-commit", "exit 1")
	if _, err := s.MoveFinding(eng, fd, "beta", false, uDora); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); !errors.Is(err, ErrConflict) || !EvidenceHeld(dir, eng, p) {
		t.Errorf("of the old copy: %v", err)
	}
	if err := s.PurgeEvidence("beta", fd, "cap.pcap", uDora); err != nil {
		t.Fatal(err)
	}
	if EvidenceHeld(dir, "beta", p) || EvidenceHeld(dir, eng, p) {
		t.Error("bytes are left")
	}
	remove()
	moveTo(t, s, eng, fd, "beta")
	if !attachmentIn(t, s, "beta", fd, "cap.pcap").Purged {
		t.Error("the end of the move brought the bytes back")
	}
}

// A row somebody made by hand can lead in a circle, or out of the folder.
func TestPurgeBadMoveRows(t *testing.T) {
	s, dir, fd := newFinding(t)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	for _, m := range []db.Move{{FromEng: "beta", FromFid: "F-001", FromDir: "F-001-x", ToEng: eng, ToFid: "F-001", ToDir: "F-001-x"},
		{FromEng: eng, FromFid: "F-001", FromDir: "F-001-x", ToEng: "beta", ToFid: "F-001", ToDir: "F-001-x"}} {
		if err := s.db.Tx(func(tx *db.Tx) error { return errors.Join(tx.PutMove(m), tx.EndMove(m.FromEng, m.FromFid)) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); err != nil || EvidenceHeld(dir, eng, p) {
		t.Errorf("in a circle: %v", err)
	}

	s, dir, fd = newFinding(t)
	_, p = withEvidence(t, s, fd, "cap.pcap")
	if err := s.db.Tx(func(tx *db.Tx) error {
		return tx.PutMove(db.Move{FromEng: "../x", FromFid: "F-001", FromDir: "F-001-x", ToEng: eng, ToFid: "F-001", ToDir: "F-001-x"})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeEvidence(eng, fd, "cap.pcap", uDora); err != nil || EvidenceHeld(dir, eng, p) {
		t.Errorf("out of the folder: %v", err)
	}
}
