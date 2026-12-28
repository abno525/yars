package backup

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

var director = config.User{Username: "dora", Role: "director"}

// moveIt moves the first finding of engagement from to the other one.
func moveIt(t *testing.T, st *store.Store, from, to string) store.FindingRef {
	t.Helper()
	refs, err := st.ListFindings(from)
	if err != nil || len(refs) == 0 {
		t.Fatal(refs, err)
	}
	ref, err := st.MoveFinding(from, refs[0].Dir, to, false, director)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

// A finding that moves between the commits and the copy of the database would
// be restored in its old place, with its comments in the new one: both are read
// again.
func TestBackupWaitsForMove(t *testing.T) {
	dir, d, st := dataFolder(t, "acme", "beta")
	if _, err := st.PostChat("acme", "F-001", chat.Message{Text: "hello"}, director); err != nil {
		t.Fatal(err)
	}
	tries := 0
	tmp := t.TempDir()
	got, err := readState(dir, tmp, d, func() {
		if tries++; tries == 1 {
			moveIt(t, st, "acme", "beta")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if tries != 2 {
		t.Errorf("read %d times", tries)
	}
	for _, id := range []string{"acme", "beta"} {
		if h := headOf(t, filepath.Join(dir, "engagements", id)); got.heads.Engagements[id] != h {
			t.Errorf("%s at %s, is at %s", id, got.heads.Engagements[id], h)
		}
	}
	if ents, err := os.ReadDir(tmp); err != nil || len(ents) != 1 || filepath.Join(tmp, ents[0].Name()) != got.snap {
		t.Errorf("the copies %v %v, the state has %s", ents, err, got.snap)
	}
	snap, err := db.OpenReadOnly(got.snap)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	if m, ok, err := snap.MoveFrom("acme", "F-001"); err != nil || !ok || !m.Done {
		t.Errorf("the copy's row %+v %v %v", m, ok, err)
	}
	if msgs, err := snap.Messages("beta", "F-002"); err != nil || len(msgs) != 2 {
		t.Errorf("the copy's comments %+v %v", msgs, err)
	}
	if fi, err := os.Stat(got.snap); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi.Mode(), err)
	}
}

// A finding that moves after the copy of the database takes its evidence along.
// The backup has the finding where it was, and the evidence with it, unless it
// was purged since.
func TestBackupEvidenceOfAMoveMeanwhile(t *testing.T) {
	for name, purged := range map[string]bool{"moved": false, "moved on": false, "purged there": true} {
		t.Run(name, func(t *testing.T) {
			dir, d, st := dataFolder(t, "acme", "beta", "gamma")
			data, entry := attachPcap(t, st, "acme", 5000)
			moved := false
			l := &hookLocker{Locker: st, before: func(id string) {
				if id != "acme" || moved {
					return
				}
				moved = true
				ref := moveIt(t, st, "acme", "beta")
				var err error
				switch name {
				case "moved on":
					_, err = st.MoveFinding("beta", ref.Dir, "gamma", false, director)
				case "purged there":
					err = st.PurgeEvidence("beta", ref.Dir, "cap.pcap", director)
				}
				if err != nil {
					t.Fatal(err)
				}
			}}
			p := filepath.Join(t.TempDir(), "backup.zip")
			var buf bytes.Buffer
			_, err := Write(&buf, dir, d, l, Options{})
			if err := errors.Join(err, os.WriteFile(p, buf.Bytes(), 0o600)); err != nil {
				t.Fatal(err)
			}
			if !moved {
				t.Fatal("nothing was moved")
			}
			if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(entry))); !os.IsNotExist(err) {
				t.Fatalf("the evidence is where it was: %v", err)
			}
			dest := filepath.Join(t.TempDir(), "restored")
			if rep, err := Restore(p, dest); err != nil || !rep.PointInTime {
				t.Fatalf("%+v %v", rep, err)
			}
			got := openRestored(t, dest)
			if l := listAll(t, got, "acme", "beta", "gamma"); len(l) != 3 {
				t.Errorf("the findings %+v", l)
			}
			f, _, err := got.OpenEvidence("acme", "F-001", "cap.pcap", director)
			if purged {
				if !errors.Is(err, store.ErrNotFound) {
					t.Errorf("the purged evidence: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if b, err := io.ReadAll(f); err != nil || !bytes.Equal(b, data) {
				t.Errorf("%d bytes, %v", len(b), err)
			}
		})
	}
}

// Evidence that the walk did not find is looked for where the finding was too,
// since it can be back there, and where a move that is about to end took it.
func TestCarriedEvidence(t *testing.T) {
	for name, after := range map[string]func(*testing.T, *db.DB, *store.Store){
		"back again": func(t *testing.T, _ *db.DB, st *store.Store) {
			ref := moveIt(t, st, "acme", "beta")
			if _, err := st.MoveFinding("beta", ref.Dir, "acme", false, director); err != nil {
				t.Fatal(err)
			}
		},
		"about to end": func(t *testing.T, d *db.DB, st *store.Store) {
			moveIt(t, st, "acme", "beta")
			if _, err := d.Exec("UPDATE moves SET done = 0"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, d, st := dataFolder(t, "acme", "beta")
			data, entry := attachPcap(t, st, "acme", 5000)
			was, err := listEvidence(dir)
			if err != nil {
				t.Fatal(err)
			}
			after(t, d, st)
			var buf bytes.Buffer
			b := &writer{zw: zip.NewWriter(&buf), root: dir}
			if err := errors.Join(b.carried(d, was), b.zw.Close()); err != nil {
				t.Fatal(err)
			}
			zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
			if err != nil {
				t.Fatal(err)
			}
			if len(zr.File) != 1 || zr.File[0].Name != entry || !bytes.Equal(bodyOf(t, zr.File[0]), data) {
				t.Errorf("the ZIP has %d entries, not %s", len(zr.File), entry)
			}
		})
	}
}

// Findings that move in every try: no backup rather than one nothing can heal.
func TestBackupFailsWhileMoving(t *testing.T) {
	dir, d, st := dataFolder(t, "acme", "beta")
	tries, from, to := 0, "acme", "beta"
	_, err := readState(dir, t.TempDir(), d, func() {
		tries++
		moveIt(t, st, from, to)
		from, to = to, from
	})
	if !errors.Is(err, errMoved) || tries != stateTries || err.Error() != "a finding was moved while the backup was taken; take the backup again" {
		t.Fatalf("%d tries: %v", tries, err)
	}
}

// hold makes a move of acme's finding that waits: its commit there is made, and
// the old folder cannot be deleted. It returns what lets it go on.
func hold(t *testing.T, dir string, st *store.Store) (free func()) {
	t.Helper()
	hook := filepath.Join(dir, "engagements", "acme", ".git", "hooks", "pre-commit")
	if err := errors.Join(os.MkdirAll(filepath.Dir(hook), 0o755), os.WriteFile(hook, []byte("#!/bin/sh\nexit 1\n"), 0o755)); err != nil {
		t.Fatal(err)
	}
	refs, err := st.ListFindings("acme")
	if err != nil || len(refs) != 1 {
		t.Fatal(refs, err)
	}
	if _, err := st.MoveFinding("acme", refs[0].Dir, "beta", false, director); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("the move did not stop: %v", err)
	}
	return func() { os.Remove(hook) }
}

// A move that waits for its end stops no backup, and the first start of the
// restored folder settles it.
func TestBackupWithOpenMove(t *testing.T) {
	dir, d, st := dataFolder(t, "acme", "beta")
	if _, err := st.PostChat("acme", "F-001", chat.Message{Text: "hello"}, director); err != nil {
		t.Fatal(err)
	}
	hold(t, dir, st)
	tries := 0
	if _, err := readState(dir, t.TempDir(), d, func() { tries++ }); err != nil || tries != 1 {
		t.Fatalf("%d tries: %v", tries, err)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	if rep, err := Restore(backupFile(t, dir, d, st), dest); err != nil || !rep.PointInTime {
		t.Fatalf("%+v %v", rep, err)
	}
	got := openRestored(t, dest)
	res, err := got.Recover()
	if err != nil || len(res.Replayed) != 1 || res.Replayed[0] != "beta/F-002" || res.Faults() != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if l := listAll(t, got, "acme", "beta"); len(l) != 2 || l[0].id != "beta/F-001" || l[1].id != "beta/F-002" {
		t.Errorf("the findings %+v", l)
	}
	if msgs, err := got.Chat("beta", "F-002"); err != nil || len(msgs) != 2 || msgs[0].Text != "hello" {
		t.Errorf("the comments %+v %v", msgs, err)
	}
}

// One that goes on while the backup reads is read again, though it was open
// before and after.
func TestBackupOpenMoveGoesOn(t *testing.T) {
	dir, d, st := dataFolder(t, "acme", "beta")
	free := hold(t, dir, st)
	tries := 0
	if _, err := readState(dir, t.TempDir(), d, func() {
		if tries++; tries == 1 {
			// a commit in one of its engagements, the row as it was
			if _, err := st.CreateFinding("beta", "XSS", alice); err != nil {
				t.Error(err)
			}
		}
	}); err != nil || tries != 2 {
		t.Fatalf("%d tries: %v", tries, err)
	}
	free()
	moveIt(t, st, "acme", "beta")
	var buf bytes.Buffer
	if _, err := Write(&buf, dir, d, st, Options{}); err != nil {
		t.Error(err)
	}
}
