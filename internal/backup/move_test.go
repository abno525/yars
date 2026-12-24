package backup

import (
	"bytes"
	"errors"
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
