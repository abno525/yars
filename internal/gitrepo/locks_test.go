package gitrepo

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// lockFiles makes empty files under dir, each dated at.
func lockFiles(t *testing.T, dir string, at time.Time, names ...string) {
	t.Helper()
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
}

// The lock files that stop a start or a save go once they are old, and no
// other file does: git's clean-up in the background can hold gc.log.lock for
// longer, and a .lock file of the work tree is a person's.
func TestRemoveStaleLocks(t *testing.T) {
	dir := t.TempDir()
	r, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := Author{Name: "a", Email: "a@x"}
	commit := func(body string) error {
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return r.Commit([]string{"a.txt"}, "a", a)
	}
	if err := commit("one"); err != nil {
		t.Fatal(err)
	}
	locks := []string{".git/index.lock", ".git/HEAD.lock", ".git/config.lock", ".git/packed-refs.lock", ".git/refs/heads/main.lock"}
	others := []string{".git/gc.log.lock", ".git/objects/info/commit-graph.lock", "poetry.lock"}
	old := time.Now().Add(-time.Hour)
	lockFiles(t, dir, old, locks...)
	lockFiles(t, dir, old, others...)
	if err := commit("two"); err == nil {
		t.Fatal("a commit went through beside the locks")
	}

	waiting := func() { t.Error("waited for an old lock") }
	if n, err := RemoveStaleLocks(dir, time.Minute, waiting); n != len(locks) || err != nil {
		t.Fatalf("removed %d %v", n, err)
	}
	for _, n := range locks {
		if _, err := os.Lstat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", n, err)
		}
	}
	for _, n := range others {
		if _, err := os.Lstat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s was removed: %v", n, err)
		}
	}
	if err := commit("two"); err != nil {
		t.Fatalf("a commit after it: %v", err)
	}
	if n, err := RemoveStaleLocks(dir, time.Minute, waiting); n != 0 || err != nil {
		t.Fatalf("a second call removed %d %v", n, err)
	}
}

// A lock that is not old may belong to a git that still runs: it is waited
// for, until it is gone or old, and the caller is told once.
func TestRemoveStaleLocksWaits(t *testing.T) {
	const stale = 400 * time.Millisecond
	names := []string{".git/index.lock", ".git/refs/heads/main.lock"}
	fresh := func() string {
		t.Helper()
		dir := t.TempDir()
		if _, err := Init(dir); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	// two locks made now go when they are old (a file's time can be some
	// milliseconds behind the clock)
	dir, calls := fresh(), 0
	made := time.Now()
	lockFiles(t, dir, made, names...)
	n, err := RemoveStaleLocks(dir, stale, func() { calls++ })
	if took := time.Since(made); n != 2 || err != nil || took < stale-100*time.Millisecond || calls > 1 {
		t.Errorf("new locks: removed %d %v after %s, %d calls of waiting", n, err, took, calls)
	}

	// a lock whose git ends meanwhile is not waited for any longer, and is
	// not counted
	dir, calls = fresh(), 0
	lockFiles(t, dir, time.Now(), names[0])
	lock := filepath.Join(dir, names[0]) // not dir in the timer: it changes below
	start := time.Now()
	n, err = RemoveStaleLocks(dir, time.Minute, func() {
		calls++
		time.AfterFunc(100*time.Millisecond, func() { os.Remove(lock) })
	})
	if took := time.Since(start); n != 0 || err != nil || took > 10*time.Second || calls != 1 {
		t.Errorf("a lock that goes: removed %d %v after %s, %d calls of waiting", n, err, took, calls)
	}

	// dated in the future (the clock moved): the time counts from now on
	dir, calls = fresh(), 0
	lockFiles(t, dir, time.Now().Add(time.Hour), names...)
	start = time.Now()
	n, err = RemoveStaleLocks(dir, stale, func() { calls++ })
	if took := time.Since(start); n != 2 || err != nil || took < stale || calls != 1 {
		t.Errorf("locks of the future: removed %d %v after %s, %d calls of waiting", n, err, took, calls)
	}
}

// A lock that cannot be removed, or a folder under refs that cannot be read
// (another account mirrors the repository), is reported, and the other locks
// go all the same.
func TestRemoveStaleLocksGoesOnAfterAnError(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("no folder is closed to this account")
	}
	dir := t.TempDir()
	if _, err := Init(dir); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	lockFiles(t, dir, old, ".git/index.lock", ".git/refs/remotes/closed/main.lock", ".git/refs/remotes/mirror/main.lock", ".git/refs/tags/v1.lock")
	for name, mode := range map[string]os.FileMode{"closed": 0, "mirror": 0o500} {
		p := filepath.Join(dir, ".git", "refs", "remotes", name)
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(p, 0o700) })
	}
	n, err := RemoveStaleLocks(dir, time.Minute, func() { t.Error("waited for an old lock") })
	if n != 2 || err == nil || !strings.Contains(err.Error(), "closed") || !strings.Contains(err.Error(), "mirror") {
		t.Fatalf("removed %d %v", n, err)
	}
	for _, name := range []string{".git/index.lock", ".git/refs/tags/v1.lock"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", name, err)
		}
	}
}

// A folder that is no repository of its own has no lock to remove.
func TestRemoveStaleLocksNoRepository(t *testing.T) {
	none, file := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(file, ".git"), []byte("gitdir: elsewhere\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{none, file} {
		if n, err := RemoveStaleLocks(dir, time.Minute, func() { t.Error("waited") }); n != 0 || err != nil {
			t.Errorf("%s: removed %d %v", dir, n, err)
		}
	}
}
