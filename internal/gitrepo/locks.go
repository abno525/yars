package gitrepo

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// lockPoll is how often RemoveStaleLocks looks at a lock file again.
const lockPoll = 100 * time.Millisecond

// topLocks are the lock files directly in .git that stop a start or a save.
// Not every *.lock there: git's clean-up in the background holds gc.log.lock
// for as long as it runs, and it outlives the server.
var topLocks = []string{"index.lock", "HEAD.lock", "config.lock", "packed-refs.lock"}

// lockFile is a lock file RemoveStaleLocks watches: the time it has, and
// when it was first seen with that time.
type lockFile struct {
	path      string
	mod, seen time.Time
}

// RemoveStaleLocks removes the lock files that a killed git left in the git
// folder of the repository at dir, and returns how many: topLocks and the
// *.lock files of its refs. A lock is stale once it is stale old. One that is
// younger may belong to a git that still runs: it is waited for until it is
// gone or that old, and waiting is called once before the first wait. One
// dated in the future counts from when it was first seen. Only the start of
// yars serve calls it, with the data folder's lock held.
func RemoveStaleLocks(dir string, stale time.Duration, waiting func()) (int, error) {
	gd := filepath.Join(dir, ".git")
	if fi, err := os.Stat(gd); err != nil || !fi.IsDir() {
		return 0, nil
	}
	var locks []lockFile
	for _, name := range topLocks {
		locks = append(locks, lockFile{path: filepath.Join(gd, name)})
	}
	if err := filepath.WalkDir(filepath.Join(gd, "refs"), func(p string, _ fs.DirEntry, err error) error {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err == nil && strings.HasSuffix(p, ".lock") {
			locks = append(locks, lockFile{path: p})
		}
		return nil
	}); err != nil {
		return 0, err
	}
	n, told := 0, false
	for {
		var young []lockFile
		for _, l := range locks {
			fi, err := os.Lstat(l.path)
			if errors.Is(err, fs.ErrNotExist) || err == nil && !fi.Mode().IsRegular() {
				continue
			}
			if err != nil {
				return n, err
			}
			if !fi.ModTime().Equal(l.mod) { // the first look, or another git's lock
				l.mod, l.seen = fi.ModTime(), time.Now()
			}
			if time.Since(l.mod) < stale && time.Since(l.seen) < stale {
				young = append(young, l)
				continue
			}
			if err := os.Remove(l.path); err == nil {
				n++
			} else if !errors.Is(err, fs.ErrNotExist) {
				return n, err
			}
		}
		if len(young) == 0 {
			return n, nil
		}
		if !told {
			waiting()
			told = true
		}
		locks = young
		time.Sleep(lockPoll)
	}
}
