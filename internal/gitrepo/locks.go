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

// lockPaths are the lock files that can stop a start or a save in the git folder
// gd: topLocks, there or not, and the *.lock files of its refs. errs are the
// folders it may not look into.
func lockPaths(gd string) (paths []string, errs []error) {
	for _, name := range topLocks {
		paths = append(paths, filepath.Join(gd, name))
	}
	filepath.WalkDir(filepath.Join(gd, "refs"), func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		} else if strings.HasSuffix(p, ".lock") {
			paths = append(paths, p)
		}
		return nil
	})
	return paths, errs
}

// RemoveStaleLocks removes the lock files that a killed git left in the git
// folder of the repository at dir, and returns how many: topLocks and the
// *.lock files of its refs. A lock is stale once it is stale old. One that is
// younger may belong to a git that still runs: it is waited for until it is
// gone or that old, and waiting is called once before the first wait. One
// dated in the future counts from when it was first seen. A lock or a folder
// it has no right to is left, and the error names each one when the others
// are done. Only the start of yars serve calls it, with the data folder's
// lock held.
func RemoveStaleLocks(dir string, stale time.Duration, waiting func()) (int, error) {
	gd := filepath.Join(dir, ".git")
	if fi, err := os.Stat(gd); err != nil || !fi.IsDir() {
		return 0, nil
	}
	paths, left := lockPaths(gd)
	var locks []lockFile
	for _, p := range paths {
		locks = append(locks, lockFile{path: p})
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
				left = append(left, err)
				continue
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
				left = append(left, err)
			}
		}
		if len(young) == 0 {
			return n, errors.Join(left...)
		}
		if !told {
			waiting()
			told = true
		}
		locks = young
		time.Sleep(lockPoll)
	}
}
