package gitrepo

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// A git that is asked to end (SIGTERM, at its time limit) removes its lock files
// itself. One that is killed outright, by the system for lack of memory or
// because it did not end when asked, cannot: every later save would find its
// lock and fail. So a git that writes, which only runs under the repository's
// lock, is looked after.

// killedError is the error of a git that was killed outright.
type killedError struct{ error }

func (e killedError) Unwrap() error { return e.error }

// ended asks git to end, so that it removes its lock files. Where there is no
// such signal it is killed.
func ended(cmd *exec.Cmd) func() error {
	return func() error {
		if err := cmd.Process.Signal(syscall.SIGTERM); err == nil || errors.Is(err, os.ErrProcessDone) {
			return err
		}
		return cmd.Process.Kill()
	}
}

// killed reports whether git was killed outright.
func killed(cmd *exec.Cmd) bool {
	if cmd.ProcessState == nil {
		return false
	}
	ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus)
	return ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL
}

// write is run for a command that changes the index or the refs: the caller holds
// the repository's lock. A lock file that git leaves when it is killed outright
// goes, so that the next save works.
func (r *Repo) write(env []string, args ...string) (string, error) {
	return r.writeWithin(Timeout, env, args...)
}

// writeWithin is write with its own time limit.
func (r *Repo) writeWithin(timeout time.Duration, env []string, args ...string) (string, error) {
	gd := filepath.Join(r.Dir, ".git")
	before := lockTimes(gd)
	out, err := r.runWithin(timeout, env, args...)
	if errors.As(err, new(killedError)) {
		r.dropLocks(gd, before)
	}
	return out, err
}

// lockTimes are the lock files there are in the git folder gd that stop a save.
func lockTimes(gd string) map[string]fs.FileInfo {
	out := map[string]fs.FileInfo{}
	locks, _ := lockPaths(gd)
	for _, p := range locks {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			out[p] = fi
		}
	}
	return out
}

// dropLocks removes the lock files that a git which was killed left in gd: those
// that were not there before it began, once no other git works in the
// repository. Somebody can run one by hand in the data folder, and its lock
// stays; so does every lock where this system does not tell which git runs. The
// next start removes those (RemoveStaleLocks).
func (r *Repo) dropLocks(gd string, before map[string]fs.FileInfo) {
	left := lockTimes(gd)
	for p, fi := range before {
		if now, ok := left[p]; ok && os.SameFile(fi, now) {
			delete(left, p)
		}
	}
	if len(left) == 0 {
		return
	}
	for end := time.Now().Add(waitDelay); gitWorksIn(r.Dir); time.Sleep(lockPoll) { // one that reads is soon done
		if time.Now().After(end) {
			return
		}
	}
	for p, fi := range left {
		if now, err := os.Lstat(p); err == nil && os.SameFile(fi, now) {
			os.Remove(p)
		}
	}
}

// gitWorksIn reports whether a git runs in the repository at dir, going by the
// processes in /proc: git goes to the root of the work tree before it writes,
// and a rewrite of the history works in a folder below .git. It is true as well
// when that cannot be told.
func gitWorksIn(dir string) bool {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return true
	}
	// the first process belongs to another account as a rule: where that one is
	// hidden, so is a git of root's
	for _, p := range []string{"1", "self"} {
		if _, err := os.ReadFile(filepath.Join("/proc", p, "comm")); err != nil {
			return true
		}
	}
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return true
	}
	gone := func(err error) bool { return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) }
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		p := filepath.Join("/proc", e.Name())
		name, err := os.ReadFile(filepath.Join(p, "comm"))
		if n := strings.TrimSpace(string(name)); err == nil && n != "git" && !strings.HasPrefix(n, "git-") {
			continue
		}
		at := ""
		if err == nil {
			at, err = os.Readlink(filepath.Join(p, "cwd"))
		}
		if gone(err) {
			continue
		}
		if err != nil || at == dir || at == filepath.Join(dir, ".git") || strings.HasPrefix(at, filepath.Join(dir, ".git")+"/") {
			return true // here, or another account's, which this one may not look at
		}
	}
	return false
}
