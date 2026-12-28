//go:build linux

package gitrepo

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var alice = Author{Name: "alice", Email: "alice@yars.local"}

// committed is a repository with one commit of a.txt, with the scripts hooks
// (by their name) in place for the next one.
func committed(t *testing.T, hooks map[string]string) *Repo {
	t.Helper()
	r, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	change(t, r, "one")
	if err := r.Commit([]string{"a.txt"}, "first", alice); err != nil {
		t.Fatal(err)
	}
	for name, script := range hooks {
		writeScript(t, filepath.Join(r.Dir, ".git", "hooks", name), script)
	}
	return r
}

func writeScript(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func change(t *testing.T, r *Repo, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.Dir, "a.txt"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func there(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// until waits for ok, at most 20 seconds.
func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not there after 20 seconds: %s", what)
		}
	}
}

// A commit that is ended at the time limit, or by the system, leaves no lock:
// the next one goes through. At the time limit git is asked to end, and removes
// its locks itself.
func TestEndedCommitLeavesNoLock(t *testing.T) {
	for _, c := range []struct {
		name, hook, script, want string
		outright                 bool // killed, not asked
	}{
		{"at the time limit", "pre-commit", "sleep 4\n", "timed out after 1s", false},
		{"by the system", "pre-commit", "kill -9 $PPID\n", "signal: killed", true},
		{"by the system, with the branch locked", "reference-transaction", "test $1 != prepared || kill -9 $PPID\n", "signal: killed", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := committed(t, map[string]string{c.hook: c.script})
			old := Timeout
			Timeout = time.Second
			defer func() { Timeout = old }()
			change(t, r, "two")
			err := r.Commit([]string{"a.txt"}, "second", alice)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("the commit: %v", err)
			}
			if got := errors.As(err, new(killedError)); got != c.outright {
				t.Errorf("killed outright: %v", got)
			}
			locks, _ := lockPaths(filepath.Join(r.Dir, ".git"))
			for _, p := range locks {
				if there(p) {
					t.Errorf("%s is left", filepath.Base(p))
				}
			}
			Timeout = old
			if err := os.Remove(filepath.Join(r.Dir, ".git", "hooks", c.hook)); err != nil {
				t.Fatal(err)
			}
			if err := r.Commit([]string{"a.txt"}, "third", alice); err != nil {
				t.Errorf("the next commit: %v", err)
			}
		})
	}
}

// A git that is killed when it is asked for the last commit is an error, not a
// repository without one: the deletion of a file that git has would be taken for
// that of a file git never had, and be in no commit without a word.
func TestKilledHeadIsAnError(t *testing.T) {
	r := committed(t, nil)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	once := filepath.Join(bin, "once")
	writeScript(t, filepath.Join(bin, "git"), `case "$*" in *"--verify HEAD") test -e `+once+` || { touch `+once+`; kill -9 $$; } ;; esac
exec `+git+` "$@"
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.Remove(filepath.Join(r.Dir, "a.txt")); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{"a.txt"}, "delete", alice); err == nil || !strings.Contains(err.Error(), "signal: killed") {
		t.Errorf("the deletion: %v", err)
	}
	if !there(once) {
		t.Error("no git was killed: the test shows nothing")
	}
	if err := r.Commit([]string{"a.txt"}, "delete", alice); err != nil {
		t.Errorf("the deletion again: %v", err)
	}
	if got := lastCommit(t, r.Dir); got != "alice|alice@yars.local|delete" {
		t.Errorf("the last commit is %q", got)
	}
}

// A lock that is another git's stays, whatever ends ours: one that was there
// before, and one that a commit made by hand took while ours ran and holds
// while its editor is open.
func TestLockOfAnotherGitStays(t *testing.T) {
	t.Run("there before", func(t *testing.T) {
		r := committed(t, nil)
		lock := filepath.Join(r.Dir, ".git", "index.lock")
		if err := os.WriteFile(lock, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		change(t, r, "two")
		if err := r.Commit([]string{"a.txt"}, "second", alice); err == nil || !strings.Contains(err.Error(), "index.lock") {
			t.Errorf("the commit: %v", err)
		}
		if !there(lock) {
			t.Error("the lock is gone")
		}
	})
	for _, c := range []struct{ name, end string }{
		{"at the time limit", "sleep 5\n"},
		{"by the system", "kill -9 $PPID\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tmp := t.TempDir()
			hooked, editing, goOn, saved := filepath.Join(tmp, "hooked"), filepath.Join(tmp, "editing"), filepath.Join(tmp, "go"), filepath.Join(tmp, "saved")
			// ours has made its commit and given its lock back when this runs
			r := committed(t, map[string]string{"post-commit": "test -e " + hooked + " && exit 0\ntouch " + hooked + "\nwhile ! test -e " + goOn + "; do sleep 0.05; done\n" + c.end})
			lock := filepath.Join(r.Dir, ".git", "index.lock")
			editor := filepath.Join(tmp, "editor")
			writeScript(t, editor, "touch "+editing+"\nwhile ! test -e "+saved+"; do sleep 0.05; done\necho by hand > $1\n")
			old := Timeout
			Timeout = 4 * time.Second
			defer func() { Timeout = old }()
			change(t, r, "two")
			done := make(chan error, 1)
			go func() { done <- r.Commit([]string{"a.txt"}, "second", alice) }()
			until(t, "the hook of our commit", func() bool { return there(hooked) })
			change(t, r, "three")
			hand := exec.Command("git", "-C", r.Dir, "-c", "user.name=root", "-c", "user.email=root@yars.local", "-c", "commit.gpgsign=false", "commit", "-q", "-a")
			hand.Env = append(os.Environ(), "GIT_EDITOR="+editor)
			if err := hand.Start(); err != nil {
				t.Fatal(err)
			}
			until(t, "the editor of the commit by hand", func() bool { return there(editing) })
			if !there(lock) {
				t.Error("the commit by hand has no lock: the test shows nothing")
			}
			os.WriteFile(goOn, nil, 0o600)
			if err := <-done; err == nil {
				t.Error("our commit did not end early: the test shows nothing")
			}
			if !there(lock) {
				t.Error("the lock of a git that runs is gone")
			}
			os.WriteFile(saved, nil, 0o600)
			if err := hand.Wait(); err != nil {
				t.Errorf("the commit by hand: %v", err)
			}
			if there(lock) {
				t.Error("the lock is left")
			}
		})
	}
}
