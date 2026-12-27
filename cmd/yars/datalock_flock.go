//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// lockSilence is how long a start waits for a command before it says so (a
// test shortens it).
var lockSilence = 5 * time.Second

// lockData takes the data folder's lock for a yars serve: an exclusive
// advisory lock (flock) on .yars/yars.db.lock, held until release is called
// or the process ends, however it ends. The file is made once and never
// removed; only the lock comes and goes. A lock another server holds is
// errDataLocked's error; a lock that cannot be taken for any other reason
// (the file cannot be made, a file system without flock) stops the start
// too. A command that shares the lock (shareData) is no server: the start
// waits for it.
//
// A data folder whose .yars was removed by hand gets one here (0700), for
// the lock file: its last commit still holds .yars/config.yaml, so yars
// serve starts on it (checkDataFolder) and the reset a few steps on puts
// .yars back. A start that took no lock there would serve its whole life
// without one, and a second start would then take the lock itself.
//
// Only yars serve calls it. The account commands and yars backup open the
// database beside the running server and take no lock, but for the moment in
// which they bring an older database up to date (commandDB).
func lockData(dir string) (release func(), err error) {
	if err := os.Mkdir(filepath.Dir(dataLockPath(dir)), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("the data folder's lock: %w", err)
	}
	return takeLock(dir, func(f *os.File) error {
		// the service log is made from config.yaml, which is read after this
		say := time.AfterFunc(lockSilence, func() {
			termLogger().Warn("start: waiting for a yars command that brings the database up to date")
		})
		defer say.Stop()
		for {
			err := tryLock(f, unix.LOCK_EX)
			// a lock that can be shared is no server's
			if err != unix.EWOULDBLOCK || tryLock(f, unix.LOCK_SH) != nil {
				return err
			}
			unix.Flock(int(f.Fd()), unix.LOCK_UN)
			time.Sleep(50 * time.Millisecond)
		}
	})
}

// shareData takes the data folder's lock shared, for a command that must not
// meet a server: none starts until release is called. A lock that a server
// holds is errDataLocked's error.
func shareData(dir string) (release func(), err error) {
	return takeLock(dir, func(f *os.File) error { return tryLock(f, unix.LOCK_SH) })
}

// serverHolds reports whether a server holds the data folder's lock. It makes
// no lock file, and has the lock shared for a moment only.
func serverHolds(dir string) bool {
	f, err := os.Open(dataLockPath(dir))
	if err != nil {
		return false
	}
	defer f.Close()
	return tryLock(f, unix.LOCK_SH) == unix.EWOULDBLOCK
}

// takeLock opens the lock file of dir and takes the lock with lock.
func takeLock(dir string, lock func(*os.File) error) (release func(), err error) {
	f, err := os.OpenFile(dataLockPath(dir), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("the data folder's lock: %w", err)
	}
	if err := lock(f); err != nil {
		f.Close()
		if err == unix.EWOULDBLOCK {
			return nil, errDataLocked(dir)
		}
		return nil, fmt.Errorf("the data folder's lock (%s): %w", dataLockPath(dir), err)
	}
	// f stays reachable through release: a file that is collected is closed,
	// and the lock would go with it
	return func() { f.Close() }, nil
}

// tryLock takes the lock how on f and does not wait for it.
func tryLock(f *os.File, how int) error {
	for {
		if err := unix.Flock(int(f.Fd()), how|unix.LOCK_NB); err != unix.EINTR {
			return err
		}
	}
}
