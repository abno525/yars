//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package db

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// lockMigration waits until no other process migrates the database at path,
// and keeps others from it until release is called or this process ends. The
// lock (flock) is on the database's folder, so it leaves no file. Where the
// folder cannot be locked it goes on without.
func lockMigration(path string) (release func()) {
	f, err := os.Open(filepath.Dir(path))
	if err != nil {
		return func() {}
	}
	for unix.Flock(int(f.Fd()), unix.LOCK_EX) == unix.EINTR {
	}
	// f stays reachable through release: a file that is collected is closed,
	// and the lock would go with it
	return func() { f.Close() }
}
