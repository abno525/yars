//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package db

// lockMigration takes no lock where there is no flock.
func lockMigration(path string) (release func()) { return func() {} }
