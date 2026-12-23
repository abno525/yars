//go:build unix

package store

import (
	"errors"
	"os"
	"syscall"
)

// syncDir puts a folder's entries on the disk, so a rename in it stands after
// a power loss. Some network disks cannot do that for a folder and say so:
// that is no error.
func syncDir(f *os.File) error {
	err := f.Sync()
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		return nil
	}
	return err
}
