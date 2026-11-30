//go:build unix

package main

import (
	"os"
	"syscall"
)

// ownerOf is the uid that owns path, and whether it could be told.
func ownerOf(path string) (int, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}
