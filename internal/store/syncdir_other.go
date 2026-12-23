//go:build !unix

package store

import "os"

// syncDir does nothing: Windows does not sync a folder.
func syncDir(*os.File) error { return nil }
