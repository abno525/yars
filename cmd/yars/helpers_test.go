package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/testgit"
)

// write makes the file at path with the text s, and its folder.
func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// gitT runs git in dir as alice.
func gitT(t *testing.T, dir string, args ...string) {
	t.Helper()
	testgit.As(t, dir, "alice", args...)
}
