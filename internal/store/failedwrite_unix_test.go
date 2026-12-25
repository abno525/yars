//go:build unix

package store

import (
	"os"
	"syscall"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// A new finding whose file cannot be written leaves no folder: an empty one
// would hold its number.
func TestFailedCreateLeavesNoFolder(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes everywhere")
	}
	s, _, _ := newFinding(t)
	had, err := s.folderNumbers(eng)
	if err != nil {
		t.Fatal(err)
	}
	old := -1
	_, err = s.createFinding(eng, "Second", alice, func(id string) (*finding.Finding, error) {
		old = syscall.Umask(0o300) // the finding's folder is made next, without the right to write into it
		return finding.New(id, "Second", "alice", s.Config().Sections), nil
	})
	if old >= 0 {
		syscall.Umask(old)
	}
	if err == nil {
		t.Fatal("the finding was made in a folder that takes no file")
	}
	now, err := s.folderNumbers(eng)
	if err != nil {
		t.Fatal(err)
	}
	if len(now) != len(had) {
		t.Fatalf("numbers taken after a failed create: %v, before: %v", now, had)
	}
}
