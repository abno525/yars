package store

import "testing"

// A change of several files that fails at one of them leaves the others as
// they were: no file is changed without a commit.
func TestFailedChangeLeavesNoFile(t *testing.T) {
	s, _, fd := newFinding(t)
	fp := findingPath(eng, fd)
	before, err := s.readFile(fp)
	if err != nil {
		t.Fatal(err)
	}
	changed := []byte(string(before) + "more\n")
	for range 40 { // the files come in no order: the good one is written first in some rounds
		_, err := s.changeFiles(eng, fd, uAlice, func(FindingRef) (map[string][]byte, string, error) {
			return map[string][]byte{
				fp:                 changed,
				fp + "/below/file": []byte("x"), // finding.md is a file, not a folder
			}, "two files", nil
		})
		if err == nil {
			t.Fatal("a file below a file was written")
		}
		now, err := s.readFile(fp)
		if err != nil {
			t.Fatal(err)
		}
		if string(now) != string(before) {
			t.Fatal("finding.md is changed though nothing was committed")
		}
	}
}
