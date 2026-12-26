package store

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// maxDigits is the longest finding number that is counted: an int holds
// every number of 18 digits.
const maxDigits = 18

// FolderNum is the number a finding's ID or folder takes ("F-012" and
// "F-012-xss": 12), also when what follows it is no slug: no other finding
// gets that number. It is false for one too long to count; zeros before the
// number make it no longer.
func FolderNum(name string) (int, bool) {
	m := numRe.FindStringSubmatch(name)
	if m == nil || len(strings.TrimLeft(m[1], "0")) > maxDigits {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil
}

// numberID is the ID of finding number n (12: "F-012").
func numberID(n int) string { return fmt.Sprintf("F-%03d", n) }

// folderNumbers are the numbers of eng's finding folders, without those too
// long to count. A findings folder that does not read is an error, not an
// engagement without findings.
func (s *Store) folderNumbers(eng string) (map[int]bool, error) {
	names, err := s.folderNames(eng)
	if err != nil {
		return nil, err
	}
	out := map[int]bool{}
	for _, name := range names {
		if n, ok := FolderNum(name); ok {
			out[n] = true
		}
	}
	return out, nil
}

// folderNames are the names in eng's findings folder.
func (s *Store) folderNames(eng string) ([]string, error) {
	ents, err := s.readDir(path.Join(engDir(eng), "findings"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out, nil
}

// nextNumber is the next free finding number of eng, after its highest one.
// The number of a deleted or moved finding is never used again (usedNumbers: a
// new one would inherit that finding's workflow state and chat, and what names
// it). After the last number that is counted come the lowest free ones: a file
// written by hand can have that one. The caller holds the engagement's lock.
func (s *Store) nextNumber(eng string) (int, error) {
	folders, err := s.folderNumbers(eng)
	if err != nil {
		return 0, err
	}
	used, err := s.usedNumbers(eng)
	if err != nil {
		return 0, err
	}
	next := 0
	for f := range folders {
		next = max(next, f)
	}
	for {
		next++
		if len(strconv.Itoa(next)) > maxDigits {
			next = 1
		}
		if !folders[next] && !used[next] {
			return next, nil
		}
	}
}

var (
	shortRe  = regexp.MustCompile(`^F-(\d+)(?:-|$)`)
	idOnlyRe = regexp.MustCompile(`^F-(\d+)$`)
)

// CompareIDs orders finding IDs and folder names (F-7, F-012-xss) by their
// number, then by the whole name: F-999 is before F-1000. Names outside the
// F-<n> scheme come after those, by name. The number is compared as digits,
// so no length of it overflows.
func CompareIDs(a, b string) int {
	na, oka := idDigits(a)
	nb, okb := idDigits(b)
	switch {
	case !oka && !okb:
		return strings.Compare(a, b)
	case !oka:
		return 1
	case !okb:
		return -1
	}
	if c := cmp.Compare(len(na), len(nb)); c != 0 {
		return c
	}
	if c := strings.Compare(na, nb); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

// idDigits is the number of a name in the F-<n> scheme (as shortRe reads
// it), without its leading zeros.
func idDigits(s string) (string, bool) {
	rest, ok := strings.CutPrefix(s, "F-")
	if !ok {
		return "", false
	}
	i := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
		i++
	}
	if i == 0 || (i < len(rest) && rest[i] != '-') {
		return "", false
	}
	return strings.TrimLeft(rest[:i], "0"), true
}

// ShortID is how a finding appears in URLs: just its number ("001" for
// F-001-sqli). Directories that don't follow the F-<n> scheme keep their name.
func ShortID(dir string) string {
	if m := shortRe.FindStringSubmatch(dir); m != nil {
		return m[1]
	}
	return dir
}

var logNumRe = regexp.MustCompile(`^\d{1,9}$`)

// LogID is a finding as a log line names it: its ID alone, "F-001" for the
// folder F-001-sql-injection, the ID F-001 or the number 001. The rest of a
// folder's name is a slug of the title, which no log line holds; a name that
// is none of the three is "?".
func LogID(dir string) string {
	if m := shortRe.FindStringSubmatch(dir); m != nil && len(m[1]) <= 9 {
		return "F-" + m[1]
	}
	if logNumRe.MatchString(dir) {
		return "F-" + dir
	}
	return "?"
}

// IDNamed is the ID of the finding in eng that id, as a person typed it, names:
// F-001 for F-1, unless another finding has the ID F-1. Without such a finding
// it is id.
func (s *Store) IDNamed(eng, id string) string {
	ref, err := s.Finding(eng, id)
	if err != nil || ref.F.Meta.ID == id || NumberOf(ref.F.Meta.ID) != NumberOf(id) {
		return id
	}
	dirs, err := s.FindingDirs(eng)
	if err != nil || slices.ContainsFunc(dirs, func(d string) bool { return holdsID(d, id) }) {
		return id
	}
	return ref.F.Meta.ID
}

// NumberOf is the ID that the number of a finding's ID or folder is known by:
// F-012 for F-12 and F-012-xss, or the ID itself outside the F-<n> scheme.
func NumberOf(id string) string {
	if n, ok := FolderNum(id); ok {
		return numberID(n)
	}
	return id
}

// usedNumbers are the numbers of eng's finding IDs that the database knows
// (db.KnownIDs), however an ID is written: F-1 is F-001.
func (s *Store) usedNumbers(eng string) (map[int]bool, error) {
	out := map[int]bool{}
	if s.db == nil {
		return out, nil
	}
	ids, err := s.db.KnownIDs(eng)
	for _, id := range ids {
		if n, ok := FolderNum(id); ok {
			out[n] = true
		}
	}
	return out, err
}
