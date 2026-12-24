package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/config"
)

// MaxReserved is how many finding numbers an account may have reserved in an
// engagement at a time.
const MaxReserved = 20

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

func numberIDs(nums []int) []string {
	var out []string
	for _, n := range nums {
		out = append(out, numberID(n))
	}
	return out
}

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

// nextNumbers are the n next free finding numbers of eng, after its highest
// one. The number of a deleted finding is never used again (db.Known: a new one
// would inherit that finding's workflow state and chat, and what names it), nor
// is one that is reserved. After the last number that is counted come the lowest free ones: a
// push can bring that one. The caller holds the engagement's lock.
func (s *Store) nextNumbers(eng string, n int) ([]int, error) {
	folders, err := s.folderNumbers(eng)
	if err != nil {
		return nil, err
	}
	var reserved map[int]string
	if s.db != nil {
		if reserved, err = s.db.Reserved(eng); err != nil {
			return nil, err
		}
	}
	next := 0
	for f := range folders {
		next = max(next, f)
	}
	var out []int
	for len(out) < n {
		next++
		if len(strconv.Itoa(next)) > maxDigits {
			next = 1
		}
		if _, ok := reserved[next]; ok || folders[next] {
			continue
		}
		if s.db != nil {
			known, err := s.db.Known(eng, numberID(next))
			if err != nil {
				return nil, err
			}
			if known {
				continue
			}
		}
		out = append(out, next)
	}
	return out, nil
}

// ReserveIDs reserves the next n finding IDs of eng for u: until u's push
// brings the finding, or for db.ReservationLife, nobody else gets them. It is
// not a change of the engagement: no event, and no page reads anew.
func (s *Store) ReserveIDs(eng string, n int, u config.User) ([]string, error) {
	if s.db == nil {
		return nil, ErrNoDB
	}
	if ok, err := s.Sees(u, eng); err != nil || !ok {
		return nil, cmpErr(err, ErrNotFound)
	}
	if _, err := s.Engagement(eng); err != nil { // Sees is true for a director and any ID
		return nil, err
	}
	if n < 1 || n > MaxReserved {
		return nil, fmt.Errorf("%w: the count must be 1 to %d", ErrInvalidValue, MaxReserved)
	}
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.writable(eng); err != nil { // under the lock, as Archive
		return nil, err
	}
	mine, err := s.openNumbers(eng, u.Username)
	if err != nil {
		return nil, err
	}
	if len(mine)+n > MaxReserved {
		are := "numbers are"
		if len(mine) == 1 {
			are = "number is"
		}
		return nil, fmt.Errorf("%w: %d %s reserved for you already: %s; at most %d at a time", ErrInvalidValue, len(mine), are, strings.Join(numberIDs(mine), ", "), MaxReserved)
	}
	nums, err := s.nextNumbers(eng, n)
	if err != nil {
		return nil, err
	}
	if err := s.db.Reserve(eng, u.Username, nums); err != nil {
		return nil, err
	}
	ids := numberIDs(nums)
	if err := s.db.Audit(u.Username, "finding.reserve", eng, strings.Join(ids, ", ")); err != nil {
		// they are reserved: an error would have the client ask for more
		s.Log().Error("reserve: the numbers are not in the audit log", "eng", eng, "user", u.Username, "ids", strings.Join(ids, ", "), "err", err)
	}
	return ids, nil
}

// openNumbers are the numbers of eng reserved for user, sorted. The rows of
// numbers that are findings go first, whoever had them: a stop between a
// push that landed and dropReserved leaves such.
func (s *Store) openNumbers(eng, user string) ([]int, error) {
	reserved, err := s.db.Reserved(eng)
	if err != nil {
		return nil, err
	}
	folders, err := s.folderNumbers(eng)
	if err != nil {
		return nil, err
	}
	var mine, used []int
	for n, who := range reserved {
		switch {
		case folders[n]:
			used = append(used, n)
		case who == user:
			mine = append(mine, n)
		}
	}
	slices.Sort(mine)
	return mine, s.db.DropReservations(eng, used)
}

// dropReserved ends the reservations of the findings a landed push added.
// The caller holds the engagement's lock. A failure is logged: the folder is
// there, so the number is not given out again.
func (s *Store) dropReserved(eng string, ps []pushedFinding) {
	if s.db == nil {
		return
	}
	var nums []int
	for _, pf := range ps {
		if n, ok := FolderNum(pf.dir); ok && pf.old == nil && pf.md != 0 {
			nums = append(nums, n)
		}
	}
	if err := s.db.DropReservations(eng, nums); err != nil {
		s.Log().Error("push: the reserved numbers are not dropped", "eng", eng, "err", err)
	}
}
