package store

import (
	"errors"
	"io/fs"

	"github.com/abno525/yars/internal/db"
)

// NumberOf is the ID that the number of a finding's ID or folder is known by:
// F-012 for F-12 and F-012-xss, or the ID itself outside the F-<n> scheme.
func NumberOf(id string) string {
	if n, ok := FolderNum(id); ok {
		return numberID(n)
	}
	return id
}

// findingsGone records what the deletion of the findings fids of eng, by user,
// leaves: their numbers are used up, and the leads they were made of are leads
// again. It returns those leads. The caller holds the engagement's lock.
func (s *Store) findingsGone(eng, user string, fids []string) ([]int, error) {
	if s.db == nil || len(fids) == 0 {
		return nil, nil
	}
	gone := make([]db.Gone, len(fids))
	for i, fid := range fids {
		gone[i] = db.Gone{ID: fid, Number: NumberOf(fid)}
	}
	return s.db.FindingsGone(eng, user, gone)
}

// freeLeads does findingsGone, at the start, for the leads whose finding is
// gone and that still are linked to it: a push deleted it before leads were
// given back, or a stop came between a push and that. A moved finding is not
// gone. An archived engagement stays as it is until it is reopened (Unarchive).
//
// When the number of a deleted finding went to another one before numbers were
// kept, the lead stays with that: nothing tells the two apart.
func (s *Store) freeLeads() error {
	ids, err := s.EngagementIDs()
	if err != nil {
		return err
	}
	for _, eng := range ids {
		if s.Archived(eng) {
			continue
		}
		if _, err := s.freeLeadsOf(eng); err != nil {
			return &PlaceError{eng, "", err}
		}
	}
	return nil
}

// freeLeadsOf is freeLeads for one engagement; freed is how many leads.
func (s *Store) freeLeadsOf(eng string) (freed int, err error) {
	defer s.LockEngagement(eng)()
	fids, err := s.db.LedFindings(eng)
	if err != nil || len(fids) == 0 {
		return 0, err
	}
	names, err := s.folderNames(eng)
	if err != nil {
		return 0, err
	}
	var gone []string
	for _, fid := range fids {
		if there, err := s.findingIn(eng, names, fid); err != nil {
			return 0, err
		} else if there {
			continue
		}
		if _, moved, err := s.db.MoveFrom(eng, fid); err != nil {
			return 0, err
		} else if !moved {
			gone = append(gone, fid)
		}
	}
	leads, err := s.findingsGone(eng, System.Name, gone)
	if err == nil && len(leads) > 0 {
		s.Log().Warn("leads whose finding was deleted are leads again", "eng", eng, "leads", len(leads))
	}
	return len(leads), err
}

// findingIn reports whether one of the folders names of eng holds finding fid.
// One without a finding.md is none, as in findingAt; one that cannot be looked
// at is an error, not a deletion.
func (s *Store) findingIn(eng string, names []string, fid string) (bool, error) {
	for _, n := range names {
		if !holdsID(n, fid) {
			continue
		}
		if _, err := s.root.Stat(findingPath(eng, n)); err == nil {
			return true, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, pathless(err)
		}
	}
	return false, nil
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
