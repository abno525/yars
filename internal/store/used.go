package store

import (
	"slices"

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
// gone. An archived engagement stays as it is, and is done at the first start
// after its Reopen.
func (s *Store) freeLeads() error {
	ids, err := s.EngagementIDs()
	if err != nil {
		return err
	}
	for _, eng := range ids {
		if s.Archived(eng) {
			continue
		}
		if err := s.freeLeadsOf(eng); err != nil {
			return &PlaceError{eng, "", err}
		}
	}
	return nil
}

func (s *Store) freeLeadsOf(eng string) error {
	defer s.LockEngagement(eng)()
	fids, err := s.db.LedFindings(eng)
	if err != nil || len(fids) == 0 {
		return err
	}
	ents, err := s.folderNames(eng)
	if err != nil {
		return err
	}
	var gone []string
	for _, fid := range fids {
		if slices.ContainsFunc(ents, func(n string) bool { return holdsID(n, fid) }) {
			continue
		}
		if _, moved, err := s.db.MoveFrom(eng, fid); err != nil {
			return err
		} else if !moved {
			gone = append(gone, fid)
		}
	}
	leads, err := s.findingsGone(eng, System.Name, gone)
	if err == nil && len(leads) > 0 {
		s.Log().Warn("start: leads whose finding was deleted are leads again", "eng", eng, "leads", len(leads))
	}
	return err
}
