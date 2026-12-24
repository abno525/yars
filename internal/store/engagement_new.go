package store

import (
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// ErrEngagementTaken: an engagement has the ID already. It is an
// ErrInvalidValue too.
var ErrEngagementTaken = fmt.Errorf("%w: ID already used", ErrInvalidValue)

// NewEngagement creates engagement e, a pentest, as u, and puts u and team on
// its team, as the website's New engagement does: directors and admins (in
// the simple workflow every account). It returns the team as written: u
// first, then team in its order, each name once.
func (s *Store) NewEngagement(e Engagement, team []string, u config.User) ([]string, error) {
	if !MayCreate(u) {
		return nil, &workflow.Denied{Reason: "only a director or an admin can create an engagement"}
	}
	if s.db == nil { // the team lives there
		return nil, ErrNoDB
	}
	e.ID, e.Name, e.Client = strings.TrimSpace(e.ID), strings.TrimSpace(e.Name), strings.TrimSpace(e.Client)
	e.Type, e.Source, e.AI = "pentest", "", ""
	if !ValidID(e.ID) {
		return nil, fmt.Errorf("%w: invalid engagement id %q", ErrInvalidValue, e.ID)
	}
	if err := CheckEngagement(nil, e); err != nil {
		return nil, err
	}
	if _, err := s.Engagement(e.ID); err == nil {
		return nil, ErrEngagementTaken
	}
	// accounts that can sign in, not any string
	written := []string{u.Username}
	for _, name := range team {
		name = strings.TrimSpace(name)
		if name == "" || slices.Contains(written, name) {
			continue
		}
		acc, ok, err := s.db.User(name)
		if err != nil {
			return nil, err
		}
		if !ok || acc.Disabled {
			return nil, fmt.Errorf("%w: unknown account %s", ErrInvalidValue, name)
		}
		written = append(written, name)
	}
	if err := s.CreateEngagement(e, u.GitAuthor()); err != nil {
		return nil, err
	}
	// the engagement stays when this fails: a director adds the team in its
	// Settings
	if err := s.addMembers(e.ID, written, u, func(tx *db.Tx) error { return archivedIn(tx, e.ID) }); err != nil {
		return nil, fmt.Errorf("engagement %s is created, its team is not: %w", e.ID, err)
	}
	s.db.Audit(u.Username, "eng.create", e.ID, strings.Join(written, ", "))
	return written, nil
}
