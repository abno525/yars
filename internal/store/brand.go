package store

import (
	"errors"
	"fmt"
	"regexp"
)

// FileIDRe is the form of a brand's and a destination's id: its file name
// without .yaml.
var FileIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// BrandUse is the IDs of the engagements, archived ones too, whose
// engagement.yaml names brand id. One that cannot be read is an error
// (ErrInvalidValue, with the engagement's ID): it may name it. No
// engagement's lock is taken, so a caller may hold the main repo's.
func (s *Store) BrandUse(id string) ([]string, error) {
	ids, err := s.EngagementIDs()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, eng := range ids {
		e, err := s.Engagement(eng)
		if errors.Is(err, ErrNotFound) { // a folder that is no engagement
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidValue, err)
		}
		if e.Brand == id {
			out = append(out, eng)
		}
	}
	return out, nil
}
