package store

import (
	"slices"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// CoAuthorsHash is the base of a finding's co-author list (as ReviewersHash):
// the same for the same names in any order.
func CoAuthorsHash(m finding.Meta) string { return namesHash(m.CoAuthors) }

// SetCoAuthors replaces the co-authors (setNameList).
func (s *Store) SetCoAuthors(engID, dir, base string, names []string, u config.User) error {
	return s.setNameList(CoAuthorList, engID, dir, base, names, u)
}

// mergeAuthors makes the authors of from co-authors of f, but not a reviewer of
// f, and none beyond MaxCoAuthors. A list of f that holds something else than
// usernames stays as it is.
func mergeAuthors(f *finding.Finding, from finding.Meta) error {
	m := f.Meta
	list := []string(slices.Clone(m.CoAuthors))
	if slices.ContainsFunc(list, func(n string) bool { return !finding.ValidName(n) }) {
		return nil
	}
	for _, n := range from.Authors() {
		if len(list) < MaxCoAuthors && finding.ValidName(n) && !m.IsAuthor(n) && !slices.Contains(m.Reviewers, n) {
			list = append(list, n)
		}
	}
	if len(list) == len(m.CoAuthors) {
		return nil
	}
	return f.SetMeta("co_authors", list)
}
