package store

import (
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// CoAuthorsHash is the base of a finding's co-author list (as ReviewersHash):
// the same for the same names in any order.
func CoAuthorsHash(m finding.Meta) string {
	return BodyHash(strings.Join(slices.Compact(slices.Sorted(slices.Values(m.CoAuthors))), "\x00"))
}

// SetCoAuthors replaces the co-authors as u, who chose them on a page that
// showed the list with base (CoAuthorsHash; "": not checked), in one commit.
// Only the author and directors may (workflow.CanSetCoAuthors). A name that is
// new on the list is an enabled account on the engagement's team and no
// reviewer of the finding; one that was there stays whoever it is. A clone has
// no accounts: its push is asked. Every refusal is a *workflow.Denied.
func (s *Store) SetCoAuthors(engID, dir, base string, names []string, u config.User) error {
	// as a git author: CanSetCoAuthors is asked below, with its own words
	return s.mutateContent(engID, dir, u.GitAuthor(), func(f *finding.Finding) (string, error) {
		m := f.Meta
		if !workflow.CanSetCoAuthors(s.In(u, engID), m) {
			if m.Status != "draft" && m.Status != "verification" {
				return "", &workflow.Denied{Reason: "co-authors can only change in draft or verification (finding is " + m.Status + ")"}
			}
			return "", &workflow.Denied{Reason: "only the author or a director can change the co-authors"}
		}
		if base != "" && base != CoAuthorsHash(m) {
			return "", &workflow.Denied{Reason: "the co-authors changed since you opened the page; choose again", Err: ErrConflict}
		}
		var list []string
		for _, n := range names {
			if n = strings.TrimSpace(n); n != "" {
				list = append(list, n)
			}
		}
		slices.Sort(list)
		if SameCoAuthors(list, m.CoAuthors) {
			return "", errNothingToWrite // the file keeps its order, and the sign-offs count
		}
		if err := CheckCoAuthors(m.Author, list); err != nil {
			return "", &workflow.Denied{Reason: strings.TrimPrefix(err.Error(), ErrInvalidValue.Error()+": "), Err: ErrInvalidValue}
		}
		if err := s.checkNewCoAuthors(engID, m, list); err != nil {
			return "", err
		}
		var v any // nil takes the key away
		if len(list) > 0 {
			v = list
		}
		return "co-authors", f.SetMeta("co_authors", v)
	})
}

// checkNewCoAuthors refuses a name of list that m's co-authors do not have yet
// when it is no enabled account on engID's team, or a reviewer of m.
func (s *Store) checkNewCoAuthors(engID string, m finding.Meta, list []string) error {
	added := slices.DeleteFunc(slices.Clone(list), func(n string) bool { return slices.Contains(m.CoAuthors, n) })
	if s.db == nil || len(added) == 0 {
		return nil
	}
	users, err := s.db.Users()
	if err != nil {
		return err
	}
	for _, n := range added {
		on := false
		if i := slices.IndexFunc(users, func(x config.User) bool { return x.Username == n }); i >= 0 && !users[i].Disabled {
			if on, err = s.Sees(users[i], engID); err != nil {
				return err
			}
		}
		if !on {
			return &workflow.Denied{Reason: n + " is not an enabled account on this engagement's team"}
		}
		if slices.Contains(m.Reviewers, n) {
			return &workflow.Denied{Reason: n + " reviews this finding; remove them as a reviewer first"}
		}
	}
	return nil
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
