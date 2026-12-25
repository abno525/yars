package store

import (
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// NameList is a list of accounts in a finding's front matter. What it may hold
// is said once, here: the website, MCP and a push all ask it. Who may change
// it is workflow.CanSetCoAuthors.
type NameList struct {
	Key string // in the front matter
	Of  func(finding.Meta) []string
	// Rights: a name on the list has the author's rights. It is on the
	// engagement's team and does not review the finding.
	Rights bool

	name, commit string // in a refusal, and in the commit's message
}

var (
	CoAuthorList = NameList{Key: "co_authors", Of: func(m finding.Meta) []string { return m.CoAuthors }, Rights: true, name: "the co-authors", commit: "co-authors"}
	FinderList   = NameList{Key: "found_by", Of: func(m finding.Meta) []string { return m.FoundBy }, name: "who found it", commit: "found by"}
)

// Refusal is why n cannot be new on the list, "" when they can. x is the
// account of that name, if found; reviewers are the finding's, and sees says
// whether an account sees the engagement (both asked with Rights only).
func (l NameList) Refusal(n string, x config.User, found bool, reviewers []string, sees func(config.User) (bool, error)) (string, error) {
	ok := found && !x.Disabled
	if !l.Rights {
		if !ok {
			return n + " is not an enabled account", nil
		}
		return "", nil
	}
	if ok {
		var err error
		if ok, err = sees(x); err != nil {
			return "", err
		}
	}
	switch {
	case !ok:
		return n + " is not an enabled account on this engagement's team", nil
	case slices.Contains(reviewers, n):
		return n + " reviews this finding; remove them as a reviewer first", nil
	}
	return "", nil
}

// checkNew refuses the first name of list that had does not have and that
// cannot be new on it. One that was there stays, whatever became of the
// account. A clone has no accounts: its push is asked.
func (s *Store) checkNew(l NameList, engID string, had, reviewers, list []string) error {
	if s.db == nil {
		return nil
	}
	for _, n := range list {
		if slices.Contains(had, n) {
			continue
		}
		x, found, err := s.db.User(n)
		if err != nil {
			return err
		}
		why, err := l.Refusal(n, x, found, reviewers, func(x config.User) (bool, error) { return s.Sees(x, engID) })
		if err != nil {
			return err
		}
		if why != "" {
			return &workflow.Denied{Reason: why}
		}
	}
	return nil
}

// setNameList replaces the list as u, who chose the names on a page that
// showed it with base (its hash; "": not checked), in one commit. Every
// refusal is a *workflow.Denied.
func (s *Store) setNameList(l NameList, engID, dir, base string, names []string, u config.User) error {
	// as a git author: CanSetCoAuthors is asked below, with its own words
	return s.mutateContent(engID, dir, u.GitAuthor(), func(f *finding.Finding) (string, error) {
		if err := s.onTeam(u, engID); err != nil {
			return "", err
		}
		m, had := f.Meta, l.Of(f.Meta)
		if !workflow.CanSetCoAuthors(s.In(u, engID), m) {
			if m.Status != "draft" && m.Status != "verification" {
				return "", &workflow.Denied{Reason: strings.TrimPrefix(l.name, "the ") + " can only change in draft or verification (finding is " + m.Status + ")"}
			}
			return "", &workflow.Denied{Reason: "only the author, a director or a lead can change " + l.name}
		}
		if base != "" && base != namesHash(had) {
			return "", &workflow.Denied{Reason: l.name + " changed since you opened the page; choose again", Err: ErrConflict}
		}
		list := cleanNames(names)
		if SameNames(list, had) {
			return "", errNothingToWrite // the file keeps its order, and the sign-offs count
		}
		if err := l.Check(m.Author, list); err != nil {
			return "", deniedValue(err)
		}
		if err := s.checkNew(l, engID, had, m.Reviewers, list); err != nil {
			return "", err
		}
		return l.commit, setNames(f, l.Key, list)
	})
}
