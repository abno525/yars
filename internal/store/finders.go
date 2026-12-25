package store

import (
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// FindersHash is the base of a finding's list of finders (as CoAuthorsHash).
func FindersHash(m finding.Meta) string { return namesHash(m.FoundBy) }

// SetFinders replaces who found the finding as u, as SetCoAuthors does the
// co-authors and with the same rights. It is credit and nothing else, so a new
// name is any enabled account: also one off the team, and a reviewer.
func (s *Store) SetFinders(engID, dir, base string, names []string, u config.User) error {
	return s.mutateContent(engID, dir, u.GitAuthor(), func(f *finding.Finding) (string, error) {
		m := f.Meta
		if !workflow.CanSetCoAuthors(s.In(u, engID), m) {
			if m.Status != "draft" && m.Status != "verification" {
				return "", &workflow.Denied{Reason: "who found it can only change in draft or verification (finding is " + m.Status + ")"}
			}
			return "", &workflow.Denied{Reason: "only the author, a director or a lead can change who found it"}
		}
		if base != "" && base != FindersHash(m) {
			return "", &workflow.Denied{Reason: "who found it changed since you opened the page; choose again", Err: ErrConflict}
		}
		list := cleanNames(names)
		if SameNames(list, m.FoundBy) {
			return "", errNothingToWrite
		}
		if err := s.checkNewFinders(m.FoundBy, list); err != nil {
			return "", err
		}
		return "found by", setNames(f, "found_by", list)
	})
}

// checkNewFinders refuses a list of finders that is none, and a name on it that
// is not in had and no enabled account: one that was there stays, whatever
// became of the account.
func (s *Store) checkNewFinders(had, list []string) error {
	if err := CheckFinders(list); err != nil {
		return deniedValue(err)
	}
	for _, n := range list {
		if slices.Contains(had, n) {
			continue
		}
		if ok, err := s.enabled(n); err != nil {
			return err
		} else if !ok {
			return &workflow.Denied{Reason: n + " is not an enabled account"}
		}
	}
	return nil
}

// HandOver makes to the author of the finding, as u: its author, a director or
// a lead. The old author becomes a finder, and with stay a co-author too. from
// is the author the page showed ("": not checked). A new author is held to what
// a new co-author is; the reviewers stay, and their sign-offs are void, as the
// text of the file is another. The author cannot change in a clone.
func (s *Store) HandOver(engID, dir, to, from string, stay bool, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	to = strings.TrimSpace(to)
	err := s.mutateContent(engID, dir, u.GitAuthor(), func(f *finding.Finding) (string, error) {
		m := f.Meta
		switch {
		case m.Status != "draft" && m.Status != "verification":
			return "", &workflow.Denied{Reason: "a finding can only be handed over in draft or verification (finding is " + m.Status + ")"}
		case !workflow.CanSetCoAuthors(s.In(u, engID), m):
			return "", &workflow.Denied{Reason: "only the author, a director or a lead can hand the finding over"}
		case from != "" && from != m.Author:
			return "", &workflow.Denied{Reason: "the author changed since you opened the page; choose again", Err: ErrConflict}
		case to == "":
			return "", &workflow.Denied{Reason: "choose who writes the finding"}
		case to == m.Author:
			return "", &workflow.Denied{Reason: to + " is the author already"}
		}
		// asked as of a finding without co-authors: one of them can take it over
		if err := s.checkNewCoAuthors(engID, finding.Meta{Reviewers: m.Reviewers}, []string{to}); err != nil {
			return "", err
		}
		co := slices.DeleteFunc(slices.Clone([]string(m.CoAuthors)), func(n string) bool { return n == to })
		finders := slices.Clone([]string(m.FoundBy))
		if finding.ValidName(m.Author) {
			if stay && !slices.Contains(co, m.Author) {
				co = append(co, m.Author)
			}
			if !slices.Contains(finders, m.Author) {
				finders = append(finders, m.Author)
			}
		}
		if err := f.SetMeta("author", to); err != nil {
			return "", err
		}
		if !slices.Equal(co, []string(m.CoAuthors)) {
			if err := CheckCoAuthors(to, co); err != nil {
				return "", deniedValue(err)
			}
			if err := setNames(f, "co_authors", co); err != nil {
				return "", err
			}
		}
		if !slices.Equal(finders, []string(m.FoundBy)) {
			if err := CheckFinders(finders); err != nil {
				return "", deniedValue(err)
			}
			if err := setNames(f, "found_by", finders); err != nil {
				return "", err
			}
		}
		return "handed over to " + to, nil
	})
	if err != nil {
		return err
	}
	ref, err := s.Finding(engID, dir)
	if err != nil { // it is handed over; only the notice is missing
		s.Log().Error("hand over: the new author is not told", "eng", engID, "err", err)
		return nil
	}
	s.tellHandedOver(ref, u)
	return nil
}

// tellHandedOver tells the author of ref that u gave them the finding.
func (s *Store) tellHandedOver(ref FindingRef, u config.User) {
	ev := userEvent(EventHandOver, u, ref)
	ev.Assignee = ref.F.Meta.Author
	s.Emit(ev)
}

// mergeFinders adds who found from to who found f. A finding without a list was
// found by its author; when neither has one the authors say it (mergeAuthors),
// and f gets none. A list of f that holds something else than usernames stays,
// and none grows beyond MaxCoAuthors.
func mergeFinders(f *finding.Finding, from finding.Meta) error {
	m := f.Meta
	if len(m.FoundBy) == 0 && len(from.FinderNames()) == 0 ||
		slices.ContainsFunc(m.FoundBy, func(n string) bool { return !finding.ValidName(n) }) {
		return nil
	}
	found := func(m finding.Meta) []string {
		if l := m.FinderNames(); len(l) > 0 {
			return l
		}
		return []string{m.Author}
	}
	var list []string
	for _, n := range slices.Concat(found(m), found(from)) {
		if len(list) < MaxCoAuthors && finding.ValidName(n) && !slices.Contains(list, n) {
			list = append(list, n)
		}
	}
	if slices.Equal(list, []string(m.FoundBy)) {
		return nil
	}
	return setNames(f, "found_by", list)
}

// enabled reports whether name is an account that is not disabled. A clone has
// no accounts: every name passes, and its push is asked.
func (s *Store) enabled(name string) (bool, error) {
	if s.db == nil {
		return true, nil
	}
	u, ok, err := s.db.User(name)
	return ok && !u.Disabled, err
}

// cleanNames are the names as a list of the front matter has them: trimmed,
// without the empty ones, sorted.
func cleanNames(names []string) []string {
	var list []string
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" {
			list = append(list, n)
		}
	}
	slices.Sort(list)
	return list
}

// setNames writes a list of names under key; an empty one takes the key away.
func setNames(f *finding.Finding, key string, list []string) error {
	if len(list) == 0 {
		return f.SetMeta(key, nil)
	}
	return f.SetMeta(key, list)
}

// deniedValue is a refused value as the pages say it: without the words every
// ErrInvalidValue begins with.
func deniedValue(err error) error {
	return &workflow.Denied{Reason: strings.TrimPrefix(err.Error(), ErrInvalidValue.Error()+": "), Err: ErrInvalidValue}
}

// namesHash is the same for the same names in any order.
func namesHash(names []string) string {
	return BodyHash(strings.Join(slices.Compact(slices.Sorted(slices.Values(names))), "\x00"))
}
