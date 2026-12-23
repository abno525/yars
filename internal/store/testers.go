package store

import (
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// NameLine is the testers line of an engagement as its engagement.yaml has it:
// names as they print, in one line, trimmed. A list of names reads as them
// joined with ", ". A file from before there was the line may hold any value
// there and must still load: another shape reads as "~", which no check accepts
// and no report prints.
type NameLine string

func (l *NameLine) UnmarshalYAML(n *yaml.Node) error {
	*l = "~"
	switch n.Kind {
	case yaml.ScalarNode:
		*l = NameLine(strings.TrimSpace(n.Value))
	case yaml.SequenceNode:
		var names []string
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return nil
			}
			if name := strings.TrimSpace(c.Value); name != "" && c.Tag != "!!null" {
				names = append(names, name)
			}
		}
		*l = NameLine(strings.Join(names, ", "))
	}
	return nil
}

// ok reports whether l can print: it is empty, or one line of at most 200
// characters without hidden ones.
func (l NameLine) ok() bool {
	s := string(l)
	return s == "" || s != "~" && CheckTitle(s) == nil && CleanTitle(s) == s
}

// TypedTesters is the testers line as typed ("" for none, and for one the
// checks refuse).
func (e Engagement) TypedTesters() string {
	if !e.Testers.ok() {
		return ""
	}
	return string(e.Testers)
}

// Testers is the line a report's cover prints for engagement e: the typed one,
// else worked out from the team: its pentesters, and those who left it with a
// finding here. authors and coAuthors are those of its findings that are not
// withdrawn. They are the testers of a retest, whose team is its source's, and
// in a clone, which has no team; elsewhere only when the team names nobody. A
// co-author no account has or had is left out where there are accounts: 1.0
// took any word there.
func (s *Store) Testers(e Engagement, authors []string, coAuthors ...string) (string, error) {
	if l := e.TypedTesters(); l != "" {
		return l, nil
	}
	line := func(names []string) string {
		names = slices.DeleteFunc(slices.Sorted(slices.Values(names)), func(n string) bool { return n == "" })
		return strings.Join(slices.Compact(names), ", ")
	}
	if s.db == nil {
		return line(slices.Concat(authors, coAuthors)), nil
	}
	users, err := s.db.Users()
	if err != nil {
		return "", err
	}
	roles := map[string]string{}
	for _, u := range users {
		roles[u.Username] = u.Role
	}
	authors = slices.Clone(authors)
	for _, a := range slices.Compact(slices.Sorted(slices.Values(coAuthors))) {
		_, is := roles[a]
		if !is {
			if is, err = s.db.WasUser(a); err != nil {
				return "", err
			}
		}
		if is {
			authors = append(authors, a)
		}
	}
	if e.Type == "retest" {
		return line(authors), nil
	}
	team, err := s.Members(e.ID)
	if err != nil {
		return "", err
	}
	if s.Flow().Simple { // no account is a pentester
		return line(slices.Concat(team, authors)), nil
	}
	var names []string
	for _, u := range team {
		if roles[u] == "pentester" {
			names = append(names, u)
		}
	}
	for _, a := range authors {
		if role, ok := roles[a]; !ok || role == "pentester" { // one without an account any more had it
			names = append(names, a)
		}
	}
	if l := line(names); l != "" {
		return l, nil
	}
	return line(authors), nil
}
