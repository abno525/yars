package store

import (
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// NewFinding is what a new finding is made of.
type NewFinding struct {
	Title string
	// Template is the slug of the template it takes its text from
	// (FromTemplate), with Fill in the placeholders; "" is none: the
	// configured sections, empty.
	Template string
	Fill     TemplateFill
	// Finders are who found it: enabled accounts, held to what SetFinders holds
	// them to. The author alone is no name to write down.
	Finders []string
	// Parts go into it before its first commit, each written and refused as by
	// its editor's Save.
	Parts []Part
	// Reviewers are its reviewers from the start (SetReviewers).
	Reviewers []string
}

// CreateFindingWith makes the finding n of eng, by u. All of n is checked
// first: when a part of it is refused, nothing is made and no number is spent.
// A refused section is a *SectionError.
//
// The reviewers are in the database, so they are written after the commit. When
// that fails (one of them was disabled meanwhile) the finding stands: it is
// returned together with the error.
func (s *Store) CreateFindingWith(eng string, n NewFinding, u config.User) (FindingRef, error) {
	n.Reviewers = cleanNames(n.Reviewers)
	ref, err := s.makeFinding(eng, n, u)
	if err == nil && len(n.Reviewers) > 0 {
		err = s.SetReviewers(eng, ref.Dir, n.Reviewers, u)
	}
	return ref, err
}

// makeFinding is CreateFindingWith up to the commit: the reviewers are checked,
// not written. An account that makes a finding has to be on the team (onTeam).
func (s *Store) makeFinding(eng string, n NewFinding, who Actor) (FindingRef, error) {
	if err := s.onTeam(who, eng); err != nil {
		return FindingRef{}, err
	}
	a, title := who.GitAuthor(), CleanTitle(n.Title)
	finders := cleanNames(n.Finders)
	if err := FinderList.Check(a.Name, finders); err != nil {
		return FindingRef{}, deniedValue(err)
	}
	if err := s.checkNew(FinderList, eng, nil, nil, finders); err != nil {
		return FindingRef{}, err
	}
	if len(finders) == 1 && finders[0] == a.Name {
		finders = nil
	}
	sections := s.Config().Sections
	start := func(id string) (*finding.Finding, error) { return finding.New(id, title, a.Name, sections), nil }
	if n.Template != "" {
		raw, commit, err := s.TemplateSource(n.Template)
		if err != nil {
			return FindingRef{}, err
		}
		e, err := s.Engagement(eng)
		if err != nil {
			return FindingRef{}, err
		}
		start = func(id string) (*finding.Finding, error) {
			return FromTemplate(raw, n.Template, commit, id, title, a.Name, e, n.Fill)
		}
	}
	if err := CheckTitle(title); err != nil {
		return FindingRef{}, err
	}
	for _, p := range n.Parts {
		if e, ok := p.(SectionEdit); ok { // among several texts, say which one
			if err := finding.ValidateBody(e.Body); err != nil {
				return FindingRef{}, &SectionError{Name: e.Name, Err: err}
			}
		}
		if err := p.check(s); err != nil {
			return FindingRef{}, err
		}
	}
	build := func(id string) (*finding.Finding, error) {
		f, err := start(id)
		if err != nil {
			return nil, err
		}
		if err := setNames(f, "found_by", finders); err != nil {
			return nil, err
		}
		for _, p := range n.Parts {
			if _, err := p.apply(s, f); err != nil {
				return nil, err
			}
		}
		return f, nil
	}
	// before a number is spent; a refusal can name the finding
	if _, err := build("a new finding"); err != nil {
		return FindingRef{}, err
	}
	if len(n.Reviewers) > 0 {
		if err := s.newReviewers(eng, finding.Meta{Author: a.Name, Status: "draft"}, n.Reviewers); err != nil {
			return FindingRef{}, err
		}
	}
	return s.createFinding(eng, title, who, build)
}
