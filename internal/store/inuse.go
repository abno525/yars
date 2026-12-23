package store

import (
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// NameUse is a section, severity or details row name a new configuration
// drops while findings still use it: those findings' "engagement/F-001", and
// the other users DroppedInUse lists.
type NameUse struct {
	List, Name string // List: "section", "severity" or "details row"
	Findings   []string
}

// maxNameUses is how many users a refusal names per dropped name.
const maxNameUses = 10

// FirstUses lists users as a refusal names them: the first ten, and how
// many more there are.
func FirstUses(users []string) string {
	if len(users) <= maxNameUses {
		return strings.Join(users, ", ")
	}
	return fmt.Sprintf("%s (+%d more)", strings.Join(users[:maxNameUses], ", "), len(users)-maxNameUses)
}

// String is the refusal for a dropped name still in use, for the website
// (Admin › Structure) and a push alike.
func (u NameUse) String() string {
	return fmt.Sprintf("%s %q is still used by: %s. Change those %s first, then remove the name.",
		u.List, u.Name, FirstUses(u.Findings), usersOf(u.Findings))
}

// usersOf names what a name's users are to change: findings, engagements
// ("engagement x"), templates ("template x.md") or several of them.
func usersOf(list []string) string {
	var fnd, eng, tpl bool
	for _, x := range list {
		switch {
		case strings.HasPrefix(x, "template "):
			tpl = true
		case strings.HasPrefix(x, "engagement "):
			eng = true
		default:
			fnd = true
		}
	}
	var kinds []string
	for _, k := range []struct {
		name string
		uses bool
	}{{"findings", fnd}, {"engagements", eng}, {"templates", tpl}} {
		if k.uses {
			kinds = append(kinds, k.name)
		}
	}
	n := len(kinds)
	if n < 2 {
		return strings.Join(kinds, "")
	}
	return strings.Join(kinds[:n-1], ", ") + " and " + kinds[n-1]
}

// DroppedInUse lists the names old has and now lacks in its sections,
// severities and details rows that a finding of any engagement (archived
// and withdrawn ones too) still uses: a section with text, its severity, a
// details row with a value. A severity is also in use as the overall risk of
// an engagement ("engagement acme"), listed after the findings. A name that
// only moved, or nothing uses, is not listed. extra are further users by label
// (templates: "template x.md"), listed last in label order.
func (s *Store) DroppedInUse(old, now config.Config, extra map[string]*finding.Finding) ([]NameUse, error) {
	labels := make([]string, 0, len(extra))
	for l := range extra {
		labels = append(labels, l)
	}
	slices.Sort(labels)
	type list struct {
		name     string
		was, now []string
		uses     func(f *finding.Finding, n string) bool
	}
	lists := []list{
		{"section", old.Sections, now.Sections, func(f *finding.Finding, n string) bool {
			return slices.ContainsFunc(f.Sections, func(x finding.Section) bool { return x.Name == n && strings.TrimSpace(x.Body) != "" })
		}},
		{"severity", old.Severities, now.Severities, func(f *finding.Finding, n string) bool { return f.Meta.Severity == n }},
		{"details row", old.DetailsRows, now.DetailsRows, func(f *finding.Finding, n string) bool {
			return strings.TrimSpace(f.Meta.Details[n]) != ""
		}},
	}
	var out []NameUse
	var engs []Engagement // read once, when a name is dropped, with refs
	var refs []FindingRef
	read := false
	for _, l := range lists {
		for _, n := range l.was {
			if slices.Contains(l.now, n) {
				continue
			}
			if !read {
				var err error
				if engs, err = s.ListEngagements(); err != nil {
					return nil, err
				}
				for _, e := range engs {
					rs, err := s.ListFindings(e.ID)
					if err != nil {
						return nil, err
					}
					refs = append(refs, rs...)
				}
				read = true
			}
			u := NameUse{List: l.name, Name: n}
			for _, r := range refs {
				if l.uses(r.F, n) {
					u.Findings = append(u.Findings, r.EngID+"/"+r.F.Meta.ID)
				}
			}
			for _, e := range engs {
				if l.name == "severity" && string(e.Risk) == n {
					u.Findings = append(u.Findings, "engagement "+e.ID)
				}
			}
			for _, lb := range labels {
				if l.uses(extra[lb], n) {
					u.Findings = append(u.Findings, lb)
				}
			}
			if len(u.Findings) > 0 {
				out = append(out, u)
			}
		}
	}
	return out, nil
}
