package store

import (
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// NameUse is a section, severity, details row or report section name a new
// configuration drops while findings or engagements still use it: those
// findings' "engagement/F-001", and the other users DroppedInUse lists.
type NameUse struct {
	List, Name string // List: "section", "severity", "details row" or "report section"
	Findings   []string
	// Others are those of Findings that the reader may not see: they are
	// counted and not named (SeenBy).
	Others []string
}

// SeenBy is u for a reader who sees the engagements of sees.
func (u NameUse) SeenBy(sees func(eng string) bool) NameUse {
	u.Findings, u.Others = SplitSeen(u.Findings, sees)
	return u
}

// SplitSeen parts users of a name, or findings ("acme/F-001"), into those that
// a reader who sees the engagements of sees may be told, and the others.
func SplitSeen(ids []string, sees func(eng string) bool) (seen, others []string) {
	for _, id := range ids {
		eng, _, _ := strings.Cut(strings.TrimPrefix(id, "engagement "), "/")
		if strings.HasPrefix(id, "template ") || sees(eng) {
			seen = append(seen, id)
		} else {
			others = append(others, id)
		}
	}
	return seen, others
}

// AndOthers is a list of names with how many more are in engagements the
// reader does not see.
func AndOthers(names string, others int) string {
	if others == 0 {
		return names
	}
	more := fmt.Sprintf("%d in other engagements", others)
	if names == "" {
		return more
	}
	return names + ", " + more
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

// String is the refusal for a dropped name still in use (Admin › Structure).
func (u NameUse) String() string {
	return fmt.Sprintf("%s %q is still used by: %s. Change those %s first, then remove the name.",
		u.List, u.Name, AndOthers(FirstUses(u.Findings), len(u.Others)), usersOf(slices.Concat(u.Findings, u.Others)))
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
// an engagement ("engagement acme"), listed after the findings, and a report
// section in each engagement that has a text in it. A name that only moved, or
// nothing uses, is not listed. extra are further users by label (templates:
// "template x.md"), listed last in label order.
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
						return nil, &PlaceError{e.ID, "", err}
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
	reports, err := s.droppedReports(old.ReportSections, now.ReportSections)
	return append(out, reports...), err
}

// droppedReports is DroppedInUse for the report sections: without its row a text
// is on no Report tab and in no report. One whose file a name of now has too is
// shown under that name.
func (s *Store) droppedReports(was, now []string) ([]NameUse, error) {
	var out []NameUse
	for _, n := range was {
		if slices.ContainsFunc(now, func(x string) bool { return ReportFile(x) == ReportFile(n) }) {
			continue
		}
		engs, err := s.ListEngagements()
		if err != nil {
			return nil, err
		}
		u := NameUse{List: "report section", Name: n}
		for _, e := range engs {
			text, err := s.ReportSection(e.ID, n)
			if err != nil {
				return nil, reportStop(e.ID, err)
			}
			if strings.TrimSpace(text) != "" {
				u.Findings = append(u.Findings, "engagement "+e.ID)
			}
		}
		if len(u.Findings) > 0 {
			out = append(out, u)
		}
	}
	return out, nil
}
