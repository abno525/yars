package store

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/finding"
)

// renameSubject starts the subject of the commit RenameNames makes for the
// templates (renameInTemplates).
const renameSubject = "templates: rename "

// TemplateDiff is a template at the version a finding came from and at a
// later one.
type TemplateDiff struct {
	Link       TemplateLink
	To         TemplateVersion // the later version
	Base, Next []byte          // the files, filled as the finding was; Base with the renames of the structure in between
}

// TemplateDiff compares the finding's version of its template with commit
// ("": the newest). ErrNotFound when the finding has no known version, or
// commit is no later version of its template.
func (s *Store) TemplateDiff(ref FindingRef, commit string) (TemplateDiff, error) {
	l, err := s.TemplateLink(ref)
	if err != nil {
		return TemplateDiff{}, err
	}
	if !l.Newer() {
		return TemplateDiff{}, ErrNotFound
	}
	vs, err := s.templateVersions(l.Slug)
	if err != nil {
		return TemplateDiff{}, err
	}
	from, to := versionAt(vs, l.Commit), versionAt(vs, cmp.Or(commit, l.NowCommit))
	if from < 0 || to < 0 || to >= from { // newest first
		return TemplateDiff{}, ErrNotFound
	}
	base, next, err := s.versionsApart(ref, l.Slug, vs, from, to)
	if err != nil {
		return TemplateDiff{}, err
	}
	return TemplateDiff{Link: l, To: vs[to], Base: base, Next: next}, nil
}

// versionAt is the place of a commit in vs, -1 when it is none of them.
func versionAt(vs []TemplateVersion, commit string) int {
	return slices.IndexFunc(vs, func(v TemplateVersion) bool { return v.Hash == commit })
}

// versionsApart reads template slug as the versions vs[from] and vs[to] have
// it, the later one second and vs newest first. base has the renames of the
// structure in between, and both have the values ref's finding was filled
// with. ErrNotFound when one of the two is not there or does not parse.
func (s *Store) versionsApart(ref FindingRef, slug string, vs []TemplateVersion, from, to int) (base, next []byte, err error) {
	hashes := []string{vs[from].Hash, vs[to].Hash}
	var renames []int // the versions a rename of the structure made, oldest first
	for i := from - 1; i >= to; i-- {
		if strings.HasPrefix(vs[i].Subject, renameSubject) {
			renames = append(renames, i)
			hashes = append(hashes, vs[i+1].Hash, vs[i].Hash)
		}
	}
	files, err := s.templateFiles(slug, hashes)
	if err != nil {
		return nil, nil, err
	}
	old := parsedOrNil(files[0])
	if old == nil || parsedOrNil(files[1]) == nil {
		return nil, nil, ErrNotFound
	}
	for n := range renames {
		before, after := parsedOrNil(files[2+2*n]), parsedOrNil(files[3+2*n])
		if before == nil || after == nil {
			continue // not there in that commit, or it does not parse
		}
		old = renamedAs(old, renamesBetween(before, after), rowOrder(after))
	}
	base = files[0]
	if len(renames) > 0 { // else the file as it is
		base = old.Bytes()
	}
	base, next = filledFor(ref, base, files[1])
	return base, next, nil
}

// parsedOrNil is the finding file b, nil when it is not there or does not
// parse.
func parsedOrNil(b []byte) *finding.Finding {
	if b == nil {
		return nil
	}
	f, err := finding.Parse(b)
	if err != nil {
		return nil
	}
	return f
}

// rowOrder lists the details rows of f as its file has them. A rename wrote
// them in the order configured at that time.
func rowOrder(f *finding.Finding) []string {
	var m struct {
		Details yaml.Node `yaml:"details"`
	}
	if yaml.Unmarshal([]byte(f.RawMeta()), &m) != nil || m.Details.Kind != yaml.MappingNode {
		return nil
	}
	var names []string
	for i := 0; i < len(m.Details.Content); i += 2 {
		names = append(names, m.Details.Content[i].Value)
	}
	return names
}

// renamedAs is f with the renames of renamesBetween, its details rows in the
// order rows when one of them is renamed. A list that renamer refuses (text
// under both names) is left out.
func renamedAs(f *finding.Finding, lists map[string]map[string]string, rows []string) *finding.Finding {
	for _, list := range slices.Sorted(maps.Keys(lists)) {
		apply, err := renamer(list, renamedOlds(lists[list]), lists[list], rows)
		if err != nil {
			continue
		}
		cp := parsedOrNil(f.Bytes()) // refused half-way, it has changed a part
		if cp != nil && apply(cp) == nil {
			f = cp
		}
	}
	return f
}

// renamesBetween reads what a "templates: rename …" commit renamed from the
// template before and after it: list ("section", "details row", "severity"),
// then old to new. The names are found by their text, not read from the
// subject: a name may hold what stands between two names there.
func renamesBetween(before, after *finding.Finding) map[string]map[string]string {
	out := map[string]map[string]string{}
	sections := func(f *finding.Finding) (ns []namedText) {
		for _, x := range f.Sections {
			ns = append(ns, namedText{x.Name, x.Body})
		}
		return ns
	}
	rows := func(f *finding.Finding) (ns []namedText) {
		for _, k := range slices.Sorted(maps.Keys(f.Meta.Details)) {
			ns = append(ns, namedText{k, f.Meta.Details[k]})
		}
		return ns
	}
	if m := renamedIn(sections(before), sections(after)); len(m) > 0 {
		out["section"] = m
	}
	if m := renamedIn(rows(before), rows(after)); len(m) > 0 {
		out["details row"] = m
	}
	if o, n := before.Meta.Severity, after.Meta.Severity; o != n && o != "" && n != "" {
		out["severity"] = map[string]string{o: n}
	}
	return out
}

// namedText is a section or a details row.
type namedText struct{ name, text string }

// renamedIn pairs each name of before that after lacks with the first one of
// after that has its text and is new there, else with one that was blank
// before (a rename takes the place of a blank one).
func renamedIn(before, after []namedText) map[string]string {
	was, is := map[string]bool{}, map[string]bool{} // was: whether it had text
	for _, x := range before {
		was[x.name] = was[x.name] || strings.TrimSpace(x.text) != ""
	}
	for _, x := range after {
		is[x.name] = true
	}
	out, taken := map[string]string{}, map[string]bool{}
	for _, o := range before {
		if _, done := out[o.name]; done || is[o.name] {
			continue
		}
		find := func(isNew bool) bool {
			for _, n := range after {
				text, there := was[n.name]
				if n.text != o.text || taken[n.name] || there == isNew || text {
					continue
				}
				out[o.name], taken[n.name] = n.name, true
				return true
			}
			return false
		}
		if !find(true) {
			find(false)
		}
	}
	return out
}
