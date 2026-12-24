package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/wstg"
)

// The states of a test. One without a state has no row.
const (
	CoverageTested        = "tested"
	CoverageNotTested     = "not-tested"
	CoverageNotApplicable = "not-applicable"
)

// CoverageStates are the states in the order a person picks from.
var CoverageStates = []string{CoverageTested, CoverageNotTested, CoverageNotApplicable}

// CoverageRow is what the team says of one test of the Web Security Testing
// Guide: whether it was done, a note, and the IDs of findings it led to. A
// finding may be gone or merged since: nobody rewrites the row.
type CoverageRow struct {
	Test     string   `yaml:"test" json:"test"`
	State    string   `yaml:"state" json:"state"`
	Note     string   `yaml:"note,omitempty" json:"note"`
	Findings []string `yaml:"findings,omitempty,flow" json:"findings"`
}

// Coverage is an engagement's report/coverage.yaml: the tests somebody set, in
// the guide's order. WSTG is the release the file names.
type Coverage struct {
	WSTG  string        `yaml:"wstg"`
	Tests []CoverageRow `yaml:"tests"`

	// others are the rows of tests that the list YARS ships does not have, of
	// another release. A save keeps them.
	others []CoverageRow
}

// Others is how many tests of another release the file has. Nothing shows or
// prints them.
func (c Coverage) Others() int { return len(c.others) }

// Chapter is the rows of the chapter with that key, nil without one.
func (c Coverage) Chapter(key string) []CoverageRow {
	var out []CoverageRow
	for _, r := range c.Tests {
		if inChapter(r.Test, key) {
			out = append(out, r)
		}
	}
	return out
}

func inChapter(test, key string) bool { return strings.HasPrefix(test, "WSTG-"+key+"-") }

// maxCoverageNote is the longest note, in characters.
const maxCoverageNote = 500

// maxCoverageFindings is the most findings one test names.
const maxCoverageFindings = 50

// maxCoverageFile is the largest report/coverage.yaml that is read at all: more
// than every test at its limits takes with every character escaped.
const maxCoverageFile = 1 << 20

// ErrCoverageFile: report/coverage.yaml does not load. It is the same words
// each time, never the YAML reader's own: they quote the file.
var ErrCoverageFile = fmt.Errorf("%w: report/coverage.yaml does not load; change it with git", ErrInvalidValue)

// errCoverageUnspliced refuses a change of a report/coverage.yaml that
// finding.SpliceKey cannot rewrite.
var errCoverageUnspliced = fmt.Errorf("%w: report/coverage.yaml has a comment at the first column inside the list, or is not written one key per line, each at the first column; change it with git", ErrInvalidValue)

// wstgReleaseRe is the form of the guide's releases.
var wstgReleaseRe = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){0,2}$`)

// coveragePath is where the coverage lives in the engagement repo. No report
// section can take the name: theirs end in .md.
func coveragePath(eng string) string { return path.Join(engDir(eng), "report", "coverage.yaml") }

// Equal reports whether both rows say the same.
func (r CoverageRow) Equal(o CoverageRow) bool {
	return r.Test == o.Test && r.State == o.State && r.Note == o.Note && slices.Equal(r.Findings, o.Findings)
}

// clean is r trimmed, without hidden characters, each finding once. It stops
// at one finding too many: problem names the limit.
func (r CoverageRow) clean() CoverageRow {
	out := CoverageRow{Test: CleanTitle(r.Test), State: CleanTitle(r.State), Note: CleanTitle(r.Note)}
	for _, id := range r.Findings {
		if id = CleanTitle(id); id != "" && !slices.Contains(out.Findings, id) {
			out.Findings = append(out.Findings, id)
		}
		if len(out.Findings) > maxCoverageFindings {
			break
		}
	}
	return out
}

// unset: nothing was said of the test.
func (r CoverageRow) unset() bool { return r.State == "" && r.Note == "" && len(r.Findings) == 0 }

// problem is what is wrong with a cleaned row besides its test, "" for nothing.
func (r CoverageRow) problem() string {
	switch {
	case r.State == "":
		return "a state is required"
	case !slices.Contains(CoverageStates, r.State):
		return "the state is tested, not-tested or not-applicable"
	case !fitsLine(r.Note, maxCoverageNote):
		return fmt.Sprintf("the note is one line, at most %d characters", maxCoverageNote)
	case len(r.Findings) > maxCoverageFindings:
		return fmt.Sprintf("at most %d findings", maxCoverageFindings)
	}
	for _, id := range r.Findings {
		// whether there is one is not asked: findings are deleted and merged later
		if !idOnlyRe.MatchString(id) || LogID(id) != id {
			return fmt.Sprintf("%.60q is no finding ID, such as F-001", id)
		}
	}
	return ""
}

// cleanCoverage is rows as they are stored, without those that say nothing: of
// the tests YARS knows by ID, and the others in their order. bad is all that is
// wrong with them; a test YARS does not know is, unless kept says yes to it.
func cleanCoverage(rows []CoverageRow, kept func(test string) bool) (known map[string]CoverageRow, others []CoverageRow, bad []string) {
	known = map[string]CoverageRow{}
	seen := map[string]bool{}
	for i, r := range rows {
		r = r.clean()
		if r.unset() {
			continue
		}
		at := fmt.Sprintf("tests row %d: ", i+1)
		ours := wstg.Known(r.Test)
		if ours {
			at = r.Test + ": "
		}
		switch p := r.problem(); {
		case r.Test == "":
			bad = append(bad, at+"a test is required")
		case !ours && !kept(r.Test):
			bad = append(bad, at+fmt.Sprintf("%.60q is no test of the WSTG %s", r.Test, wstg.Version))
		case seen[r.Test]:
			bad = append(bad, at+"the test is there twice")
		case p != "":
			bad = append(bad, at+p)
		case ours:
			known[r.Test] = r
		default:
			others = append(others, r)
		}
		seen[r.Test] = true
	}
	return known, others, bad
}

// inGuideOrder is the rows of known in the guide's order.
func inGuideOrder(known map[string]CoverageRow) []CoverageRow {
	var out []CoverageRow
	for _, c := range wstg.Chapters() {
		for _, t := range c.Tests {
			if r, ok := known[t.ID]; ok {
				out = append(out, r)
			}
		}
	}
	return out
}

// ParseCoverage reads report/coverage.yaml as a report and the website show
// it. A key it does not know is passed over (a push cannot bring one). A file
// with a row that no push may bring does not load: a save would lose the row.
func ParseCoverage(b []byte) (Coverage, error) {
	var c Coverage
	if len(b) > maxCoverageFile || yaml.Unmarshal(b, &c) != nil {
		return Coverage{}, ErrCoverageFile
	}
	known, others, bad := cleanCoverage(c.Tests, func(string) bool { return true })
	if len(bad) > 0 {
		return Coverage{}, ErrCoverageFile
	}
	return Coverage{WSTG: CleanTitle(c.WSTG), Tests: inGuideOrder(known), others: others}, nil
}

// CleanCoverage is rows, those of one chapter, as they are stored: trimmed, in
// the guide's order, without the tests nothing is said of. The rest is checked.
func CleanCoverage(chapter string, rows []CoverageRow) ([]CoverageRow, error) {
	if !slices.ContainsFunc(wstg.Chapters(), func(c wstg.Chapter) bool { return c.Key == chapter }) {
		return nil, ErrNotFound
	}
	known, _, bad := cleanCoverage(rows, func(string) bool { return false })
	out := inGuideOrder(known)
	for _, r := range out {
		if !inChapter(r.Test, chapter) {
			bad = append(bad, r.Test+": not a test of this chapter")
		}
	}
	if len(bad) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrInvalidValue, bad[0])
	}
	return out, nil
}

// CoverageHash identifies the rows of one chapter for optimistic concurrency.
// A chapter without rows has one too.
func CoverageHash(rows []CoverageRow) string {
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(r.Test + "\x00" + r.State + "\x00" + r.Note + "\x00" + strings.Join(r.Findings, ",") + "\x01")
	}
	return BodyHash(b.String())
}

// CoverageProblems is what is wrong with b, a pushed report/coverage.yaml, as
// ScopeProblems tells it of the targets. A test YARS does not know is refused
// but where prev, the server's file (nil for none), has it: that one is of
// another release and stays.
func CoverageProblems(prev, b []byte) (never, rest []string) {
	doc, never := oneDocument(b, maxCoverageFile, []string{"wstg", "tests"}, []string{"test", "state", "note", "findings"})
	if doc == nil {
		return never, nil
	}
	var c Coverage
	if err := doc.Decode(&c); err != nil {
		return never, []string{"cannot parse: " + errLine(err)}
	}
	if release := CleanTitle(c.WSTG); !wstgReleaseRe.MatchString(release) && (release != "" || len(c.Tests) > 0) {
		rest = append(rest, fmt.Sprintf("wstg: the release of the guide is required, such as %q", wstg.Version))
	}
	was, _ := ParseCoverage(prev) // one that does not load has no tests
	_, _, bad := cleanCoverage(c.Tests, func(test string) bool {
		return slices.ContainsFunc(was.others, func(r CoverageRow) bool { return r.Test == test })
	})
	return never, append(rest, bad...)
}

// Coverage reads which tests of the guide the engagement's team did; without a
// file it is empty. Tests of another release are counted in the log.
func (s *Store) Coverage(eng string) (Coverage, error) {
	if _, err := s.Engagement(eng); err != nil {
		return Coverage{}, err
	}
	b, err := s.readFile(coveragePath(eng))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Coverage{}, err
	}
	c, err := ParseCoverage(b)
	if n := c.Others(); n > 0 {
		s.Log().Info("coverage: tests of another release of the WSTG are not shown", "eng", eng, "tests", n)
	}
	return c, err
}

// ReportCoverage is Coverage for a report: a finding has its own ID, however it
// was typed (IDNamed), and where it was merged into another (mergedInto), the
// row names that one. Nothing else of the findings is asked, so an ID may still
// be of one that is gone, or of none of the report's. Without a database no
// merge is known.
func (s *Store) ReportCoverage(eng string) (Coverage, error) {
	c, err := s.Coverage(eng)
	if err != nil {
		return Coverage{}, err
	}
	now := map[string]string{}
	for i, r := range c.Tests {
		var ids []string
		for _, id := range r.Findings {
			to, seen := now[id]
			if !seen {
				to = s.IDNamed(eng, id)
				if ref, err := s.Finding(eng, to); err == nil && ref.F.Meta.ID == to {
					into, ok, err := s.mergedInto(ref)
					if err != nil {
						return Coverage{}, err
					}
					if ok {
						to = into.F.Meta.ID
					}
				}
				now[id] = to
			}
			if !slices.Contains(ids, to) {
				ids = append(ids, to)
			}
		}
		c.Tests[i].Findings = ids
	}
	return c, nil
}

// UpdateCoverage replaces the rows of one chapter of the guide, with one commit
// as u, who is on eng's team or sees every engagement. A non-empty base must be
// CoverageHash of that chapter, else ErrConflict: another chapter may have
// changed. The file's list is written anew (finding.SpliceKey) and names the
// release YARS ships; a file with no rows left loses both keys. Rows that are
// there already are no commit, and a file that does not load is not written
// over.
func (s *Store) UpdateCoverage(eng, chapter string, rows []CoverageRow, base string, u config.User) error {
	rows, err := CleanCoverage(chapter, rows)
	if err != nil {
		return err
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	if ok, err := s.Sees(u, eng); err != nil || !ok {
		return cmpErr(err, ErrNotFound)
	}
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.writable(eng); err != nil { // under the lock, as Archive
		return err
	}
	rel := coveragePath(eng)
	prev, err := s.readFile(rel)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	cur, err := ParseCoverage(prev)
	if err != nil {
		return err
	}
	now := cur.Chapter(chapter)
	if base != "" && CoverageHash(now) != base {
		return ErrConflict
	}
	if slices.EqualFunc(rows, now, CoverageRow.Equal) {
		return nil
	}
	known := map[string]CoverageRow{}
	for _, r := range cur.Tests {
		if !inChapter(r.Test, chapter) {
			known[r.Test] = r
		}
	}
	for _, r := range rows {
		known[r.Test] = r
	}
	want := Coverage{Tests: inGuideOrder(known), others: cur.others}
	var release, tests any // nothing left: no keys
	if all := slices.Concat(want.Tests, want.others); len(all) > 0 {
		want.WSTG = wstg.Version
		release, tests = want.WSTG, all
	}
	next := string(prev)
	if cur.WSTG != want.WSTG {
		if next, err = finding.SpliceKey(next, "wstg", release); err != nil {
			return errCoverageUnspliced
		}
	}
	if next, err = finding.SpliceKey(next, "tests", tests); err != nil {
		return errCoverageUnspliced
	}
	// the file must read back as what was meant
	got, err := ParseCoverage([]byte(next))
	if err != nil || got.WSTG != want.WSTG || !slices.EqualFunc(got.Tests, want.Tests, CoverageRow.Equal) || !slices.EqualFunc(got.others, want.others, CoverageRow.Equal) {
		return errCoverageUnspliced
	}
	if err := s.root.MkdirAll(path.Dir(rel), 0o700); err != nil {
		return err
	}
	if err := s.writeFile(rel, []byte(next)); err != nil {
		return err
	}
	return s.commit(map[string][]byte{rel: prev}, "report: edit coverage of "+chapter, u.GitAuthor(), "")
}
