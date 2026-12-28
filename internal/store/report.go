package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
)

// ReportFile is the file name (without .md) of a report-level section:
// its slug, unless the slug would lose too much to tell names apart (no
// Latin letter or digit, or longer than 40 characters), which adds a hash
// of the name. Names that differ only in punctuation ("Scope", "Scope.")
// still share one; Admin › Structure refuses such pairs.
func ReportFile(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	full := strings.Trim(b.String(), "-")
	switch h := BodyHash(name)[:8]; {
	case full == "":
		return "section-" + h
	case len(full) > 40:
		return strings.Trim(full[:31], "-") + "-" + h
	}
	return full
}

// reportPath is where a report-level section lives in the engagement
// repo: report/<ReportFile>.md, the Markdown body only.
func reportPath(eng, name string) string {
	return path.Join(engDir(eng), "report", ReportFile(name)+".md")
}

// ReportSection reads a report-level section of an engagement ("" when it
// was never written).
func (s *Store) ReportSection(eng, name string) (string, error) {
	if _, err := s.Engagement(eng); err != nil {
		return "", err
	}
	b, err := s.readFile(reportPath(eng, name))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}

// ReportText is body as UpdateReportSection stores it: with LF, no blank
// lines around it and one line break at its end.
func ReportText(body string) string {
	return strings.Trim(strings.ReplaceAll(body, "\r\n", "\n"), "\n") + "\n"
}

// UpdateReportSection replaces a report-level section and commits it in
// the engagement's repo. A non-empty base must be BodyHash of the stored
// body, else ErrConflict. An account has to be on the team (onTeam).
func (s *Store) UpdateReportSection(eng, name, body, base string, who Actor) error {
	_, err := s.UpdateReportSectionBase(eng, name, body, base, who)
	return err
}

// UpdateReportSectionBase is UpdateReportSection returning the new base: of
// the text as it was written, not read again.
func (s *Store) UpdateReportSectionBase(eng, name, body, base string, who Actor) (string, error) {
	if err := s.onTeam(who, eng); err != nil {
		return "", err
	}
	if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\r\n") {
		return "", fmt.Errorf("%w: invalid section name %q", ErrInvalidBody, name)
	}
	if err := finding.ValidateBody(body); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidBody, err)
	}
	next := []byte(ReportText(body))
	err := s.editEngFile(eng, reportPath(eng, name), "report: edit "+name, who, func(prev []byte) ([]byte, error) {
		if base != "" && BodyHash(string(prev)) != base {
			return nil, ErrConflict
		}
		// the text it has, or none for a section nobody wrote yet: nothing to
		// write, as for a finding's section
		if SectionText(string(prev)) == SectionText(body) {
			next = prev
		}
		return next, nil
	})
	return BodyHash(string(next)), err
}

// freeReportNames makes room for the new names of the report sections that ch
// renames, in every engagement and before the list is saved: a rename that stops
// later then leaves a section no text but its own. No new name is on the list
// now (nameOfAnother), so no page shows a text under one, and a save that is
// refused after some are deleted takes nothing off a page. What a section left
// that a save on the page took off the list, with no name that came, is deleted,
// one commit each: git keeps it. One in no commit refuses the rename (PlaceError),
// since git could not. Any other text may be another section's own. It stays for
// the section that is known to have had the name (nameLeft), when that has no
// other text, and refuses the rename of any other. who is asked again under each
// engagement's lock.
func (s *Store) freeReportNames(ch StructureChange, who Actor) error {
	olds := renamedOlds(ch.Renames.Reports)
	if len(olds) == 0 {
		return nil
	}
	if err := s.onBase(ch); err != nil { // as at the save: nothing goes for a stale page
		return err
	}
	ids, err := s.EngagementIDs()
	if err != nil {
		return err
	}
	// git is asked once, and only when there is such a text
	history := sync.OnceValues(func() ([]reportStep, error) { return s.reportSteps(ch.Was.ReportSections) })
	var left []struct{ eng, name string }
	for _, id := range ids {
		if _, err := s.Engagement(id); err != nil {
			continue // not an engagement repository (as RenameReportSections)
		}
		for _, o := range olds {
			n := ch.Renames.Reports[o]
			text, err := s.ReportSection(id, n)
			if err != nil {
				return reportStop(id, err)
			}
			if ReportFile(o) == ReportFile(n) || SectionText(text) == "" {
				continue
			}
			own, err := s.ReportSection(id, o)
			if err != nil {
				return reportStop(id, err)
			}
			steps, err := history()
			if err != nil {
				return err
			}
			switch removed, earlier := nameLeft(steps, ReportFile(o), ReportFile(n)); {
			case removed:
				if in, err := s.inHead(reportPath(id, n)); err != nil {
					return reportStop(id, err)
				} else if !in {
					return reportStop(id, stillHasText(n))
				}
				left = append(left, struct{ eng, name string }{id, n})
			case !earlier || SectionText(own) != "":
				return reportStop(id, stillHasText(n))
			}
		}
	}
	for _, x := range left {
		if err := s.dropReportText(ch, x.eng, x.name, who); err != nil {
			return err
		}
	}
	return nil
}

// onBase refuses ch (ErrConflict) when config.yaml is another than the one it was
// made on.
func (s *Store) onBase(ch StructureChange) error {
	raw, err := s.readFile(configFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if BodyHash(string(raw)) != ch.Base {
		return ErrConflict
	}
	return nil
}

// dropReportText deletes what an earlier report section name left in eng. The
// list is read again once the lock is free: by then name can be a row, and the
// text one that somebody has just written.
func (s *Store) dropReportText(ch StructureChange, eng, name string, who Actor) error {
	defer s.LockEngagement(eng)()
	if err := s.maySetNow(who, configFile); err != nil {
		return err
	}
	if err := s.onBase(ch); err != nil {
		return err
	}
	err := s.editFile(reportPath(eng, name), "report: delete the earlier "+name, who.GitAuthor(), func([]byte) ([]byte, error) { return nil, nil })
	if err != nil {
		return reportStop(eng, err)
	}
	return nil
}

// reportStop is where a rename of report sections stops, and why.
func reportStop(eng string, err error) error {
	return &PlaceError{eng, "", fmt.Errorf("report sections: %w", err)}
}

// stillHasText refuses to rename a report section to name.
func stillHasText(name string) error {
	return fmt.Errorf("%w: %s still has text; add it as a row first", ErrInvalidValue, name)
}

// reportsBefore starts the line of a commit of config.yaml that has the report
// sections as they were before a save, each by its file, and a renamed one with
// its new file: "scope>reach methodology". The lists alone do not tell a rename
// from a removal with an addition.
const reportsBefore = "Report-Sections-Before: "

// reportRecord is that line for ch, "" for a save that leaves the list as it is.
func reportRecord(ch StructureChange) string {
	if slices.Equal(ch.Was.ReportSections, ch.Now.ReportSections) {
		return ""
	}
	var fs []string
	for _, o := range ch.Was.ReportSections {
		f := ReportFile(o)
		if n, ok := ch.Renames.Reports[o]; ok {
			f += ">" + ReportFile(n)
		}
		fs = append(fs, f)
	}
	return reportsBefore + strings.Join(fs, " ")
}

// readReportRecord reads the line of reportRecord back from a commit: the files
// before, and of the renamed ones new → old. Both are nil when it has none.
func readReportRecord(commit string) (was []string, renamed map[string]string) {
	for line := range strings.Lines(commit) {
		rec, ok := strings.CutPrefix(line, reportsBefore)
		if !ok {
			continue
		}
		renamed = map[string]string{}
		for _, f := range strings.Fields(rec) {
			o, n, ok := strings.Cut(f, ">")
			if ok {
				renamed[n] = o
			}
			was = append(was, o)
		}
		return was, renamed
	}
	return nil, nil
}

// reportStep is a change of the list of report sections, each by its file.
// renamed is new → old, nil where only the lists are known.
type reportStep struct {
	was, now []string
	renamed  map[string]string
}

// reportSteps are the changes there have been, newest first: from names, the
// list now, which may be in no commit, back through config.yaml's commits to the
// default list, which held before the first.
func (s *Store) reportSteps(names []string) ([]reportStep, error) {
	es, err := s.repo.LogFile(configFile)
	if err != nil {
		return nil, err
	}
	var specs []string
	for _, e := range es {
		specs = append(specs, e.Hash+":"+configFile, e.Hash) // the file, and the commit with its message
	}
	objs, err := s.repo.Blobs(specs)
	if err != nil {
		return nil, err
	}
	files := func(names []string) (fs []string) {
		for _, x := range names {
			fs = append(fs, ReportFile(x))
		}
		return fs
	}
	now := files(names)
	var steps []reportStep
	back := func(was []string, renamed map[string]string) {
		steps = append(steps, reportStep{was, now, renamed})
		now = was
	}
	for i := 0; i < len(objs); i += 2 {
		// a version that is refused today counts when its names can be read
		c, _ := config.Parse(objs[i])
		if len(c.ReportSections) == 0 {
			continue
		}
		back(files(c.ReportSections), nil)
		// not the list of the commit before, when the file was changed by hand
		// in between
		if was, renamed := readReportRecord(string(objs[i+1])); was != nil {
			back(was, renamed)
		}
	}
	back(files(config.Default().ReportSections), nil)
	return steps, nil
}

// nameLeft is how name was last taken off the list in steps. removed: its row was
// taken off, in a save that says what it renames and in which no name came.
// earlier: section had the name, followed back through the names it had. Where
// only the lists are known, one name that came for one that left is a rename, and
// of more nobody knows; one that left with none that came was removed or gave way
// to a row renamed to a name of the list, so it does not count as removed. A name
// that was on no list is neither.
func nameLeft(steps []reportStep, section, name string) (removed, earlier bool) {
	less := func(a, b []string) []string {
		return slices.DeleteFunc(slices.Clone(a), func(x string) bool { return slices.Contains(b, x) })
	}
	for _, st := range steps {
		came, left := less(st.now, st.was), less(st.was, st.now)
		if slices.Contains(came, section) {
			switch {
			case st.renamed != nil:
				section = st.renamed[section] // "": it was added
			case len(came) == 1 && len(left) == 1:
				section = left[0]
			default:
				section = ""
			}
		}
		if slices.Contains(left, name) {
			return len(came) == 0 && st.renamed != nil, section == name
		}
	}
	return false, false
}

// RenameReportSections moves report-level text to the new names of renamed
// sections (old → new) in every engagement, archived ones included, so the
// Report tab and exports keep showing it. Text under a new name is never
// overwritten: freeReportNames has made room. One commit per section moved. An
// engagement where it fails does not stop the others: the error has a PlaceError
// for each.
func (s *Store) RenameReportSections(renames map[string]string, a gitrepo.Author) error {
	olds := renamedOlds(renames)
	ids, err := s.EngagementIDs()
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if _, err := s.Engagement(id); err != nil {
			continue
		}
		l := s.engLock(id)
		l.Lock()
		for _, o := range olds {
			if err := s.renameReportSection(id, o, renames[o], a); err != nil {
				errs = append(errs, reportStop(id, err))
			}
		}
		l.Unlock()
	}
	return errors.Join(errs...)
}

// renameReportSection is RenameReportSections for section o of engagement eng,
// whose lock the caller holds. An empty o leaves n the text it has.
func (s *Store) renameReportSection(eng, o, n string, a gitrepo.Author) error {
	from, to := reportPath(eng, o), reportPath(eng, n)
	if from == to {
		return nil
	}
	read := func(p string) ([]byte, error) { // nil: there is none
		b, err := s.readFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return b, err
	}
	text, err := read(from)
	if err != nil || text == nil {
		return err
	}
	old, err := read(to)
	if err != nil {
		return err
	}
	next := text
	if SectionText(string(old)) != "" {
		if SectionText(string(text)) != "" {
			return stillHasText(n)
		}
		next = old
	}
	if err := s.writeFile(to, next); err != nil {
		return err
	}
	if err := s.root.Remove(from); err != nil {
		if old == nil {
			s.root.Remove(to)
		} else {
			s.writeFile(to, old)
		}
		return err
	}
	return s.commit(map[string][]byte{from: text, to: old}, "report: rename "+o+" to "+n, a, "")
}
