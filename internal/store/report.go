package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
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
	err := s.editEngFile(eng, reportPath(eng, name), "report: edit "+name, who.GitAuthor(), func(prev []byte) ([]byte, error) {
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

// RenameReportSections moves report-level text to the new names of renamed
// sections (old → new) in every engagement, archived ones included, so the
// Report tab and exports keep showing it. No new name was on the list before
// (nameOfAnother), so a file that has one is what an earlier section left: no
// page shows it, and it makes room. git keeps it. One commit per section
// moved. An engagement where it fails does not stop the others: the error has
// a PlaceError for each.
func (s *Store) RenameReportSections(renames map[string]string, a gitrepo.Author) error {
	olds := make([]string, 0, len(renames))
	back := map[string]func() (bool, error){} // git is asked once, and only when it matters
	for o, n := range renames {
		olds = append(olds, o)
		back[o] = sync.OnceValues(func() (bool, error) { return s.cameFor(o, n) })
	}
	sort.Strings(olds)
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
			if err := s.renameReportSection(id, o, renames[o], a, back[o]); err != nil {
				errs = append(errs, &PlaceError{id, "", fmt.Errorf("report sections: %w", err)})
			}
		}
		l.Unlock()
	}
	return errors.Join(errs...)
}

// renameReportSection is RenameReportSections for section o of engagement eng,
// whose lock the caller holds. Where o has no file, the text n has goes too,
// unless this rename takes an earlier one back (back): then it is what that one
// left here when it stopped, and it is shown again.
func (s *Store) renameReportSection(eng, o, n string, a gitrepo.Author, back func() (bool, error)) error {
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
	if err != nil {
		return err
	}
	old, err := read(to)
	if err != nil {
		return err
	}
	msg := "report: rename " + o + " to " + n
	if text == nil {
		if SectionText(string(old)) == "" {
			return nil
		}
		if is, err := back(); err != nil || is {
			return err
		}
		if err := s.root.Remove(to); err != nil {
			return err
		}
		return s.commit(map[string][]byte{to: old}, msg, a, "")
	}
	if err := s.writeFile(to, text); err != nil {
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
	return s.commit(map[string][]byte{from: text, to: old}, msg, a, "")
}

// cameFor reports whether report section name last came onto the list of
// config.yaml in a save that took other off it.
func (s *Store) cameFor(name, other string) (bool, error) {
	es, err := s.repo.LogFile(configFile)
	if err != nil {
		return false, err
	}
	specs := make([]string, len(es)) // newest first
	for i, e := range es {
		specs[i] = e.Hash + ":" + configFile
	}
	files, err := s.repo.Blobs(specs)
	if err != nil {
		return false, err
	}
	has := func(i int, name string) bool {
		var b []byte // before the first commit: the defaults
		if i < len(files) {
			b = files[i]
		}
		c, _ := config.Parse(b) // the names count, also in a file that is refused today
		return slices.ContainsFunc(c.ReportSections, func(x string) bool { return ReportFile(x) == ReportFile(name) })
	}
	for i := range files {
		if has(i, name) && !has(i+1, name) {
			return has(i+1, other) && !has(i, other), nil
		}
	}
	return false, nil
}
