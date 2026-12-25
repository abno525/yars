package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/workflow"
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
// body, else ErrConflict.
func (s *Store) UpdateReportSection(eng, name, body, base string, a gitrepo.Author) error {
	if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\r\n") {
		return fmt.Errorf("%w: invalid section name %q", ErrInvalidBody, name)
	}
	if err := finding.ValidateBody(body); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidBody, err)
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.writable(eng); err != nil { // under the lock, as Archive
		return err
	}
	rel := reportPath(eng, name)
	prev, err := s.readFile(rel)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if base != "" && BodyHash(string(prev)) != base {
		return ErrConflict
	}
	next := ReportText(body)
	if string(prev) == next {
		return nil
	}
	if err := s.root.MkdirAll(path.Dir(rel), 0o700); err != nil {
		return err
	}
	if err := s.writeFile(rel, []byte(next)); err != nil {
		return err
	}
	return s.commit(map[string][]byte{rel: prev}, "report: edit "+name, a, "")
}

// RenameReportSections moves report-level text to the new names of renamed
// sections (old → new) in every engagement, archived ones included, so the
// Report tab and exports keep showing it. Text already under a new name is
// never overwritten. One commit per section moved.
func (s *Store) RenameReportSections(renames map[string]string, a gitrepo.Author) error {
	olds := make([]string, 0, len(renames))
	for o := range renames {
		olds = append(olds, o)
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
			n := renames[o]
			from, to := reportPath(id, o), reportPath(id, n)
			if from == to {
				continue
			}
			b, err := s.readFile(from)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err == nil {
				if _, serr := s.root.Lstat(to); serr == nil {
					continue // the new name has text of its own
				}
				if err = s.writeFile(to, b); err == nil {
					if err = s.root.Remove(from); err == nil {
						err = s.commit(map[string][]byte{from: b, to: nil}, "report: rename "+o+" to "+n, a, "")
					} else {
						s.root.Remove(to)
					}
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("engagement %s: %w", id, err))
			}
		}
		l.Unlock()
	}
	return errors.Join(errs...)
}

var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func validDate(d string) bool {
	if d == "" {
		return true
	}
	_, err := time.Parse("2006-01-02", d)
	return dateRe.MatchString(d) && err == nil
}

// errUnspliced refuses a change of an engagement.yaml that finding.SpliceKey
// cannot rewrite.
var errUnspliced = fmt.Errorf("%w: engagement.yaml is not written one key per line, each at the first column; change it with git", ErrInvalidValue)

// UpdateEngagement saves an engagement's name, client, dates, brand, overall
// risk and testers (directors) in its engagement.yaml, with one commit. Id,
// type and source stay. Only the lines of a value that changed are rewritten
// (finding.SpliceKey): the file keeps its comments, its other keys and its
// order. An emptied date, brand, risk or testers takes its key away, so a
// caller starts from the engagement as it is. A file the splice cannot rewrite
// is refused.
func (s *Store) UpdateEngagement(e Engagement, u config.User) error {
	if !workflow.AtLeast(s.In(u, e.ID), "director") {
		return &workflow.Denied{Reason: "only a director or a lead can change the engagement"}
	}
	e.Name, e.Client = strings.TrimSpace(e.Name), strings.TrimSpace(e.Client)
	if _, err := s.Engagement(e.ID); err != nil {
		return err
	}
	l := s.engLock(e.ID)
	l.Lock()
	defer l.Unlock()
	if err := s.writable(e.ID); err != nil { // under the lock, as Archive
		return err
	}
	// the file as it is now, read under the lock: what is compared, spliced
	// and put back
	rel := path.Join(engDir(e.ID), "engagement.yaml")
	prev, err := s.readFile(rel)
	if err != nil {
		return err
	}
	cur, err := ParseEngagement(prev)
	if err != nil {
		return fmt.Errorf("engagement %s: %w", e.ID, err)
	}
	e.Type, e.Source = cur.Type, cur.Source // fixed at creation
	e.AI = cur.AI                           // its own switch (SetEngagementAI)
	if e.Testers != cur.Testers {           // one that was pushed stays as it is
		e.Testers = NameLine(CleanTitle(string(e.Testers)))
	}
	if err := CheckEngagement(&cur, e); err != nil {
		return err
	}
	if p := RiskProblem(s.Config(), &cur, e); p != "" {
		return fmt.Errorf("%w: %s", ErrInvalidValue, p)
	}
	next := string(prev)
	for _, kv := range []struct {
		key, was, now string
		always        bool // written also when empty
	}{{"name", cur.Name, e.Name, true}, {"client", cur.Client, e.Client, true}, {"start", cur.Start, e.Start, false}, {"end", cur.End, e.End, false}, {"brand", cur.Brand, e.Brand, false}, {"risk", string(cur.Risk), string(e.Risk), false}, {"testers", string(cur.Testers), string(e.Testers), false}} {
		if kv.was == kv.now {
			continue
		}
		var v any = kv.now
		if kv.now == "" && !kv.always {
			v = nil
		}
		if next, err = finding.SpliceKey(next, kv.key, v); err != nil {
			return errUnspliced
		}
	}
	if next == string(prev) {
		return nil
	}
	// the file must read back as the values saved
	got, err := ParseEngagement([]byte(next))
	if want := (Engagement{Name: e.Name, Client: e.Client, Type: e.Type, Source: e.Source, Start: e.Start, End: e.End, AI: e.AI, Brand: e.Brand, Risk: e.Risk, Testers: e.Testers}); err != nil || got != want {
		return errUnspliced
	}
	if err := s.writeFile(rel, []byte(next)); err != nil {
		return err
	}
	return s.commit(map[string][]byte{rel: prev}, "engagement "+e.ID+": settings", u.GitAuthor(), "")
}

// SetEngagementAI turns AI on or off for engagement id (directors): the ai
// key of its engagement.yaml, with one commit and one audit row. Off, no AI
// rule and no Fix with AI runs on its findings, and none of their text goes
// to the provider. Only the key's line is rewritten (finding.SpliceKey): on
// takes the key away. A switch that is there already is no commit.
func (s *Store) SetEngagementAI(id string, on bool, u config.User) error {
	if !workflow.AtLeast(s.In(u, id), "director") {
		return &workflow.Denied{Reason: "only a director or a lead can change the engagement"}
	}
	if _, err := s.Engagement(id); err != nil {
		return err
	}
	l := s.engLock(id)
	l.Lock()
	defer l.Unlock()
	if err := s.writable(id); err != nil {
		return err
	}
	rel := path.Join(engDir(id), "engagement.yaml")
	prev, err := s.readFile(rel)
	if err != nil {
		return err
	}
	cur, err := ParseEngagement(prev)
	if err != nil {
		return fmt.Errorf("engagement %s: %w", id, err)
	}
	if cur.AIOff() == !on && (cur.AI == "" || cur.AI == "on" || cur.AI == "off") {
		return nil
	}
	var v any // on: no key
	word := "on"
	if !on {
		v, word = "off", "off"
	}
	next, err := finding.SpliceKey(string(prev), "ai", v)
	if err != nil {
		return errUnspliced
	}
	// the file must read back as the switch set, with every other value kept
	want := cur
	want.AI = ""
	if !on {
		want.AI = "off"
	}
	if got, err := ParseEngagement([]byte(next)); err != nil || got != want {
		return errUnspliced
	}
	if err := s.writeFile(rel, []byte(next)); err != nil {
		return err
	}
	if err := s.commit(map[string][]byte{rel: prev}, "engagement "+id+": AI "+word, u.GitAuthor(), ""); err != nil {
		return err
	}
	if s.db == nil {
		return nil
	}
	return s.db.Audit(u.Username, "eng.ai", id, word)
}
