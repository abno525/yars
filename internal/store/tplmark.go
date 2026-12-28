package store

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// takes is what a finding takes from template f, as one comparable text: the
// sections that have text, the severity, the CVSS with its reasons, the
// details rows that have a value and the references, without their order. Not
// the title and the assets, which are each finding's own. Every part stands
// with its length, so two templates never read the same by accident.
func takes(f *finding.Finding) string {
	var b strings.Builder
	put := func(parts ...string) {
		for _, p := range parts {
			b.WriteString(strconv.Itoa(len(p)) + ":" + p)
		}
	}
	text := func(s string) string { return strings.TrimSpace(SectionText(s)) }
	rows := func(kind string, m map[string]string) {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if v := text(m[k]); v != "" {
				put(kind, k, v)
			}
		}
	}
	// a name that is there twice keeps its order
	for _, x := range slices.SortedStableFunc(slices.Values(f.Sections), func(a, b finding.Section) int { return cmp.Compare(a.Name, b.Name) }) {
		if body := text(x.Body); body != "" {
			put("section", x.Name, body)
		}
	}
	m := f.Meta
	// with a vector its rating, as FromTemplate gives it
	put("severity", text(cvss.Derive(m.CVSS, m.Severity)), "cvss", text(m.CVSS))
	rows("reason", m.CVSSReasons)
	rows("details", m.Details)
	for _, id := range slices.Sorted(slices.Values(m.References.Items())) {
		put("reference", id)
	}
	return b.String()
}

// mark fills in what l says of the later versions in vs, newest first: which
// one the finding's team dismissed, and whether the newest has something to
// take that neither the recorded nor the dismissed one has.
func (s *Store) mark(l *TemplateLink, ref FindingRef, vs []TemplateVersion) error {
	if !l.Newer() {
		return nil
	}
	from, seen := versionAt(vs, l.Commit), -1
	if s.db != nil { // a clone knows of no dismissal
		x, err := s.db.TemplateSeen(ref.EngID, ref.F.Meta.ID)
		if err != nil {
			return err
		}
		// one that is no later version is of another template by this name, or of
		// an earlier finding by this ID
		if i := versionAt(vs, x.Commit); i >= 0 && i < from {
			seen = i
			l.SeenN, l.SeenCommit, l.SeenBy, l.SeenAt = vs[i].N, x.Commit, x.By, x.At
		}
	}
	for _, i := range []int{from, seen} {
		if i < 0 {
			continue
		}
		base, next, err := s.versionsApart(ref, l.Slug, vs, i, 0)
		if errors.Is(err, ErrNotFound) {
			if i == seen {
				continue // no file at the dismissed one: it holds nothing back
			}
			return nil // one of the two cannot be read: nothing to compare
		}
		if err != nil {
			return err
		}
		if takes(parsedOrNil(base)) == takes(parsedOrNil(next)) {
			return nil
		}
	}
	l.Updated = true
	return nil
}

// OpenForTemplate reports whether a newer version of its template still
// matters to the finding: a draft or one in verification, and no retest's
// copy. Only there it is marked, and only there it is dismissed.
func OpenForTemplate(m finding.Meta) bool {
	return (m.Status == "draft" || m.Status == "verification") && m.Retest == nil
}

var errDismissTemplate = &workflow.Denied{Reason: "only the author, a director or a lead can dismiss a template version while the finding may be edited"}

// dismissesTemplate reports whether u, with the role it has on the team, may
// dismiss a version of the template of the finding m.
func dismissesTemplate(u config.User, m finding.Meta) bool {
	return (m.IsAuthor(u.Username) || workflow.AtLeast(u, "director")) && workflow.CanEdit(u, m)
}

// DismissTemplate takes the mark of the template's version commit off the
// finding, for everybody, until a later version changes what it takes. It
// writes no commit, so sign-offs stay, and no line in the chat or the audit
// log: it hides a colour. A version dismissed already, or an older one than
// that, changes nothing.
func (s *Store) DismissTemplate(engID, dir, commit string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if err := s.writable(engID); err != nil {
		return err
	}
	ref, err := s.Finding(engID, dir)
	if err != nil {
		return err
	}
	if err := s.onTeam(u, engID); err != nil {
		return err
	}
	m := ref.F.Meta
	if !dismissesTemplate(s.In(u, engID), m) {
		return errDismissTemplate
	}
	if !OpenForTemplate(m) {
		return &workflow.Denied{Reason: "a template version is dismissed on a draft or a finding in verification"}
	}
	l, err := s.TemplateLink(ref)
	if err != nil {
		return err
	}
	if !l.Newer() {
		return ErrNotFound
	}
	vs, err := s.templateVersions(l.Slug)
	if err != nil {
		return err
	}
	from, at := versionAt(vs, l.Commit), versionAt(vs, commit)
	if at < 0 || at >= from { // newest first
		return ErrNotFound
	}
	// as TemplateDiff: a version without a file to read is none to compare with
	if _, _, err := s.versionsApart(ref, l.Slug, vs, from, at); err != nil {
		return err
	}
	written := false
	seq, err := s.db.TxForSeq(engID, func(tx *db.Tx) error {
		written = false
		// asked again: the versions were read since
		if now, err := s.teamTx(tx, u, engID); err != nil {
			return err
		} else if !dismissesTemplate(now, m) {
			return errDismissTemplate
		}
		if err := openIn(tx, engID, m.ID); err != nil {
			return err
		}
		was, err := tx.TemplateSeen(engID, m.ID)
		if err != nil {
			return err
		}
		if i := versionAt(vs, was.Commit); i >= 0 && i <= at {
			return nil
		}
		written = true
		return tx.SetTemplateSeen(engID, m.ID, commit, u.Username)
	})
	if err != nil || !written {
		return err
	}
	s.notify(Change{Eng: engID, Fid: m.ID, Kind: ChangeState, Seq: seq})
	return nil
}
