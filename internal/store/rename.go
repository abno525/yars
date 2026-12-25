package store

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
)

// PlaceError is where a pass over every engagement stops (a rename, a search
// for a name's uses, Compare): engagement Eng, and there finding Fid when it is
// one. Not everybody who starts one may see that engagement.
type PlaceError struct {
	Eng, Fid string
	Err      error
}

func (e *PlaceError) Error() string {
	at := "engagements/" + e.Eng
	if e.Fid != "" {
		at += " " + e.Fid
	}
	return at + ": " + e.Err.Error()
}

func (e *PlaceError) Unwrap() error { return e.Err }

// RenameNames renames sections, details rows and severities (list:
// "section", "details row", "severity"; old → new) inside every finding of
// every engagement (archived ones too) and inside every template. A finding
// is one commit "F-001: rename section Impact to Business impact", made
// without a finding.updated event. Approvals, sign-offs and the latest check
// run move to the renamed content; chat comments on a renamed section follow
// it. A renamed severity is renamed as an engagement's overall risk too. It
// returns the findings it changed ("eng/F-001") and, on a failure, the error
// with what was done so far.
func (s *Store) RenameNames(list string, renames map[string]string, a gitrepo.Author) (changed []string, err error) {
	olds := renamedOlds(renames)
	if len(olds) == 0 {
		return nil, nil
	}
	var pairs []string
	for _, o := range olds {
		pairs = append(pairs, o+" to "+renames[o])
	}
	msg := "rename " + list + " " + strings.Join(pairs, ", ")
	apply, err := renamer(list, olds, renames, s.Config().DetailsRows)
	if err != nil {
		return nil, err
	}
	ids, err := s.EngagementIDs()
	if err != nil {
		return nil, err
	}
	sort.Strings(ids)
	_, place := resultPlace[list]
	// the database has places of both lists, and none of a severity
	var sections, details map[string]string
	switch list {
	case "section":
		sections = renames
	case "details row":
		details = renames
	}
	for _, id := range ids {
		if _, err := s.Engagement(id); err != nil {
			continue // not an engagement repository (as RenameReportSections)
		}
		refs, err := s.ListFindings(id)
		if err != nil {
			return changed, &PlaceError{id, "", err}
		}
		for _, r := range refs {
			fid := r.F.Meta.ID
			then := func(ref FindingRef, oldHash, newHash string) error {
				if s.db == nil {
					return nil
				}
				return s.db.TxFor(id, func(tx *db.Tx) error {
					// the journal row goes with the write it stood for
					if err := tx.DropIntent(id, fid); err != nil {
						return err
					}
					return renamedTx(tx, id, fid, oldHash, newHash, sections, details)
				})
			}
			// journaled before the commit: a stop before then leaves the
			// renamed text without its approval, sign-offs and threads
			intent := func() *db.Intent {
				return &db.Intent{Kind: db.IntentRename, Sections: sections, Details: details}
			}
			ev, err := s.mutate(findingEdit{eng: id, dir: r.Dir, by: a, archived: true, intent: intent, then: then}, func(f *finding.Finding) (string, error) {
				return msg, apply(f)
			})
			if ev.Kind != "" {
				changed = append(changed, id+"/"+fid)
			}
			if err != nil {
				return changed, &PlaceError{id, fid, err}
			}
			// a finding without the renamed heading or row is not written,
			// and it is the one whose "empty" result was stored under the
			// old name: that moves all the same. No commit goes before it,
			// so there is nothing to journal.
			if ev.Kind == "" && place && s.db != nil {
				unlock := s.LockEngagement(id)
				err := s.db.TxFor(id, func(tx *db.Tx) error { return renamePlaces(tx, id, fid, list, renames) })
				unlock()
				if err != nil {
					return changed, &PlaceError{id, fid, err}
				}
			}
		}
		if list == "severity" {
			if err := s.renameRisk(id, renames, msg, a); err != nil {
				return changed, &PlaceError{id, "", err}
			}
		}
	}
	if err := s.renameInTemplates(msg, apply, a); err != nil {
		return changed, fmt.Errorf("templates: %w", err)
	}
	return changed, nil
}

// renamedTx is the database write that follows a finding's rename, which the
// start after a stop makes too (replay): every statement moves only what is
// still bound to the old text, or still under an old name of sections or
// details.
func renamedTx(tx *db.Tx, eng, fid, oldHash, newHash string, sections, details map[string]string) error {
	if err := tx.MoveHash(eng, fid, oldHash, newHash); err != nil {
		return err
	}
	if err := renamePlaces(tx, eng, fid, "section", sections); err != nil {
		return err
	}
	if err := renamePlaces(tx, eng, fid, "details row", details); err != nil {
		return err
	}
	return renameChats(tx, eng, fid, sections)
}

// resultPlace is how a check result names a place of each list RenameNames
// renames ("section:Impact", "details:Location"); a severity is no place.
var resultPlace = map[string]string{"section": "section:", "details row": "details:"}

// renamePlaces moves what the check runs of a finding stored under the old
// names of list, and the dismissals: a row dismissed before stays dismissed.
func renamePlaces(tx *db.Tx, eng, fid, list string, renames map[string]string) error {
	prefix, ok := resultPlace[list]
	if !ok {
		return nil
	}
	for _, o := range renamedOlds(renames) {
		if err := tx.RetargetResults(eng, fid, prefix+o, prefix+renames[o]); err != nil {
			return err
		}
	}
	return nil
}

// renameChats moves a finding's chat threads on the renamed sections.
func renameChats(tx *db.Tx, eng, fid string, renames map[string]string) error {
	for _, o := range renamedOlds(renames) {
		if err := tx.RenameChatSection(eng, fid, o, renames[o]); err != nil {
			return err
		}
	}
	return nil
}

// renamedOlds are the names renames changes, sorted.
func renamedOlds(renames map[string]string) []string {
	var olds []string
	for o, n := range renames {
		if o != n {
			olds = append(olds, o)
		}
	}
	sort.Strings(olds)
	return olds
}

// RenameConflict is RenameNames tried on copies: the first finding (archived
// engagements too), engagement.yaml or template it would stop at, nil when it
// would go through. Nothing is written, so a structure save can be refused
// before the configuration changes.
func (s *Store) RenameConflict(list string, renames map[string]string) error {
	olds := renamedOlds(renames)
	if len(olds) == 0 {
		return nil
	}
	apply, err := renamer(list, olds, renames, s.Config().DetailsRows)
	if err != nil {
		return err
	}
	try := func(f *finding.Finding) error {
		if f == nil {
			return nil
		}
		cp, err := finding.Parse(f.Bytes())
		if err != nil {
			return nil // unreadable: RenameNames leaves it as it is too
		}
		return apply(cp)
	}
	ids, err := s.EngagementIDs()
	if err != nil {
		return err
	}
	sort.Strings(ids)
	for _, id := range ids {
		if _, err := s.Engagement(id); err != nil {
			continue // not an engagement repository (as RenameNames)
		}
		refs, err := s.ListFindings(id)
		if err != nil {
			return &PlaceError{id, "", err}
		}
		for _, r := range refs {
			if err := try(r.F); err != nil {
				return &PlaceError{id, r.F.Meta.ID, err}
			}
		}
		if list == "severity" {
			b, err := s.readFile(path.Join(engDir(id), "engagement.yaml"))
			if err == nil {
				_, err = riskRenamed(b, renames)
			}
			if err != nil {
				return &PlaceError{id, "", err}
			}
		}
	}
	tpls, err := s.Templates()
	if err != nil {
		return fmt.Errorf("templates: %w", err)
	}
	for _, t := range tpls {
		if err := try(t.F); err != nil {
			return fmt.Errorf("templates: template %s: %w", t.Slug, err)
		}
	}
	return nil
}

// renamer is the edit RenameNames makes to one finding or template.
func renamer(list string, olds []string, renames map[string]string, detailsOrder []string) (func(*finding.Finding) error, error) {
	switch list {
	case "section":
		return func(f *finding.Finding) error {
			for _, o := range olds {
				n := renames[o]
				if !slices.ContainsFunc(f.Sections, func(x finding.Section) bool { return x.Name == o }) {
					continue
				}
				for _, x := range f.Sections {
					if x.Name == n && strings.TrimSpace(x.Body) != "" {
						return fmt.Errorf("%w: text under both %s and %s", ErrInvalidValue, o, n)
					}
				}
				f.Sections = slices.DeleteFunc(f.Sections, func(x finding.Section) bool { return x.Name == n })
				// every heading of the name (a push may have written one twice)
				for i := range f.Sections {
					if f.Sections[i].Name == o {
						f.Sections[i].Name = n
					}
				}
			}
			return nil
		}, nil
	case "details row":
		return func(f *finding.Finding) error {
			merged := map[string]string{}
			moved := false
			for k, v := range f.Meta.Details {
				merged[k] = v
			}
			for _, o := range olds {
				v, ok := merged[o]
				if !ok {
					continue
				}
				n := renames[o]
				if strings.TrimSpace(merged[n]) != "" && strings.TrimSpace(v) != "" {
					return fmt.Errorf("%w: values under both %s and %s", ErrInvalidValue, o, n)
				}
				delete(merged, o)
				if strings.TrimSpace(merged[n]) == "" {
					merged[n] = v
				}
				moved = true
			}
			if !moved {
				return nil
			}
			return f.SetMeta("details", finding.OrderedMap(detailsOrder, merged))
		}, nil
	case "severity":
		return func(f *finding.Finding) error {
			n, ok := renames[f.Meta.Severity]
			if !ok {
				return nil
			}
			// a CVSS rating is derived from the vector: those names are
			// locked. A severity set over the rating is renamed, and one
			// from before the vector was read
			if rating, over := Override(f.Meta); rating != "" && !over && !Kept(f.Meta) {
				return nil
			}
			return f.SetMeta("severity", n)
		}, nil
	}
	return nil, fmt.Errorf("%w: no list %q to rename in", ErrInvalidValue, list)
}

// renameInTemplates applies a rename to every template, in one commit of
// the main repo ("templates: rename …").
func (s *Store) renameInTemplates(msg string, apply func(*finding.Finding) error, a gitrepo.Author) error {
	tpls, err := s.Templates()
	if err != nil {
		return err
	}
	if len(tpls) == 0 {
		return nil
	}
	return s.EditSettings("templates: "+msg, a, func(read func(string) ([]byte, error)) ([]SettingsFile, error) {
		var out []SettingsFile
		for _, t := range tpls {
			p := templatePath(t.Slug)
			b, err := read(p)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			f, err := finding.Parse(b)
			if err != nil {
				continue // an unreadable template is left as it is
			}
			if err := apply(f); err != nil {
				return nil, fmt.Errorf("template %s: %w", t.Slug, err)
			}
			if after := f.Bytes(); string(after) != string(b) {
				out = append(out, SettingsFile{Path: p, Data: after})
			}
		}
		return out, nil
	}, nil)
}
