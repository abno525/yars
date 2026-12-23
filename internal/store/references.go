package store

import (
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/refs"
)

// MaxReferences is the most IDs one finding or template may have.
const MaxReferences = 50

// CleanReferences gives the IDs of rows in their stored spelling: empty rows
// and a second row of the same ID are left out, the order stays.
func CleanReferences(rows []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for i, row := range rows {
		if strings.TrimSpace(row) == "" {
			continue
		}
		id, err := refs.Parse(row)
		if err != nil {
			return nil, fmt.Errorf("%w: reference %d: %w", ErrInvalidValue, i+1, err)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) > MaxReferences {
		return nil, fmt.Errorf("%w: at most %d references", ErrInvalidValue, MaxReferences)
	}
	return out, nil
}

// ReferencesProblems is what keeps r from being stored as it is: a push must
// carry what the website would write (CleanReferences).
func ReferencesProblems(r finding.References) []string {
	if !r.IsList() {
		return []string{"references must be a list of IDs, one per line"}
	}
	items := r.Items()
	if len(items) > MaxReferences {
		return []string{fmt.Sprintf("references: at most %d IDs", MaxReferences)}
	}
	var ps []string
	seen := map[string]bool{}
	for i, item := range items {
		id, err := refs.Parse(item)
		why := ""
		switch {
		case err != nil:
			why = err.Error()
		case seen[id]:
			why = id + " is listed twice"
		case id != item:
			why = "write " + id
		}
		seen[id] = true
		if why != "" {
			ps = append(ps, fmt.Sprintf("references: item %d: %s", i+1, why))
		}
	}
	return ps
}

// ReferencesHash is the base value of the reference list of m. The line breaks
// a hand-written text can have do not count: the editor's fields lose them.
func ReferencesHash(m finding.Meta) string {
	return BodyHash(noBreaks.Replace(strings.Join(m.References.Items(), "\x01")))
}

var noBreaks = strings.NewReplacer("\r", "", "\n", "")

// ReferencesEdit is a finding's reference list written over the one read with
// Base (ReferencesHash; "" is not checked). The rows are cleaned
// (CleanReferences).
type ReferencesEdit struct {
	Rows []string
	Base string
}

func (e ReferencesEdit) check(*Store) error {
	_, err := CleanReferences(e.Rows)
	return err
}

func (e ReferencesEdit) apply(_ *Store, f *finding.Finding) (string, error) {
	const msg = "edit classification"
	clean, err := CleanReferences(e.Rows)
	if err != nil {
		return "", err
	}
	if e.Base != "" && ReferencesHash(f.Meta) != e.Base {
		return "", ErrConflict
	}
	// the list it has, in another layout (a pushed file): nothing to write
	if r := f.Meta.References; holdsIDs(r) && slices.Equal(r.Items(), clean) {
		return msg, nil
	}
	var v any
	if len(clean) > 0 {
		v = clean
	}
	return msg, f.SetMeta("references", v)
}

// holdsIDs reports whether r is a list, or nothing: not a text of the team's
// own under the same name.
func holdsIDs(r finding.References) bool { return r.IsList() || r.IsZero() }

func (e ReferencesEdit) unchecked() Part { e.Base = ""; return e }

// AsRead reports whether e holds the rows its base was taken of (as sent or
// cleaned: the editor shows one empty row for none): its editor was left as
// it opened.
func (e ReferencesEdit) AsRead() bool {
	if e.Base == "" {
		return false
	}
	if ReferencesHash(finding.Meta{References: finding.NewReferences(e.Rows...)}) == e.Base {
		return true
	}
	clean, err := CleanReferences(e.Rows)
	return err == nil && ReferencesHash(finding.Meta{References: finding.NewReferences(clean...)}) == e.Base
}

// UpdateReferences replaces the reference list of a finding; base as
// ReferencesEdit's.
func (s *Store) UpdateReferences(engID, dir string, rows []string, base string, a Actor) error {
	return s.editPart(engID, dir, ReferencesEdit{Rows: rows, Base: base}, a)
}

// UpdateTemplateReferences writes e into template slug, with one commit as a.
func (s *Store) UpdateTemplateReferences(slug string, e ReferencesEdit, a gitrepo.Author) error {
	if err := e.check(s); err != nil {
		return err
	}
	return s.SaveTemplate(slug, a, func(cur *finding.Finding) (*finding.Finding, error) {
		if cur == nil {
			return nil, ErrNotFound
		}
		_, err := e.apply(s, cur)
		return cur, err
	})
}

// mergeReferences adds the IDs of from that f lacks after its own. A merge
// drops none, so there can be more than MaxReferences then. A text of f's own
// that is no list stays.
func mergeReferences(f *finding.Finding, from finding.Meta) error {
	r := f.Meta.References
	if !holdsIDs(r) {
		return nil
	}
	items, had := r.Items(), map[string]bool{}
	for _, item := range items {
		if id, err := refs.Parse(item); err == nil {
			had[id] = true
		}
	}
	add, _ := ReferencesOf(from)
	n := len(items)
	for _, x := range add {
		if !had[x.ID] {
			items = append(items, x.ID)
		}
	}
	if len(items) == n {
		return nil
	}
	return f.SetMeta("references", items)
}

// ReferencesOf are the IDs of m, each once, with their names and pages, and
// the texts that are none (a file from before 1.1, a clone's edit).
func ReferencesOf(m finding.Meta) (known []refs.Ref, other []string) {
	return refs.Split(m.References.Items())
}
