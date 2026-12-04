package store

import (
	"fmt"
	"strings"

	"github.com/abno525/yars/internal/finding"
)

// A Part is what one editor of a finding writes: its title (TitleEdit),
// Details rows (DetailsEdit), assets (AssetsEdit), CVSS rows (CVSSChange)
// or a section (SectionEdit), over the values the editor read (its bases).
// Each editor's Save writes its part in a commit of its own.
type Part interface {
	// check refuses an invalid value before the finding is read.
	check(s *Store) error
	// apply writes the part into f, refused with ErrConflict when a value it
	// writes changed since it was read, and returns the commit message.
	apply(s *Store, f *finding.Finding) (string, error)
	// unchecked is the part without its bases: written over any value.
	unchecked() Part
}

// editPart writes p in a commit of its own.
func (s *Store) editPart(engID, dir string, p Part, a Actor) error {
	if err := p.check(s); err != nil {
		return err
	}
	return s.mutateContent(engID, dir, a, func(f *finding.Finding) (string, error) {
		return p.apply(s, f)
	})
}

// TitleEdit is a finding's title written over the one read with Base
// (TitleHash; "" is not checked).
type TitleEdit struct{ Title, Base string }

func (e TitleEdit) check(*Store) error { return ValidTitle(CleanTitle(e.Title)) }

func (e TitleEdit) apply(_ *Store, f *finding.Finding) (string, error) {
	if e.Base != "" && TitleHash(f.Meta) != e.Base {
		return "", ErrConflict
	}
	return "edit title", f.SetMeta("title", CleanTitle(e.Title))
}

func (e TitleEdit) unchecked() Part { e.Base = ""; return e }

// SectionEdit is a section's body written over the one read with Base
// (BodyHash; "" is not checked).
type SectionEdit struct{ Name, Body, Base string }

func (e SectionEdit) check(*Store) error {
	if e.Name == "" || e.Name != strings.TrimSpace(e.Name) || strings.ContainsAny(e.Name, "\r\n") || strings.HasPrefix(e.Name, "#") {
		return fmt.Errorf("%w: invalid section name %q", ErrInvalidBody, e.Name)
	}
	if err := finding.ValidateBody(e.Body); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidBody, err)
	}
	return nil
}

func (e SectionEdit) apply(_ *Store, f *finding.Finding) (string, error) {
	cur, ok := f.Section(e.Name)
	if e.Base != "" && BodyHash(cur) != e.Base {
		return "", ErrConflict
	}
	// the text it has, in another layout (a pushed file): nothing to write
	norm := func(t string) string { return strings.Trim(strings.ReplaceAll(t, "\r\n", "\n"), "\n") }
	if !ok || norm(cur) != norm(e.Body) {
		f.SetSection(e.Name, e.Body)
	}
	return "edit " + e.Name, nil
}

func (e SectionEdit) unchecked() Part { e.Base = ""; return e }

// AssetsEdit is a finding's asset list written over the one read with Base
// (AssetsHash; "" is not checked). The rows are cleaned (CleanAssets).
type AssetsEdit struct {
	Rows []finding.Asset
	Base string
}

func (e AssetsEdit) check(*Store) error {
	_, err := CleanAssets(e.Rows)
	return err
}

func (e AssetsEdit) apply(_ *Store, f *finding.Finding) (string, error) {
	clean, err := CleanAssets(e.Rows)
	if err != nil {
		return "", err
	}
	if e.Base != "" && AssetsHash(f.Meta) != e.Base {
		return "", ErrConflict
	}
	var v any
	if len(clean) > 0 {
		v = clean
	}
	return "edit assets", f.SetMeta("assets", v)
}

func (e AssetsEdit) unchecked() Part { e.Base = ""; return e }

// DetailsEdit is a write of Details rows (other rows kept): each row
// against its base in Bases (RowHash of the value read), or without Bases
// against Table (DetailsHash, or for a single row that row's RowHash);
// detailsStale says which conflict.
type DetailsEdit struct {
	Values, Bases map[string]string
	Table         string
}

func (e DetailsEdit) check(*Store) error { return nil }

func (e DetailsEdit) apply(s *Store, f *finding.Finding) (string, error) {
	if err := detailsStale(f.Meta, e.Values, e.Bases, e.Table); err != nil {
		return "", err
	}
	return s.writeDetails(f, e.Values)
}

func (e DetailsEdit) unchecked() Part { e.Bases, e.Table = nil, ""; return e }

// check refuses the CVSS editor's vector before the finding is read
// (changeVector); apply writes its rows (applyCVSS).
func (ch CVSSChange) check(s *Store) error {
	_, err := s.changeVector(ch)
	return err
}

func (ch CVSSChange) apply(s *Store, f *finding.Finding) (string, error) {
	v, err := s.changeVector(ch)
	if err != nil {
		return "", err
	}
	msg, _, err := applyCVSS(f, ch, v)
	return msg, err
}

func (ch CVSSChange) unchecked() Part { ch.Bases, ch.Table = nil, ""; return ch }
