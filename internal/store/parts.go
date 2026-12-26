package store

import (
	"errors"
	"fmt"
	"strings"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
)

// A Part is what one editor of a finding writes: its title (TitleEdit),
// Details rows (DetailsEdit), assets (AssetsEdit), CVSS rows (CVSSChange) or
// the severity alone (SeverityEdit), references (ReferencesEdit) or a section
// (SectionEdit), over the values the editor read (its bases).
// Each editor's Save writes its part in a commit of its own; Save all
// writes several in one (EditParts), and a finding that is made with them has
// them in its first (NewFinding).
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

// AsRead reports whether e holds the title its base was taken of (as sent or
// cleaned): its editor was left as it opened.
func (e TitleEdit) AsRead() bool {
	return e.Base != "" && (TitleHash(finding.Meta{Title: e.Title}) == e.Base || TitleHash(finding.Meta{Title: CleanTitle(e.Title)}) == e.Base)
}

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
	// the text it has, in another layout (a file written by hand): nothing to write
	if !ok || SectionText(cur) != SectionText(e.Body) {
		f.SetSection(e.Name, e.Body)
	}
	return "edit " + e.Name, nil
}

func (e SectionEdit) unchecked() Part { e.Base = ""; return e }

// AsRead reports whether e holds read, a text of the section, and its base
// was taken of read: its editor was left as it opened. The layout does not
// count (a text box sends its lines with CRLF).
func (e SectionEdit) AsRead(read string) bool {
	return e.Base != "" && BodyHash(read) == e.Base && SectionText(read) == SectionText(e.Body)
}

// SectionText is a section's text without its layout: LF line ends, no blank
// lines around it.
func SectionText(body string) string {
	return strings.Trim(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
}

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

func (e AssetsEdit) apply(s *Store, f *finding.Finding) (string, error) {
	clean, err := CleanAssets(e.Rows)
	if err != nil {
		return "", err
	}
	// without a database nothing says which findings are copies
	if _, had := withoutResults(clean); had && s.db != nil && f.Meta.Retest == nil {
		return "", fmt.Errorf("%w: %s is not a retest finding", ErrInvalidValue, f.Meta.ID)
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

// AsRead reports whether e holds the rows its base was taken of (as sent or
// cleaned: the editor shows one empty row for none): its editor was left as
// it opened.
func (e AssetsEdit) AsRead() bool {
	if e.Base == "" {
		return false
	}
	if AssetsHash(finding.Meta{Assets: e.Rows}) == e.Base {
		return true
	}
	clean, err := CleanAssets(e.Rows)
	return err == nil && AssetsHash(finding.Meta{Assets: clean}) == e.Base
}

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

// check refuses the CVSS editor's vector and severity before the finding is
// read (changeVector); apply writes its rows (applyCVSS).
func (ch CVSSChange) check(s *Store) error {
	_, err := s.changeVector(ch)
	return err
}

func (ch CVSSChange) apply(s *Store, f *finding.Finding) (string, error) {
	v, err := s.changeVector(ch)
	if err != nil {
		return "", err
	}
	msg, _, err := applyCVSS(s.Config(), f, ch, v)
	return msg, err
}

func (ch CVSSChange) unchecked() Part { ch.Bases, ch.Table = nil, ""; return ch }

// SeverityEdit is the severity alone, for a caller who does not know whether
// the finding has a vector: with one it goes over the rating, for the Reason
// (CVSSChange), and without one it takes no reason.
type SeverityEdit struct{ Severity, Reason string }

func (e SeverityEdit) change() CVSSChange {
	return CVSSChange{Severity: &e.Severity, SeverityReason: e.Reason}
}

func (e SeverityEdit) check(s *Store) error { return e.change().check(s) }

func (e SeverityEdit) apply(s *Store, f *finding.Finding) (string, error) {
	if _, err := cvss.Parse(f.Meta.CVSS); err == nil {
		return e.change().apply(s, f)
	}
	if CleanSeverityReason(e.Reason) != "" {
		return "", fmt.Errorf("%w: a reason needs a CVSS vector", ErrInvalidValue)
	}
	return plainSeverity(f, e.Severity)
}

func (e SeverityEdit) unchecked() Part { return e }

// Refused is a part refused before it reached the store, by its editor's
// form (Err: a conflict, an invalid value). It holds its place in
// EditParts: nothing is written, and the other parts are still checked.
type Refused struct{ Err error }

func (p Refused) check(*Store) error { return p.Err }

func (p Refused) apply(*Store, *finding.Finding) (string, error) { return "", p.Err }

func (p Refused) unchecked() Part { return p }

// PartErrors are the parts EditParts refused, by their place in its list:
// each an ErrConflict or an invalid value. Nothing was written.
type PartErrors map[int]error

func (e PartErrors) Error() string {
	var out []string
	for _, err := range e.Unwrap() {
		out = append(out, err.Error())
	}
	return strings.Join(out, "; ")
}

// Unwrap is every refusal, in the parts' order: errors.Is finds a conflict
// among them.
func (e PartErrors) Unwrap() []error {
	var out []error
	for i := 0; len(out) < len(e); i++ {
		if err, ok := e[i]; ok {
			out = append(out, err)
		}
	}
	return out
}

// refusal: a part's value is refused (a conflict, an invalid value), not
// the write.
func refusal(err error) bool {
	return errors.Is(err, ErrConflict) || errors.Is(err, ErrInvalidValue) || errors.Is(err, ErrInvalidBody)
}

// EditParts writes parts (the open editors of Save all) into the finding in
// one commit, each checked as its own Save checks it: either every part that
// changes something is written, or, once any is refused, nothing is. A part
// whose value is the one stored writes nothing, also over a base that no
// longer holds. The refusals come back together (PartErrors); the commit
// message is the changed parts' own, in their order.
func (s *Store) EditParts(engID, dir string, parts []Part, a Actor) error {
	refused := PartErrors{}
	for i, p := range parts {
		if err := p.check(s); refusal(err) {
			refused[i] = err
		} else if err != nil {
			return err
		}
	}
	return s.mutateContent(engID, dir, a, func(f *finding.Finding) (string, error) {
		var msgs []string
		for i, p := range parts {
			if refused[i] != nil || unchangedBy(s, f, p) {
				continue
			}
			before := f.Bytes()
			msg, err := p.apply(s, f)
			switch {
			case refusal(err):
				refused[i] = err
			case err != nil:
				return "", err
			case string(f.Bytes()) != string(before):
				msgs = append(msgs, msg)
			}
		}
		if len(refused) > 0 {
			return "", refused
		}
		return strings.Join(msgs, ", "), nil
	})
}

// unchangedBy reports whether p, written over any value, leaves f's file as
// it is: its value is the one stored. A section the file lacks is stored
// empty (the page shows it as "—"), so an empty text is its value too, though
// writing it would add the heading.
func unchangedBy(s *Store, f *finding.Finding, p Part) bool {
	if e, ok := p.(SectionEdit); ok {
		if _, has := f.Section(e.Name); !has && SectionText(e.Body) == "" {
			return true
		}
	}
	g, err := finding.Parse(f.Bytes())
	if err != nil {
		return false
	}
	g.Meta.Retest = f.Meta.Retest // not in the file: only a copy's assets take results
	was := g.Bytes()
	if _, err := p.unchecked().apply(s, g); err != nil {
		return false
	}
	return string(g.Bytes()) == string(was)
}
