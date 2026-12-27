package store

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
)

// TemplateFieldsKey is the front-matter key with the values a finding's
// template was filled with, by the placeholder's name. TemplateFields reads
// it.
const TemplateFieldsKey = "template_fields"

// maxField is the longest value of a placeholder, in characters.
const maxField = 2000

// TemplateFill is what a person gives for a template's placeholders. The
// others come from the title and the engagement.
type TemplateFill struct{ Host, URL string }

// assets is what was typed as the finding's affected assets: one row, or none.
func (t TemplateFill) assets() ([]finding.Asset, error) {
	list, err := CleanAssets([]finding.Asset{{Host: t.Host, URL: t.URL}})
	if err != nil { // of the one row there is, so its number says nothing
		return nil, fmt.Errorf("%w: %s", ErrInvalidValue, strings.TrimPrefix(err.Error(), ErrInvalidValue.Error()+": asset 1: "))
	}
	return list, nil
}

// TemplateFields reads the value of TemplateFieldsKey. A file written by hand
// can have any there: what is no map of the placeholders' names, each with one
// line of text, is none.
func TemplateFields(v any) (map[string]string, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	out := map[string]string{}
	for k, x := range m {
		text, ok := x.(string)
		if !ok || !slices.Contains(finding.Placeholders, k) || strings.ContainsAny(text, "\r\n") || utf8.RuneCountInString(text) > maxField {
			return nil, false
		}
		out[k] = text
	}
	return out, true
}

// fillValues are the values of the placeholders that have one.
func fillValues(title string, e Engagement, assets []finding.Asset) map[string]string {
	// an engagement.yaml can hold a name of several lines
	line := func(s string) string { return CleanTitle(strings.Join(strings.Fields(s), " ")) }
	out := map[string]string{"title": CleanTitle(title), "client": line(e.Client), "engagement": line(e.Name)}
	if len(assets) > 0 {
		out["host"], out["url"] = assets[0].Host, assets[0].URL
	}
	maps.DeleteFunc(out, func(_, v string) bool { return v == "" || utf8.RuneCountInString(v) > maxField })
	return out
}

// OldName is a name of the engagement that a finding's template put in, and the
// places where the text has it.
type OldName struct {
	Field string // client, engagement
	Value string
	In    []string // Title, the sections, the details rows, CVSS (a reason)
}

// OldNames are the names of its engagement that ref's finding would take along
// in its text: those its template was filled with that still stand there.
func OldNames(ref FindingRef) (out []OldName) {
	m := ref.F.Meta
	values, _ := TemplateFields(m.Extra[TemplateFieldsKey])
	for _, field := range engagementFields {
		n := OldName{Field: field, Value: values[field]}
		if n.Value == "" {
			continue
		}
		add := func(place, text string) {
			if strings.Contains(text, n.Value) && !slices.Contains(n.In, place) {
				n.In = append(n.In, place)
			}
		}
		add("Title", m.Title)
		for _, x := range ref.F.Sections {
			add(x.Name, x.Body)
		}
		for _, name := range slices.Sorted(maps.Keys(m.Details)) {
			add(name, m.Details[name])
		}
		for _, text := range m.CVSSReasons {
			add("CVSS", text)
		}
		if len(n.In) > 0 {
			out = append(out, n)
		}
	}
	return out
}

// engagementFields are the placeholders that get a name of the engagement.
var engagementFields = []string{"client", "engagement"}

// takenAsks are the placeholders that the template of the front matter m asks
// for, in the version the finding took. None when that version is not known or
// cannot be read: a move does not fail for it.
func (s *Store) takenAsks(m finding.Meta) []string {
	slug, _ := m.Extra[TemplateKey].(string)
	commit, _ := m.Extra[TemplateCommitKey].(string)
	t, err := s.TemplateAt(slug, commit)
	if err != nil {
		return nil
	}
	return asksFor(t.F)
}

// fieldsIn are the values that a finding with the front matter m keeps in
// engagement e: the names of its old one are changed to those of e, or go when
// e has none. One that its template asks for (asks) and that the old one did
// not have is added. ok is false when nothing changes, as for a text under the
// key that is no list of values.
func fieldsIn(m finding.Meta, asks []string, e Engagement) (values map[string]string, ok bool) {
	kept := m.Extra[TemplateFieldsKey]
	values, reads := TemplateFields(kept)
	if kept != nil && !reads {
		return nil, false
	}
	if values == nil {
		values = map[string]string{}
	}
	names := fillValues("", e, nil)
	for _, field := range engagementFields {
		was, has := values[field]
		switch now := names[field]; {
		case !has && !slices.Contains(asks, field) || was == now:
		case now == "":
			delete(values, field)
			ok = true
		default:
			values[field], ok = now, true
		}
	}
	return values, ok
}

// asksFor are the names of the placeholders that the texts of template f have.
func asksFor(f *finding.Finding) []string {
	var b strings.Builder
	for _, x := range f.Sections {
		b.WriteString(x.Body + "\n")
	}
	for _, m := range []map[string]string{f.Meta.Details, f.Meta.CVSSReasons} {
		for _, v := range m {
			b.WriteString(v + "\n")
		}
	}
	return finding.Unfilled(b.String())
}

// fillTemplate fills the placeholders of f that have a value: in its sections,
// its details rows and the reasons of its CVSS. A section that the values
// would break (a heading, an open code block) stays as it is, and is the
// *SectionError returned.
func fillTemplate(f *finding.Finding, values map[string]string) error {
	var broken error
	for i, x := range f.Sections {
		body := finding.Fill(x.Body, values)
		if body == x.Body {
			continue
		}
		// one that was open or too long before is not the values' doing, but
		// one that was only too long can still be broken by them
		err, was := finding.ValidateBody(body), finding.ValidateBody(x.Body)
		if err != nil && (was == nil || errors.Is(was, finding.ErrTooLong) && !errors.Is(err, finding.ErrTooLong)) {
			if broken == nil {
				broken = &SectionError{x.Name, err}
			}
			continue
		}
		f.Sections[i].Body = body
	}
	filled := func(m map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			out[k] = finding.Fill(v, values)
		}
		return out
	}
	if m := filled(f.Meta.Details); !maps.Equal(m, f.Meta.Details) {
		if err := setRows(f, m); err != nil {
			return err
		}
	}
	if m := filled(f.Meta.CVSSReasons); !maps.Equal(m, f.Meta.CVSSReasons) {
		if err := setReasons(f, m); err != nil {
			return err
		}
	}
	return broken
}

// setRows writes the details rows m into f, in the order its file has them.
func setRows(f *finding.Finding, m map[string]string) error {
	return f.SetMeta("details", finding.OrderedMap(rowOrder(f), m))
}

// setReasons writes the CVSS reasons m into f, in the order of the metrics.
func setReasons(f *finding.Finding, m map[string]string) error {
	var keys []string
	v, _ := cvss.ParsePartial(f.Meta.CVSS)
	for _, mt := range v.Metrics() {
		keys = append(keys, mt.Key)
	}
	return f.SetMeta("cvss_reasons", finding.OrderedMap(keys, m))
}

// unfilled lists the placeholders that f still has, each with its place
// ("{{host}} in Impact"), when f was made from a template: in any other
// finding they are its text. A section or a details row the configuration does
// not know is "a section" or "a details row": the list goes where a file's own
// names do not. The reason of a metric that the vector does not have is left
// out: no page shows it.
func unfilled(f *finding.Finding, cfg config.Config) []string {
	if slug, _ := f.Meta.Extra[TemplateKey].(string); !ValidSlug(slug) {
		return nil
	}
	var out []string
	add := func(place, text string) {
		for _, name := range finding.Unfilled(text) {
			if x := "{{" + name + "}} in " + place; !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
	}
	for _, x := range f.Sections {
		place := "a section"
		if slices.Contains(cfg.Sections, x.Name) {
			place = x.Name
		}
		add(place, x.Body)
	}
	for _, name := range cfg.DetailsRows {
		add(name, f.Meta.Details[name])
	}
	for _, name := range slices.Sorted(maps.Keys(f.Meta.Details)) {
		if !slices.Contains(cfg.DetailsRows, name) {
			add("a details row", f.Meta.Details[name])
		}
	}
	v, _ := cvss.ParsePartial(f.Meta.CVSS)
	for _, mt := range v.Metrics() {
		if v[mt.Key] != "" {
			add("the reason for "+mt.Name, f.Meta.CVSSReasons[mt.Key])
		}
	}
	return out
}

// filledFor are the versions base and next of a template with the values that
// ref's finding was filled with, for a comparison: a section they would break
// stays as it is. Rows or reasons that are filled in one version are written
// anew in both, else each line would differ that has a layout of its own.
func filledFor(ref FindingRef, base, next []byte) ([]byte, []byte) {
	values, _ := TemplateFields(ref.F.Meta.Extra[TemplateFieldsKey])
	if mark := []byte("{{"); len(values) == 0 || !bytes.Contains(base, mark) && !bytes.Contains(next, mark) {
		return base, next
	}
	fs := []*finding.Finding{parsedOrNil(base), parsedOrNil(next)}
	if fs[0] == nil || fs[1] == nil {
		return base, next
	}
	var rows, reasons bool
	for _, f := range fs {
		was := f.Meta
		_ = fillTemplate(f, values)
		rows = rows || !maps.Equal(was.Details, f.Meta.Details)
		reasons = reasons || !maps.Equal(was.CVSSReasons, f.Meta.CVSSReasons)
	}
	for _, f := range fs {
		if rows && len(f.Meta.Details) > 0 {
			_ = setRows(f, f.Meta.Details)
		}
		if reasons && len(f.Meta.CVSSReasons) > 0 {
			_ = setReasons(f, f.Meta.CVSSReasons)
		}
	}
	return fs[0].Bytes(), fs[1].Bytes()
}
