package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

type detailsRow struct {
	Field, Name, Value string
	BaseField, Base    string // the row's own base (store.RowHash of its stored value)
}

type detailsView struct {
	Rows, Other               []detailsRow
	Base, Error               string
	Locked                    bool
	NoChat, ReadOnly          bool // no Comment (a template), or it is off (an archived engagement)
	ViewURL, EditURL, SaveURL string
	LiveURL                   string // the read panel's live refresh ("" = none: a template)
	OutOfBand                 bool   // sent out of band (Save all's answer)
	Status                    string // the finding's, which the editor's requests name (openedHeader)
}

// routesDetails serves the Details panel of a finding and of a template
// (subject).
func (s *Server) routesDetails(mux *http.ServeMux) {
	for _, at := range []string{"/e/{eng}/f/{fid}", "/templates/{slug}"} {
		mux.HandleFunc("GET "+at+"/details", s.detailsGet)
		mux.HandleFunc("GET "+at+"/details/edit", s.detailsEdit)
		mux.HandleFunc("POST "+at+"/details", s.detailsSave)
	}
}

// rowField is the form field of a details row: keyed by its name, so a
// value lands under the row the editor showed even if the rows changed.
const rowField = "row:"

// baseField is the form field of a row's base: each row is checked on its
// own, and only rows the user changed are written.
const baseField = "base:"

// detailsFor builds the view; typed overrides configured row values (by name).
func (s *Server) detailsFor(x subject, typed map[string]string) detailsView {
	d := x.F.Meta.Details
	base := x.url() + "/details"
	v := detailsView{Base: store.DetailsHash(x.F.Meta), ViewURL: base, EditURL: base + "/edit", SaveURL: base,
		NoChat: x.noChat(), ReadOnly: s.archived(x), LiveURL: s.liveOf(base, x), Status: x.F.Meta.Status}
	known := map[string]bool{}
	for _, name := range s.conf().DetailsRows {
		val := d[name]
		if t, ok := typed[name]; ok {
			val = t
		}
		v.Rows = append(v.Rows, detailsRow{Field: rowField + name, Name: name, Value: val,
			BaseField: baseField + name, Base: store.RowHash(d[name])})
		known[name] = true
	}
	for k, val := range d {
		if !known[k] {
			v.Other = append(v.Other, detailsRow{Name: k, Value: val})
		}
	}
	sort.Slice(v.Other, func(i, j int) bool { return v.Other[i].Name < v.Other[j].Name })
	return v
}

// factsOf are m's filled Details rows and its CVSS vector and score, for a page
// that shows them next to another finding (Merge, a retest's original).
func (s *Server) factsOf(m finding.Meta) (rows []detailsRow, vector, score string) {
	for _, name := range s.conf().DetailsRows {
		if x := strings.TrimSpace(m.Details[name]); x != "" {
			rows = append(rows, detailsRow{Name: name, Value: x})
		}
	}
	score, vector = cvss.Text(m.CVSS)
	return rows, vector, score
}

func (s *Server) detailsGet(w http.ResponseWriter, r *http.Request) {
	if x, ok := s.readSubject(w, r); ok {
		v := s.detailsFor(x, nil)
		v.Locked = s.lockedFor(r, x)
		s.exec(w, "finding.html", "details_panel", v)
	}
}

func (s *Server) detailsEdit(w http.ResponseWriter, r *http.Request) {
	if x, ok := s.editSubject(w, r); ok {
		s.exec(w, "finding.html", "details_editor", s.detailsFor(x, nil))
	}
}

// detailsSaveForm is the Details editor's Save, read from its form
// (detailsPart): the rows to write, each against its own base (bases), or
// without bases all of them against the table's one base. nothing: every
// row is as the editor read it. gone: a row the editor showed is no longer
// configured, nor on the finding (a conflict: the rows changed while the
// editor was open).
type detailsSaveForm struct {
	values, bases map[string]string
	table         string
	nothing, gone bool
}

// detailsPart reads the Details editor's Save from its form (x's).
func (s *Server) detailsPart(x subject, form url.Values) detailsSaveForm {
	// a value is saved under the row name it was posted with: a configured
	// row, or one the finding already has
	known := map[string]bool{}
	for _, name := range s.conf().DetailsRows {
		known[name] = true
	}
	for name := range x.F.Meta.Details {
		known[name] = true
	}
	values, bases := map[string]string{}, map[string]string{}
	perRow, gone := false, false
	for k, vs := range form {
		if name, ok := strings.CutPrefix(k, baseField); ok && len(vs) > 0 {
			bases[name], perRow = vs[0], true
		}
	}
	for k, vs := range form {
		if name, ok := strings.CutPrefix(k, rowField); ok && len(vs) > 0 {
			gone = gone || !known[name]
			// per row: a row the user left as it was is not written, so a
			// change made meanwhile (MCP, another tab) stays
			if b, ok := bases[name]; perRow && ok && store.RowHash(store.CleanRow(vs[0])) == b {
				continue
			}
			values[name] = vs[0]
		}
	}
	if !perRow {
		return detailsSaveForm{values: values, table: form.Get("base"), gone: gone}
	}
	return detailsSaveForm{values: values, bases: bases, nothing: len(values) == 0, gone: gone}
}

// detailsRefused is the Details editor after a conflict: the rows the user
// changed as typed, the others as they are now (x's). What was typed in a row
// that is not configured any more has no box: Other shows it, to be copied,
// after the text that is stored under the name.
func (s *Server) detailsRefused(x subject, d detailsSaveForm) detailsView {
	v := s.detailsFor(x, d.values)
	for name, typed := range d.values {
		if typed = store.CleanRow(typed); typed != "" && typed != x.F.Meta.Details[name] && !slices.Contains(s.conf().DetailsRows, name) {
			v.Other = append(v.Other, detailsRow{Name: name, Value: typed})
		}
	}
	sort.SliceStable(v.Other, func(i, j int) bool { return v.Other[i].Name < v.Other[j].Name })
	v.Error = x.changedText()
	if d.gone {
		// a row the editor showed is no longer configured
		v.Error = "Details rows changed"
	}
	return v
}

func (s *Server) detailsSave(w http.ResponseWriter, r *http.Request) {
	x, ok := s.editSubject(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	d := s.detailsPart(x, r.PostForm)
	var err error
	switch {
	case d.gone:
		err = store.ErrConflict
	case d.nothing:
	default:
		err = s.saveDetails(x, d.values, d.bases, d.table, saver(r))
	}
	if errors.Is(err, store.ErrConflict) {
		s.execStatus(w, http.StatusConflict, "finding.html", "details_editor", s.detailsRefused(x, d))
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if x, err = s.reread(x); err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "finding.html", "details_panel", s.detailsFor(x, nil))
}
