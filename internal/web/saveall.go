package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/store"
)

// routesSaveAll serves More › Save all: every editor open on a finding's
// page, written in one commit.
func (s *Server) routesSaveAll(mux *http.ServeMux) {
	mux.HandleFunc("POST /e/{eng}/f/{fid}/save-all", s.saveAll)
}

// saveAllMax caps Save all's body: the whole text of every open editor,
// each of which its own Save sends under formMax.
const saveAllMax = 16 << 20

// partField lists the editors Save all sends, each by its part's key: the
// editor's own save address after the finding's (title, details, assets,
// cvss, refs, s/<section, path-escaped>). An editor's fields come as
// <key>/<field>.
const partField = "part"

// A sentEditor is one editor Save all sent, read from its fields as its own
// Save reads them: the part it writes (nil: nothing to write; Refused: its
// form is refused already), its editor drawn again once refused (err), and
// its read panel once written (nil: the head, which comes anyway).
//
// An editor left as it opened (Edit all opens every one) writes nothing,
// also where its value changed since: it is neither refused nor written
// back over the value now, and it closes on that value.
type sentEditor struct {
	part    store.Part
	refused func(err error) (drawn, error)
	saved   func(ref store.FindingRef) (drawn, error)
}

// sentPart reads the editor with key from its fields (form); false for a
// key the finding has no editor for.
func (s *Server) sentPart(r *http.Request, ref store.FindingRef, key string, form url.Values) (sentEditor, bool) {
	x := ofFinding(ref)
	switch key {
	case "title":
		t := titlePart(form)
		ed := sentEditor{refused: func(err error) (drawn, error) {
			h, _, err := s.titleRefused(r, ref, t, err)
			h.OutOfBand = true
			return drawn{"title_editor", h}, err
		}}
		if !t.AsRead() {
			ed.part = t
		}
		return ed, true
	case "details":
		d := s.detailsPart(x, form)
		ed := sentEditor{
			refused: func(error) (drawn, error) {
				v := s.detailsRefused(x, d)
				v.OutOfBand = true
				return drawn{"details_editor", v}, nil
			},
			saved: func(ref store.FindingRef) (drawn, error) {
				v := s.detailsFor(ofFinding(ref), nil)
				v.OutOfBand = true
				return drawn{"details_panel", v}, nil
			},
		}
		switch {
		case d.nothing:
			// each row as the editor read it: also where the rows changed
		case d.gone:
			ed.part = store.Refused{Err: store.ErrConflict}
		default:
			ed.part = store.DetailsEdit{Values: d.values, Bases: d.bases, Table: d.table}
		}
		return ed, true
	case "assets":
		a := assetsPart(form)
		ed := sentEditor{
			refused: func(err error) (drawn, error) {
				v, _ := s.assetsRefused(ref, a, err)
				v.OutOfBand = true
				return drawn{"assets_editor", v}, nil
			},
			saved: func(ref store.FindingRef) (drawn, error) {
				v := s.assetsFor(ref, nil)
				v.OutOfBand = true
				return drawn{"assets_panel", v}, nil
			},
		}
		if !a.AsRead() {
			ed.part = a
		}
		return ed, true
	case "refs":
		e := refsPart(form)
		ed := sentEditor{
			refused: func(err error) (drawn, error) {
				v, _ := s.refsRefused(x, e, err)
				v.OutOfBand = true
				return drawn{"refs_editor", v}, nil
			},
			saved: func(ref store.FindingRef) (drawn, error) {
				v := s.refsFor(ofFinding(ref))
				v.OutOfBand = true
				return drawn{"refs_panel", v}, nil
			},
		}
		if !e.AsRead() {
			ed.part = e
		}
		return ed, true
	case "cvss":
		c := s.cvssPart(x, form)
		ed := sentEditor{
			refused: func(err error) (drawn, error) {
				v := c.v // incomplete: as cvssPart drew it
				if !c.incomplete {
					v, _ = cvssRefused(x, c, err)
				}
				v.OutOfBand = true
				return drawn{"cvss_editor", v}, nil
			},
			saved: func(ref store.FindingRef) (drawn, error) {
				// the head shows the severity: no pill of the panel's own
				v := s.cvssPanel(ofFinding(ref))
				v.Error, v.OutOfBand = c.said, true
				return drawn{"cvss_panel", v}, nil
			},
		}
		switch {
		case c.v.pasteBad:
			// a paste it cannot read is the user's, also in an editor
			// otherwise as it opened
			ed.part = store.Refused{Err: store.ErrInvalidValue}
		case !c.v.Unsaved, c.asOpened:
			// as it opened (without a vector: at the team's standards),
			// nothing the user picked, also where the vector or the
			// standards changed since
		case c.conflict:
			ed.part = store.Refused{Err: store.ErrConflict}
		case c.incomplete:
			ed.part = store.Refused{Err: store.ErrInvalidValue}
		case c.ch != nil:
			ed.part = *c.ch
		}
		return ed, true
	}
	esc, ok := strings.CutPrefix(key, "s/")
	name, err := url.PathUnescape(esc)
	if !ok || err != nil || !slices.Contains(s.sectionNames(ref.F), name) {
		return sentEditor{}, false
	}
	e := sectionPart(name, form)
	ed := sentEditor{
		refused: func(err error) (drawn, error) {
			p, _, err := s.sectionRefused(r, ref, e, err)
			p.OutOfBand = true
			return drawn{"editor", p}, err
		},
		saved: func(store.FindingRef) (drawn, error) {
			p, err := s.sectionSaved(r, ref, name)
			p.OutOfBand = true
			return drawn{"panel", p}, err
		},
	}
	if !s.sectionAsRead(ref, e) {
		ed.part = e
	}
	return ed, true
}

// sectionAsRead reports whether the section editor's text (e) is the one its
// base was taken of: the section's text now, or one in the finding's
// history (it changed since the editor opened).
func (s *Server) sectionAsRead(ref store.FindingRef, e store.SectionEdit) bool {
	read, _ := ref.F.Section(e.Name)
	if store.BodyHash(read) != e.Base {
		var ok bool
		if read, ok = s.baseText(ref, e.Name, e.Base); !ok {
			return false
		}
	}
	return e.AsRead(read)
}

// subForm is the fields of the editor with key: those named <key>/<field>,
// by field.
func subForm(form url.Values, key string) url.Values {
	out := url.Values{}
	for k, vs := range form {
		if f, ok := strings.CutPrefix(k, key+"/"); ok {
			out[f] = vs
		}
	}
	return out
}

// saveAll writes the editors the page sent (More › Save all) in one commit
// (store.EditParts), each read and checked as its own Save reads and checks
// it. Written: each sent editor's read panel and the head come back out of
// band (the request swaps nothing in its own place), also for an editor
// that changed nothing. Refused: nothing is written, each refused editor
// comes back drawn as its own Save draws it, and the others are not in the
// answer, so they stay as they are; 409 with a conflict among them, else
// 400.
func (s *Server) saveAll(w http.ResponseWriter, r *http.Request) {
	// a MaxBytesReader: ParseForm then reads past its own 10 MB cap
	r.Body = http.MaxBytesReader(w, r.Body, saveAllMax)
	ref, ok := s.editRef(w, r)
	if !ok || badForm(w, r, r.ParseForm()) {
		return
	}
	var eds []sentEditor
	var parts []store.Part
	var at []int // each part's editor
	seen := map[string]bool{}
	for _, key := range r.PostForm[partField] {
		if seen[key] {
			continue
		}
		seen[key] = true
		ed, ok := s.sentPart(r, ref, key, subForm(r.PostForm, key))
		if !ok {
			http.NotFound(w, r)
			return
		}
		if ed.part != nil {
			parts, at = append(parts, ed.part), append(at, len(eds))
		}
		eds = append(eds, ed)
	}
	var err error
	if len(parts) > 0 {
		err = s.Store.EditParts(ref.EngID, ref.Dir, parts, auth.UserFrom(r.Context()))
	}
	var refused store.PartErrors
	if errors.As(err, &refused) {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrConflict) {
			status = http.StatusConflict
		}
		var out []drawn
		for j := range parts {
			if perr, ok := refused[j]; ok {
				d, err := eds[at[j]].refused(perr)
				if err != nil {
					s.fail(w, err)
					return
				}
				out = append(out, d)
			}
		}
		s.execAll(w, status, "finding.html", out...)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	h, err := s.titleSaved(r, ref)
	if err != nil {
		s.fail(w, err)
		return
	}
	h.OutOfBand = true
	if ref, err = s.Store.Finding(ref.EngID, ref.Dir); err != nil {
		s.fail(w, err)
		return
	}
	out := []drawn{{"finding_head", h}}
	for _, ed := range eds {
		if ed.saved == nil {
			continue
		}
		d, err := ed.saved(ref)
		if err != nil {
			s.fail(w, err)
			return
		}
		out = append(out, d)
	}
	s.execAll(w, http.StatusOK, "finding.html", out...)
}
