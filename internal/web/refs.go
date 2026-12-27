package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/refs"
	"github.com/abno525/yars/internal/store"
)

// refsView is the Classification panel and its editor: the CWE, OWASP and CVE
// IDs of a finding or a template.
type refsView struct {
	Rows                      []refs.Ref // a text that is no ID has only that: its ID
	Options                   []refs.Ref // the editor's suggestions
	Base, Error               string
	Locked                    bool
	NoChat, ReadOnly          bool // no Comment (a template), or it is off (an archived engagement)
	Dirty                     bool // the editor's fields are unsaved: not what is saved, or refused
	TooLong                   bool // the editor could not send the saved list back: Edit is off
	ViewURL, EditURL, SaveURL string
	LiveURL                   string // the read panel's live refresh ("" = none: a template)
	OutOfBand                 bool   // sent out of band (Save all's answer)
	Status                    string // the finding's, which the editor's requests name (openedHeader)
}

// maxEditorRefs is the longest list the editor opens on. A list of IDs has at
// most store.MaxReferences, after merges some more; a file from before 1.1
// can have anything under the key.
const maxEditorRefs = 500

// refsSendable reports whether the editor can send items back: at most
// maxEditorRefs of them, in a form within formMax, counted at its largest
// (formLen).
func refsSendable(items []string) bool {
	size := 1 << 10 // base, n and op
	for _, s := range items {
		size += len("ref_999=&") + formLen(s)
	}
	return len(items) <= maxEditorRefs && size <= formMax
}

// routesRefs serves the Classification panel of a finding and of a template
// (subject).
func (s *Server) routesRefs(mux *http.ServeMux) {
	for _, at := range []string{"/e/{eng}/f/{fid}", "/templates/{slug}"} {
		mux.HandleFunc("GET "+at+"/refs", s.refsGet)
		mux.HandleFunc("GET "+at+"/refs/edit", s.refsEdit)
		mux.HandleFunc("POST "+at+"/refs", s.refsPost)
	}
}

// refsFor is the read panel of x.
func (s *Server) refsFor(x subject) refsView {
	base := x.url() + "/refs"
	items := x.F.Meta.References.Items()
	v := refsView{Base: store.ReferencesHash(x.F.Meta), ViewURL: base, EditURL: base + "/edit", SaveURL: base,
		NoChat: x.noChat(), ReadOnly: s.archived(x), LiveURL: s.liveOf(base, x), TooLong: !refsSendable(items),
		Status: x.F.Meta.Status}
	for _, id := range items {
		r, ok := refs.Of(id)
		if !ok {
			r.ID = id
		}
		v.Rows = append(v.Rows, r)
	}
	return v
}

func (s *Server) refsGet(w http.ResponseWriter, r *http.Request) {
	if x, ok := s.readSubject(w, r); ok {
		v := s.refsFor(x)
		v.Locked = s.lockedFor(r, x)
		s.exec(w, "finding.html", "refs_panel", v)
	}
}

// refsEditor is the editor holding rows as typed, with msg on its message
// line, saved against the list now (x's). A row's kind and name are those of
// the ID it can be read as.
func (s *Server) refsEditor(x subject, rows []string, msg string) refsView {
	v := s.refsFor(x)
	v.Rows, v.Options, v.Error = nil, refs.OWASPList(), msg
	v.Dirty = refsDirty(rows, x.F.Meta.References.Items(), msg)
	if len(rows) == 0 {
		rows = []string{""}
	}
	for _, text := range rows {
		id, _ := refs.Parse(text)
		r, _ := refs.Of(id)
		r.ID = text
		v.Rows = append(v.Rows, r)
	}
	return v
}

// refsDirty: the editor drawn again (Add row, Remove, a refusal with message
// msg) holds rows other than the saved ones, so leaving it asks first. Empty
// rows and an ID's spelling do not count.
func refsDirty(rows, saved []string, msg string) bool {
	ids := func(rows []string) []string {
		var out []string
		for _, text := range rows {
			// a field has no line breaks, a hand-written text can
			text = strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(text))
			if id, err := refs.Parse(text); err == nil {
				text = id
			}
			if text != "" {
				out = append(out, text)
			}
		}
		return out
	}
	return msg != "" || !slices.Equal(ids(rows), ids(saved))
}

// refsEdit opens the editor, but not on a list it could not send back, as
// assetsEdit.
func (s *Server) refsEdit(w http.ResponseWriter, r *http.Request) {
	x, ok := s.editSubject(w, r)
	if !ok {
		return
	}
	items := x.F.Meta.References.Items()
	if !refsSendable(items) {
		http.Error(w, "Classification: more rows than the editor can send. Change them over MCP.", http.StatusUnprocessableEntity)
		return
	}
	s.exec(w, "finding.html", "refs_editor", s.refsEditor(x, items, ""))
}

// refsPart is the editor's Save, read from its form: the rows ref_i, against
// base.
func refsPart(form url.Values) store.ReferencesEdit {
	rows := make([]string, rowCount(form))
	for i := range rows {
		rows[i] = form.Get("ref_" + strconv.Itoa(i))
	}
	return store.ReferencesEdit{Rows: rows, Base: form.Get("base")}
}

// refsRefused is the editor after its Save (e) was refused (err), with the
// answer's status: a conflict is saved against the list now, so a second Save
// writes it; a text that is no ID keeps the base it was typed over and is
// named.
func (s *Server) refsRefused(x subject, e store.ReferencesEdit, err error) (refsView, int) {
	if errors.Is(err, store.ErrConflict) {
		return s.refsEditor(x, e.Rows, x.changedText()), http.StatusConflict
	}
	v := s.refsEditor(x, e.Rows, store.Refusal(err))
	v.Base = e.Base
	return v, http.StatusBadRequest
}

// refsPost edits the rows on the server (rowOp) or saves them.
func (s *Server) refsPost(w http.ResponseWriter, r *http.Request) {
	x, ok := s.editSubject(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	e := refsPart(r.PostForm)
	if rows, ok := rowOp(e.Rows, r.PostForm.Get("op"), store.MaxReferences); ok {
		v := s.refsEditor(x, rows, "")
		v.Base = e.Base // still editing against what was shown
		s.exec(w, "finding.html", "refs_editor", v)
		return
	}
	err := s.saveRefs(x, e, saver(r))
	switch {
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrInvalidValue):
		v, status := s.refsRefused(x, e, err)
		s.execStatus(w, status, "finding.html", "refs_editor", v)
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	if x, err = s.reread(x); err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "finding.html", "refs_panel", s.refsFor(x))
}
