package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// assetsView is the Affected assets panel and its editor.
type assetsView struct {
	Rows                      []finding.Asset
	Base, Error               string
	Locked, ReadOnly          bool
	Dirty                     bool // the editor's fields are unsaved: not what is saved, or refused
	TooLong                   bool // the editor could not send the saved list back: Edit is off
	ViewURL, EditURL, SaveURL string
	LiveURL                   string // the read panel's live refresh
	OutOfBand                 bool   // sent out of band (Save all's answer)
	Retest                    bool   // the finding was copied into a retest: each row has a result
}

// Cols is how many columns the panel has.
func (v assetsView) Cols() int {
	if v.Retest {
		return 5
	}
	return 4
}

// Results are the choices of a row's result, none first.
func (v assetsView) Results() []option {
	out := []option{{Label: "—"}}
	for _, c := range workflow.RetestResults {
		out = append(out, option{Value: c, Label: workflow.RetestLabel(c)})
	}
	return out
}

// maxAssetRows is as far as Add row grows the editor's list. A longer list
// (an agent's, a push's, a merge's) is drawn and saved whole, up to
// maxEditorAssets.
const maxAssetRows = 500

// maxEditorAssets is the longest list the editor opens on. Each row sends
// four fields, and Go reads at most 10,000 fields of one form (net/url),
// also of Save all's, which holds every open editor: 2,000 rows leave the
// others 1,997. A longer list is changed over MCP or git.
const maxEditorAssets = 2000

// maxRetestAssets is the same for a finding copied into a retest, whose rows
// send a result too: 1,600 rows of five fields leave the others 1,998.
const maxRetestAssets = 1600

// assetsSendable reports whether the editor can send rows back: at most
// maxEditorAssets of them (a retest's copy: maxRetestAssets), in a form
// within formMax, counted at its largest (formLen).
func assetsSendable(rows []finding.Asset, retest bool) bool {
	most, result := maxEditorAssets, 0
	if retest {
		most, result = maxRetestAssets, len("result_=not_retested&") // the longest one picked
	}
	if len(rows) > most {
		return false
	}
	size := 1 << 10 // base, n and op
	for i, a := range rows {
		// host_<i>=…&url_<i>=…&port_<i>=…&note_<i>=…&
		n := len(strconv.Itoa(i))
		size += 4*(n+len("note_=&")) + formLen(a.Host) + formLen(a.URL) + formLen(a.Port) + formLen(a.Note)
		if retest {
			size += n + result
		}
		if size > formMax {
			return false
		}
	}
	return true
}

// formLen is the most s takes in a form: each byte but a letter, a digit
// and -_.~ may be sent escaped (%XX).
func formLen(s string) int {
	n := len(s)
	for i := range len(s) {
		if c := s[i]; !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-_.~", c) >= 0) {
			n += 2
		}
	}
	return n
}

func (s *Server) routesAssets(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/f/{fid}/assets", s.assetsGet)
	mux.HandleFunc("GET /e/{eng}/f/{fid}/assets/edit", s.assetsEdit)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/assets", s.assetsPost)
}

func (s *Server) assetsFor(ref store.FindingRef, rows []finding.Asset) assetsView {
	base := findingURL(ref.EngID, ref.Dir) + "/assets"
	if rows == nil {
		rows = ref.F.Meta.Assets
	}
	retest := ref.F.Meta.Retest != nil
	return assetsView{Rows: rows, Base: store.AssetsHash(ref.F.Meta), ViewURL: base, EditURL: base + "/edit", SaveURL: base, Retest: retest,
		ReadOnly: s.Store.Archived(ref.EngID), LiveURL: s.liveURL(base, ref), TooLong: !assetsSendable(ref.F.Meta.Assets, retest)}
}

func (s *Server) assetsGet(w http.ResponseWriter, r *http.Request) {
	if ref, ok := s.liveRef(w, r); ok {
		v := s.assetsFor(ref, nil)
		v.Locked = s.locked(r, ref)
		s.exec(w, "finding.html", "assets_panel", v)
	}
}

// editorRows is the list the editor shows: at least one (empty) row.
func editorRows(rows []finding.Asset) []finding.Asset {
	if len(rows) == 0 {
		return []finding.Asset{{}}
	}
	return rows
}

// assetsEdit opens the editor, but not on a list it could not send back
// (its Edit is off; a page drawn before the list grew still asks): 422, a
// toast, and no editor whose every Save is refused.
func (s *Server) assetsEdit(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.editRef(w, r)
	if !ok {
		return
	}
	v := s.assetsFor(ref, nil)
	if v.TooLong {
		http.Error(w, "Affected assets: more rows than the editor can send. Change them over MCP or git.", http.StatusUnprocessableEntity)
		return
	}
	v.Rows = editorRows(v.Rows)
	s.exec(w, "finding.html", "assets_editor", v)
}

// assetsDirty: the editor drawn again (Add row, Remove, a refusal with
// message msg) holds rows other than the saved ones, so leaving it asks
// first. Both lists are compared cleaned (a push may keep an empty row).
func assetsDirty(rows, saved []finding.Asset, msg string) bool {
	clean, err := store.CleanAssets(rows)
	if s, err := store.CleanAssets(saved); err == nil {
		saved = s
	}
	return msg != "" || err != nil || !slices.Equal(clean, saved)
}

// assetsPart is the assets editor's Save, read from its form: rows host_i,
// url_i, port_i, note_i and, of a retest's copy, result_i for i < n, against
// base. Every row sent is read:
// each sends its own fields, so the form's size bounds n, and a row cut off
// here would be dropped by the save.
func assetsPart(form url.Values) store.AssetsEdit {
	n, _ := strconv.Atoi(form.Get("n"))
	n = min(max(n, 0), len(form))
	out := make([]finding.Asset, 0, n)
	for i := range n {
		k := strconv.Itoa(i)
		out = append(out, finding.Asset{Host: form.Get("host_" + k), URL: form.Get("url_" + k),
			Port: form.Get("port_" + k), Note: form.Get("note_" + k), Result: form.Get("result_" + k)})
	}
	return store.AssetsEdit{Rows: out, Base: form.Get("base")}
}

// assetsEditor is the editor holding rows, with msg on its message line,
// saved against the rows now (ref's).
func (s *Server) assetsEditor(ref store.FindingRef, rows []finding.Asset, msg string) assetsView {
	v := s.assetsFor(ref, editorRows(rows))
	v.Error = msg
	v.Dirty = assetsDirty(rows, ref.F.Meta.Assets, msg)
	return v
}

// assetsRefused is the editor after its Save (a) was refused (err), with
// the answer's status: a conflict is saved against the rows now, so a
// second Save writes them; an invalid row keeps the base it was typed over
// and names what is wrong.
func (s *Server) assetsRefused(ref store.FindingRef, a store.AssetsEdit, err error) (assetsView, int) {
	if errors.Is(err, store.ErrConflict) {
		return s.assetsEditor(ref, a.Rows, conflictText), http.StatusConflict
	}
	v := s.assetsEditor(ref, a.Rows, strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": "))
	v.Base = a.Base
	return v, http.StatusBadRequest
}

// assetsPost edits the rows on the server (op add, del-<i>, draw) or saves
// them.
func (s *Server) assetsPost(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.editRef(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	a := assetsPart(r.PostForm)
	rows := a.Rows
	op := r.PostForm.Get("op")
	editor := func(rows []finding.Asset) {
		v := s.assetsEditor(ref, rows, "")
		v.Base = a.Base // still editing against what was shown
		s.exec(w, "finding.html", "assets_editor", v)
	}
	switch {
	case op == "add":
		if len(rows) < maxAssetRows {
			rows = append(rows, finding.Asset{})
		}
		editor(rows)
		return
	case strings.HasPrefix(op, "del-"):
		if i, err := strconv.Atoi(strings.TrimPrefix(op, "del-")); err == nil && i >= 0 && i < len(rows) {
			rows = append(rows[:i], rows[i+1:]...)
		}
		editor(rows)
		return
	case op == "draw":
		// the rows as posted, nothing saved: a draft the browser kept, which
		// may hold more rows than the editor opened with
		editor(rows)
		return
	}
	err := s.Store.UpdateAssets(ref.EngID, ref.Dir, a.Rows, a.Base, auth.UserFrom(r.Context()))
	switch {
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrInvalidValue):
		v, status := s.assetsRefused(ref, a, err)
		s.execStatus(w, status, "finding.html", "assets_editor", v)
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	if ref, err = s.Store.Finding(ref.EngID, ref.Dir); err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "finding.html", "assets_panel", s.assetsFor(ref, nil))
}
