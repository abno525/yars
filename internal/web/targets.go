package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/store"
)

// targetsView is the panel of one scope list (Targets, Out of scope) on the
// Report tab, and its editor.
type targetsView struct {
	listView
	list  string // "in"
	saved []store.ScopeTarget
}

var targetCols = []listCol{{Key: "target", Head: "Target", Class: "c-target", Mono: true}, {Key: "note", Head: "Note"}}

func targetTexts(rows []store.ScopeTarget) [][]string {
	var out [][]string
	for _, t := range rows {
		out = append(out, []string{t.Target, t.Note})
	}
	return out
}

// targetLists are the lists in the order of the tab and of a report.
var targetLists = []struct{ List, Title string }{{store.TargetsIn, "Targets"}, {store.TargetsOut, "Out of scope"}}

func (s *Server) routesTargets(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/report/targets/{list}", s.targetsGet)
	mux.HandleFunc("GET /e/{eng}/report/targets/{list}/edit", s.targetsEdit)
	mux.HandleFunc("POST /e/{eng}/report/targets/{list}", s.targetsPost)
}

// scopeOf reads eng's scope lists for the Report tab. broken: the file does not
// load, which is logged and leaves the lists empty; the rest of the tab works.
func (s *Server) scopeOf(eng string) (sc store.Scope, broken bool, err error) {
	sc, err = s.Store.Scope(eng)
	if errors.Is(err, store.ErrScopeFile) {
		s.log().Error("report: the targets are not read", "eng", eng, "err", err)
		return store.Scope{}, true, nil
	}
	return sc, false, err
}

// targetsPanel is the panel of one list of sc.
func (s *Server) targetsPanel(eng, list string, sc store.Scope, broken bool) targetsView {
	rows := sc.List(list)
	v := targetsView{list: list, saved: rows, listView: listView{ID: "targets-" + list, Class: "targets", Cols: targetCols, Rows: targetTexts(rows),
		Base: store.TargetsHash(rows), ReadOnly: s.Store.Archived(eng), Broken: broken, Draft: true, URL: "/e/" + eng + "/report/targets/" + list}}
	for _, l := range targetLists {
		if l.List == list {
			v.Title = l.Title
		}
	}
	if broken {
		v.Error = "report/scope.yaml does not load"
	}
	return v
}

// targetsPanels are both lists' panels.
func (s *Server) targetsPanels(eng string) ([]targetsView, error) {
	sc, broken, err := s.scopeOf(eng)
	if err != nil {
		return nil, err
	}
	var out []targetsView
	for _, l := range targetLists {
		out = append(out, s.targetsPanel(eng, l.List, sc, broken))
	}
	return out, nil
}

// targetsRef checks the {list} and reads the engagement's lists.
func (s *Server) targetsRef(w http.ResponseWriter, r *http.Request) (v targetsView, ok bool) {
	eng, list := r.PathValue("eng"), r.PathValue("list")
	if list != store.TargetsIn && list != store.TargetsOut {
		http.NotFound(w, r)
		return v, false
	}
	sc, broken, err := s.scopeOf(eng)
	if err != nil {
		s.fail(w, err)
		return v, false
	}
	return s.targetsPanel(eng, list, sc, broken), true
}

// targetsEditable is targetsRef for a change: not of an archived engagement,
// and not of a file that does not load, which the editor would write over.
func (s *Server) targetsEditable(w http.ResponseWriter, r *http.Request) (targetsView, bool) {
	v, ok := s.targetsRef(w, r)
	switch {
	case !ok:
		return v, false
	case v.ReadOnly:
		s.fail(w, store.ErrArchived)
		return v, false
	case v.Broken:
		scopeBroken(w)
		return v, false
	}
	return v, true
}

func scopeBroken(w http.ResponseWriter) {
	http.Error(w, store.Refusal(store.ErrScopeFile), http.StatusUnprocessableEntity)
}

func (s *Server) targetsGet(w http.ResponseWriter, r *http.Request) {
	if v, ok := s.targetsRef(w, r); ok {
		s.exec(w, "eng_report.html", "list_panel", v)
	}
}

func (s *Server) targetsEdit(w http.ResponseWriter, r *http.Request) {
	if v, ok := s.targetsEditable(w, r); ok {
		s.exec(w, "eng_report.html", "list_editor", v.editor(v.saved, ""))
	}
}

// editor is the editor of v, a list as it is saved now, holding rows, with msg
// on its message line. An empty list opens with one empty row, which is no
// change.
func (v targetsView) editor(rows []store.ScopeTarget, msg string) targetsView {
	clean, err := store.CleanTargets(rows)
	v.Dirty = msg != "" || err != nil || !slices.Equal(clean, v.saved)
	if len(rows) == 0 {
		rows = []store.ScopeTarget{{}}
	}
	v.Rows, v.Error = targetTexts(rows), msg
	return v
}

// targetsForm is the editor's rows: target_i and note_i for i < n.
func targetsForm(form url.Values) []store.ScopeTarget {
	out := make([]store.ScopeTarget, rowCount(form))
	for i := range out {
		k := strconv.Itoa(i)
		out[i] = store.ScopeTarget{Target: form.Get("target_" + k), Note: form.Get("note_" + k)}
	}
	return out
}

// targetsPost edits the rows on the server (rowOp) or saves them. A refused row
// keeps the base it was typed over; a conflict is saved against the list now,
// so a second Save writes the rows.
func (s *Server) targetsPost(w http.ResponseWriter, r *http.Request) {
	v, ok := s.targetsEditable(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	rows, base := targetsForm(r.PostForm), r.PostForm.Get("base")
	if out, ok := rowOp(rows, r.PostForm.Get("op"), store.MaxTargets); ok {
		v = v.editor(out, "")
		v.Base = base // still editing against what was shown
		s.exec(w, "eng_report.html", "list_editor", v)
		return
	}
	err := s.Store.UpdateTargets(r.PathValue("eng"), v.list, rows, base, auth.UserFrom(r.Context()))
	switch {
	case errors.Is(err, store.ErrConflict):
		if v, ok = s.targetsEditable(w, r); ok {
			s.execStatus(w, http.StatusConflict, "eng_report.html", "list_editor", v.editor(rows, "The list changed since you read it"))
		}
	case errors.Is(err, store.ErrScopeFile):
		scopeBroken(w)
	case errors.Is(err, store.ErrInvalidValue):
		v = v.editor(rows, store.Refusal(err))
		v.Base = base
		s.execStatus(w, http.StatusBadRequest, "eng_report.html", "list_editor", v)
	case err != nil:
		s.fail(w, err)
	default:
		s.targetsGet(w, r)
	}
}
