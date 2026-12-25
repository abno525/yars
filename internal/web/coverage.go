package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/wstg"
)

// coverageTab is the Coverage tab: a panel per chapter of the Web Security
// Testing Guide, and the line that names the guide and its licence.
type coverageTab struct {
	Credit   string
	Chapters []coverageView
}

// coverageView is the panel of one chapter, and its editor.
type coverageView struct {
	Key, Title                string        // "INFO", "Information Gathering"
	Rows                      []coverageRow // every test of the chapter
	Set                       int           // how many of them have a state
	Base, Error               string
	ReadOnly                  bool
	Broken                    bool // report/coverage.yaml does not load: Edit is off
	Dirty                     bool // the editor's fields are unsaved
	States                    []option
	ViewURL, EditURL, SaveURL string

	saved []store.CoverageRow
}

// coverageRow is a test of the guide and what the team says of it.
type coverageRow struct {
	store.CoverageRow
	Name, StateName string
	Links           []link // the panel's findings: no URL for one that is gone
}

// coverageStates are what a test's state is picked from.
var coverageStates = []option{{Label: "—"}, {Value: store.CoverageTested, Label: "Tested"},
	{Value: store.CoverageNotTested, Label: "Not tested"}, {Value: store.CoverageNotApplicable, Label: "Not applicable"}}

func (s *Server) routesCoverage(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/coverage", s.engCoverage)
	mux.HandleFunc("GET /e/{eng}/coverage/{chapter}", s.coverageGet)
	mux.HandleFunc("GET /e/{eng}/coverage/{chapter}/edit", s.coverageEdit)
	mux.HandleFunc("POST /e/{eng}/coverage/{chapter}", s.coveragePost)
}

// coverageOf reads eng's coverage. broken: the file does not load, which is
// logged and leaves every test without a state.
func (s *Server) coverageOf(eng string) (c store.Coverage, broken bool, err error) {
	c, err = s.Store.Coverage(eng)
	if errors.Is(err, store.ErrCoverageFile) {
		s.log().Error("coverage: the file is not read", "eng", eng, "err", err)
		return store.Coverage{}, true, nil
	}
	return c, false, err
}

// coveragePanel is the panel of chapter ch, without its findings' links.
func (s *Server) coveragePanel(eng string, ch wstg.Chapter, c store.Coverage, broken bool) coverageView {
	base, saved := "/e/"+eng+"/coverage/"+ch.Key, c.Chapter(ch.Key)
	v := coverageView{Key: ch.Key, Title: ch.Name, Base: store.CoverageHash(saved), ReadOnly: s.Store.Archived(eng), Broken: broken,
		States: coverageStates, ViewURL: base, EditURL: base + "/edit", SaveURL: base, saved: saved}
	if broken {
		v.Error = "report/coverage.yaml does not load"
	}
	return v.with(ch, saved)
}

// with is v showing rows, and the chapter's other tests without a state.
func (v coverageView) with(ch wstg.Chapter, rows []store.CoverageRow) coverageView {
	v.Rows, v.Set = make([]coverageRow, 0, len(ch.Tests)), 0
	for _, t := range ch.Tests {
		r := coverageRow{CoverageRow: store.CoverageRow{Test: t.ID}, Name: t.Name}
		if i := slices.IndexFunc(rows, func(c store.CoverageRow) bool { return c.Test == t.ID }); i >= 0 {
			r.CoverageRow = rows[i]
		}
		if r.State != "" {
			v.Set++
		}
		for _, o := range v.States {
			if o.Value == r.State {
				r.StateName = o.Label
			}
		}
		v.Rows = append(v.Rows, r)
	}
	return v
}

// coverageLinks gives the panels' findings the address of their page: that
// page leads on when the finding was merged, and a moved one's is at its new
// place. One that is gone, or that u may not see, has none.
func (s *Server) coverageLinks(eng string, u config.User, views ...coverageView) {
	urls := map[string]string{}
	for _, v := range views {
		for i, r := range v.Rows {
			for _, id := range r.Findings {
				at, seen := urls[id]
				if !seen {
					if ref, ok := s.atOrMoved(eng, s.Store.IDNamed(eng, id), u); ok {
						at = findingURL(ref.EngID, ref.Dir)
					}
					urls[id] = at
				}
				v.Rows[i].Links = append(v.Rows[i].Links, link{Label: id, URL: at})
			}
		}
	}
}

func (s *Server) engCoverage(w http.ResponseWriter, r *http.Request) {
	p, err := s.tabPage(r, "coverage")
	if err != nil {
		s.fail(w, err)
		return
	}
	c, broken, err := s.coverageOf(p.Eng.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Coverage.Credit = wstg.Credit
	for _, ch := range wstg.Chapters() {
		p.Coverage.Chapters = append(p.Coverage.Chapters, s.coveragePanel(p.Eng.ID, ch, c, broken))
	}
	s.coverageLinks(p.Eng.ID, p.User, p.Coverage.Chapters...)
	s.render(w, "eng_coverage.html", p)
}

// chapterOf is the chapter of the guide that r's path names.
func chapterOf(r *http.Request) (wstg.Chapter, bool) {
	for _, ch := range wstg.Chapters() {
		if ch.Key == r.PathValue("chapter") {
			return ch, true
		}
	}
	return wstg.Chapter{}, false
}

// coverageRef checks the {chapter} and reads the engagement's rows of it.
func (s *Server) coverageRef(w http.ResponseWriter, r *http.Request) (v coverageView, ok bool) {
	ch, ok := chapterOf(r)
	if !ok {
		http.NotFound(w, r)
		return v, false
	}
	eng := r.PathValue("eng")
	c, broken, err := s.coverageOf(eng)
	if err != nil {
		s.fail(w, err)
		return v, false
	}
	return s.coveragePanel(eng, ch, c, broken), true
}

// coverageEditable is coverageRef for a change: not of an archived engagement,
// and not of a file that does not load, which the editor would write over.
func (s *Server) coverageEditable(w http.ResponseWriter, r *http.Request) (coverageView, bool) {
	v, ok := s.coverageRef(w, r)
	switch {
	case !ok:
		return v, false
	case v.ReadOnly:
		s.fail(w, store.ErrArchived)
		return v, false
	case v.Broken:
		coverageBroken(w)
		return v, false
	}
	return v, true
}

func coverageBroken(w http.ResponseWriter) {
	http.Error(w, store.Refusal(store.ErrCoverageFile), http.StatusUnprocessableEntity)
}

func (s *Server) coverageGet(w http.ResponseWriter, r *http.Request) {
	if v, ok := s.coverageRef(w, r); ok {
		s.coverageLinks(r.PathValue("eng"), auth.UserFrom(r.Context()), v)
		s.exec(w, "eng_coverage.html", "coverage_panel", v)
	}
}

func (s *Server) coverageEdit(w http.ResponseWriter, r *http.Request) {
	if v, ok := s.coverageEditable(w, r); ok {
		s.exec(w, "eng_coverage.html", "coverage_editor", v)
	}
}

// editor is the editor of v, a chapter as it is saved now, holding rows, with
// msg on its message line.
func (v coverageView) editor(ch wstg.Chapter, rows []store.CoverageRow, msg string) coverageView {
	clean, err := store.CleanCoverage(ch.Key, rows)
	v = v.with(ch, rows)
	v.Dirty = msg != "" || err != nil || !slices.EqualFunc(clean, v.saved, store.CoverageRow.Equal)
	v.Error = msg
	return v
}

// coverageForm is the editor's rows: state_, findings_ and note_ with the ID of
// each test of the chapter. The findings are typed with commas or spaces
// between them.
func coverageForm(ch wstg.Chapter, form url.Values) []store.CoverageRow {
	out := make([]store.CoverageRow, 0, len(ch.Tests))
	for _, t := range ch.Tests {
		out = append(out, store.CoverageRow{Test: t.ID, State: form.Get("state_" + t.ID), Note: form.Get("note_" + t.ID),
			Findings: strings.FieldsFunc(form.Get("findings_"+t.ID), func(c rune) bool { return c == ',' || c == ' ' })})
	}
	return out
}

// coveragePost draws the posted rows (a draft the browser kept) or saves them.
// A refused row keeps the base it was typed over; a conflict is saved against
// the chapter now, so a second Save writes the rows.
func (s *Server) coveragePost(w http.ResponseWriter, r *http.Request) {
	v, ok := s.coverageEditable(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	ch, _ := chapterOf(r) // coverageEditable found it
	rows, base := coverageForm(ch, r.PostForm), r.PostForm.Get("base")
	if r.PostForm.Get("op") == "draw" {
		v = v.editor(ch, rows, "")
		v.Base = base // still editing against what was shown
		s.exec(w, "eng_coverage.html", "coverage_editor", v)
		return
	}
	err := s.Store.UpdateCoverage(r.PathValue("eng"), ch.Key, rows, base, auth.UserFrom(r.Context()))
	switch {
	case errors.Is(err, store.ErrConflict):
		if v, ok = s.coverageEditable(w, r); ok {
			s.execStatus(w, http.StatusConflict, "eng_coverage.html", "coverage_editor", v.editor(ch, rows, "The chapter changed since you read it"))
		}
	case errors.Is(err, store.ErrCoverageFile):
		coverageBroken(w)
	case errors.Is(err, store.ErrInvalidValue):
		v = v.editor(ch, rows, store.Refusal(err))
		v.Base = base
		s.execStatus(w, http.StatusBadRequest, "eng_coverage.html", "coverage_editor", v)
	case err != nil:
		s.fail(w, err)
	default:
		s.coverageGet(w, r)
	}
}
