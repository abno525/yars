package web

import (
	"errors"
	"net/http"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/store"
)

// routesTitle serves a finding's title editor. A double-click on the title
// or More › Rename opens it in the head's place; Cancel asks for the head
// (findingHead), which refreshes itself again.
func (s *Server) routesTitle(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/f/{fid}/title/edit", s.titleEdit)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/title", s.titleSave)
}

// titleEditor draws ref's head as the title editor holding title, saved
// against base, with msg ("" for none) on its message line, with status.
func (s *Server) titleEditor(w http.ResponseWriter, r *http.Request, status int, ref store.FindingRef, title, base, msg string) {
	e, err := s.Store.Engagement(ref.EngID)
	if err != nil {
		s.fail(w, err)
		return
	}
	h := s.headFor(r, ref, e.Name)
	fu := findingURL(ref.EngID, ref.Dir)
	h.Editing, h.Title, h.Base, h.Error = true, title, base, msg
	h.SaveURL, h.ViewURL = fu+"/title", fu+"/head"
	s.execStatus(w, status, "finding.html", "title_editor", h)
}

func (s *Server) titleEdit(w http.ResponseWriter, r *http.Request) {
	if ref, ok := s.editRef(w, r); ok {
		s.titleEditor(w, r, http.StatusOK, ref, ref.F.Meta.Title, store.TitleHash(ref.F.Meta), "")
	}
}

// titleSave writes the title as MCP's set_field title does
// (UpdateTitleFrom: its checks, its base, its one commit and event). A
// conflict draws the editor again with the typed title and the base of the
// title now, so a second Save writes it, and names the title now on its
// message line (the h1 that showed it is the text box); a refused title
// keeps the base it was typed over.
func (s *Server) titleSave(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.editRef(w, r)
	if !ok {
		return
	}
	title, base := r.FormValue("title"), r.FormValue("base")
	_, err := s.Store.UpdateTitleFrom(ref.EngID, ref.Dir, title, base, auth.UserFrom(r.Context()))
	switch {
	case errors.Is(err, store.ErrConflict):
		msg := conflictText
		if cur, ferr := s.Store.Finding(ref.EngID, ref.Dir); ferr == nil {
			ref, msg = cur, conflictText+" · "+cur.F.Meta.Title
		}
		s.titleEditor(w, r, http.StatusConflict, ref, title, store.TitleHash(ref.F.Meta), msg)
		return
	case errors.Is(err, store.ErrInvalidValue):
		s.titleEditor(w, r, http.StatusBadRequest, ref, title, base, strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": "))
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	if ref, err = s.Store.Finding(ref.EngID, ref.Dir); err != nil {
		s.fail(w, err)
		return
	}
	e, err := s.Store.Engagement(ref.EngID)
	if err != nil {
		s.fail(w, err)
		return
	}
	h := s.headFor(r, ref, e.Name)
	h.OOB = true
	s.exec(w, "finding.html", "finding_head", h)
}
