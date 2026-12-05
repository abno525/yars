package web

import (
	"errors"
	"net/http"
	"net/url"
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

// titleEditor is ref's head as the title editor holding title, saved
// against base, with msg ("" for none) on its message line.
func (s *Server) titleEditor(r *http.Request, ref store.FindingRef, title, base, msg string) (headView, error) {
	e, err := s.Store.Engagement(ref.EngID)
	if err != nil {
		return headView{}, err
	}
	h := s.headFor(r, ref, e.Name)
	fu := findingURL(ref.EngID, ref.Dir)
	h.Editing, h.Title, h.Base, h.Error = true, title, base, msg
	h.SaveURL, h.ViewURL = fu+"/title", fu+"/head"
	return h, nil
}

func (s *Server) titleEdit(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.editRef(w, r)
	if !ok {
		return
	}
	h, err := s.titleEditor(r, ref, ref.F.Meta.Title, store.TitleHash(ref.F.Meta), "")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "finding.html", "title_editor", h)
}

// titlePart is the title editor's Save, read from its form.
func titlePart(form url.Values) store.TitleEdit {
	return store.TitleEdit{Title: form.Get("title"), Base: form.Get("base")}
}

// titleRefused is the title editor after its Save (t) was refused (err),
// with the answer's status. A conflict holds the typed title and the base of
// the title now, so a second Save writes it, and names the title now on its
// message line (the h1 that showed it is the text box); a refused title
// keeps the base it was typed over.
func (s *Server) titleRefused(r *http.Request, ref store.FindingRef, t store.TitleEdit, err error) (headView, int, error) {
	if errors.Is(err, store.ErrConflict) {
		msg := conflictText
		if cur, ferr := s.Store.Finding(ref.EngID, ref.Dir); ferr == nil {
			ref, msg = cur, conflictText+" · "+cur.F.Meta.Title
		}
		h, err := s.titleEditor(r, ref, t.Title, store.TitleHash(ref.F.Meta), msg)
		return h, http.StatusConflict, err
	}
	h, err := s.titleEditor(r, ref, t.Title, t.Base, strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": "))
	return h, http.StatusBadRequest, err
}

// titleSaved is the live head once the title (or another part) was written:
// it sends More's editing entries along (OOB), so they follow a lock.
func (s *Server) titleSaved(r *http.Request, ref store.FindingRef) (headView, error) {
	ref, err := s.Store.Finding(ref.EngID, ref.Dir)
	if err != nil {
		return headView{}, err
	}
	e, err := s.Store.Engagement(ref.EngID)
	if err != nil {
		return headView{}, err
	}
	h := s.headFor(r, ref, e.Name)
	h.OOB = true
	return h, nil
}

// titleSave writes the title as MCP's set_field title does
// (UpdateTitleFrom: its checks, its base, its one commit and event).
func (s *Server) titleSave(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.editRef(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	t := titlePart(r.Form)
	_, err := s.Store.UpdateTitleFrom(ref.EngID, ref.Dir, t.Title, t.Base, auth.UserFrom(r.Context()))
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrInvalidValue) {
		h, status, err := s.titleRefused(r, ref, t, err)
		if err != nil {
			s.fail(w, err)
			return
		}
		s.execStatus(w, status, "finding.html", "title_editor", h)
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
	s.exec(w, "finding.html", "finding_head", h)
}
