package web

import (
	"errors"
	"net/http"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// findingRef loads the finding the address names; when it cannot, the answer
// is written and ok is false.
func (s *Server) findingRef(w http.ResponseWriter, r *http.Request) (store.FindingRef, bool) {
	ref, err := s.Store.Finding(r.PathValue("eng"), r.PathValue("fid"))
	if err != nil {
		s.gone(w, r, err)
		return ref, false
	}
	return ref, true
}

// gone answers a request for a finding that could not be read (err): of one that
// was moved, where it is now, for who may see it there. That is a 404 too: htmx
// puts a 409 in the place of the editor that sent the text.
func (s *Server) gone(w http.ResponseWriter, r *http.Request, err error) {
	if at, ok := s.movedTo(r); ok {
		http.Error(w, movedText(at), http.StatusNotFound)
		return
	}
	s.fail(w, err)
}

// partRef is findingRef for the GET of a part that the page itself fetches
// again: one of a finding that is gone reloads the page (HX-Refresh), which then
// says so. With something unsaved on it the page stays (app.js).
func (s *Server) partRef(w http.ResponseWriter, r *http.Request) (store.FindingRef, bool) {
	ref, err := s.Store.Finding(r.PathValue("eng"), r.PathValue("fid"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			w.Header().Set("HX-Refresh", "true")
		}
		s.gone(w, r, err)
		return ref, false
	}
	return ref, true
}

// editRef loads the finding and answers 403 unless the user may edit it.
func (s *Server) editRef(w http.ResponseWriter, r *http.Request) (store.FindingRef, bool) {
	ref, ok := s.findingRef(w, r)
	return ref, ok && s.allowEdit(w, r, ref)
}

// locked reports whether the user may not change the finding: its status,
// or an archived engagement.
func (s *Server) locked(r *http.Request, ref store.FindingRef) bool {
	return !workflow.CanEdit(s.in(r, ref.EngID), ref.F.Meta) || s.Store.Archived(ref.EngID)
}

// liveRef is findingRef for a read panel's GET: a live refresh of a panel
// that is still current gets 204, and one of a finding that is gone is
// answered as partRef does.
func (s *Server) liveRef(w http.ResponseWriter, r *http.Request) (store.FindingRef, bool) {
	load := s.findingRef
	if r.URL.Query().Get("live") != "" {
		load = s.partRef
	}
	ref, ok := load(w, r)
	return ref, ok && !s.unchanged(w, r, ref)
}
