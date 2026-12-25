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
		s.fail(w, err)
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
// that is still current gets 204; one of a finding that is gone reloads
// the page (HX-Refresh), which then says so.
func (s *Server) liveRef(w http.ResponseWriter, r *http.Request) (store.FindingRef, bool) {
	ref, err := s.Store.Finding(r.PathValue("eng"), r.PathValue("fid"))
	if err != nil {
		if r.URL.Query().Get("live") != "" && errors.Is(err, store.ErrNotFound) {
			w.Header().Set("HX-Refresh", "true")
		}
		s.fail(w, err)
		return ref, false
	}
	return ref, !s.unchanged(w, r, ref)
}
