package web

import (
	"net/http"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// clonesOptions are the choices of Other engagements in clones, the setting
// ticked.
func (s *Server) clonesOptions() ([]option, error) {
	hidden, err := s.Store.HidesEngagements()
	return []option{{Value: "shown", Label: "Shown", On: !hidden}, {Value: "hidden", Label: "Hidden", On: hidden}}, err
}

// clonesSave stores Admin › System's Git panel (POST /admin/system/clones):
// whether a clone of the main repository lists the engagements of others
// (Store.SetHidesEngagements, which writes the audit row). The simple
// workflow has no such setting: everyone sees every engagement.
func (s *Server) clonesSave(w http.ResponseWriter, r *http.Request) {
	if s.flow().Simple {
		http.NotFound(w, r)
		return
	}
	v := r.FormValue("clones")
	if v != "shown" && v != "hidden" {
		http.Error(w, "clones is shown or hidden", http.StatusBadRequest)
		return
	}
	if err := s.Store.SetHidesEngagements(v == "hidden", auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/system#clones", http.StatusSeeOther)
}

// clonesAll reports whether u may fetch every engagement that a clone of the
// main repository names: u sees all of them, or git gives u a main
// repository that names u's own only.
func (s *Server) clonesAll(u config.User) (bool, error) {
	if store.SeesAll(u) {
		return true, nil
	}
	return s.Store.HidesEngagements()
}
