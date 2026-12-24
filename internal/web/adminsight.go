package web

import (
	"errors"
	"net/http"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/store"
)

// adminSightOptions are the choices of Admins see every engagement, the
// setting ticked.
func (s *Server) adminSightOptions() ([]option, error) {
	all, err := s.Store.AdminsSeeAll()
	return []option{{Value: "on", Label: "On", On: all}, {Value: "off", Label: "Off", On: !all}}, err
}

// adminSightSave stores Admin › Users' Access panel (POST
// /admin/users/admin-sight): whether an admin who is no director sees every
// engagement (Store.SetAdminsSeeAll, which writes the audit row). The simple
// workflow has no such setting: everyone sees every engagement.
func (s *Server) adminSightSave(w http.ResponseWriter, r *http.Request) {
	if s.flow().Simple {
		http.NotFound(w, r)
		return
	}
	v := r.FormValue("admin_sight")
	if v != "on" && v != "off" {
		http.Error(w, "admin_sight is on or off", http.StatusBadRequest)
		return
	}
	if err := s.Store.SetAdminsSeeAll(v == "on", auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
}

// renameStop is why a rename stops, for an admin who sees the engagements of
// sees: in another it does not say where. The full error goes to the log.
func (s *Server) renameStop(err error, user string, sees func(eng string) bool) string {
	var at *store.PlaceError
	if !errors.As(err, &at) || sees(at.Eng) {
		return err.Error()
	}
	s.log().Error("structure: a rename stops in an engagement the admin does not see", "user", user, "eng", at.Eng, "err", err)
	if errors.Is(at.Err, store.ErrInvalidValue) { // names of the structure, no text of the finding
		return "in another engagement: " + at.Err.Error()
	}
	return "in another engagement: see the server log"
}
