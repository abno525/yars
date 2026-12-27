package web

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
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

// auditSeenBy is a row of the audit log for an admin who sees the engagements
// of sees. Rows hold IDs, names of accounts and counts, but for these: the
// typed reason of a dismissal and the name of a purged file. A new action that
// writes a text of an engagement belongs here too.
func auditSeenBy(a db.AuditEntry, sees func(eng string) bool) db.AuditEntry {
	eng, rest, _ := strings.Cut(a.Target, "/")
	switch a.Action {
	case "check.dismiss", "check.restore":
		if !sees(eng) {
			a.Detail = ""
		}
	case "attachment.purge": // acme/F-001/<file>, acme/report/<file>
		if !sees(eng) {
			at, _, _ := strings.Cut(rest, "/")
			a.Target = eng + "/" + at
		}
	}
	return a
}

// structureStop is why a change of the structure stops, for an admin who sees
// the engagements of sees: in another it does not say where. The full error
// goes to the log. The users of a name that are in others are only counted.
// The report sections can stop in several engagements (errors.Join): each is
// said, those of others once.
func (s *Server) structureStop(err error, user string, sees func(eng string) bool) string {
	if all, ok := err.(interface{ Unwrap() []error }); ok {
		var said []string
		for _, err := range all.Unwrap() {
			if why := s.structureStop(err, user, sees); !slices.Contains(said, why) {
				said = append(said, why)
			}
		}
		return strings.Join(said, "; ")
	}
	var used *store.NameInUse
	if errors.As(err, &used) {
		return used.Use.SeenBy(sees).String()
	}
	var at *store.PlaceError
	if !errors.As(err, &at) || sees(at.Eng) {
		return err.Error()
	}
	s.log().Error("structure: a change stops in an engagement the admin does not see", "user", user, "eng", at.Eng, "err", err)
	if errors.Is(at.Err, store.ErrInvalidValue) { // names of the structure, no text of the finding
		return "in another engagement: " + at.Err.Error()
	}
	return "in another engagement: see the server log"
}
