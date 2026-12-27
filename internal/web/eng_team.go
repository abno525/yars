package web

import (
	"cmp"
	"errors"
	"net/http"
	"slices"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/store"
)

// member is a row of the Team panel: an account, its own role, and the one it
// has on the team as it is stored ("" none) and as it is called.
type member struct {
	Name, Account, Role, RoleName string
	CanSet                        bool // the viewer may change its role and remove it
}

// teamLists fills the Team panel's lists: the engagement's team, and, only
// for a viewer who can change the team (v.CanTeam), the accounts that could
// join it. Everyone else gets no account from outside the team.
func (s *Server) teamLists(v *engSettingsView, eng string) error {
	members, err := s.Store.Members(eng)
	if err != nil {
		return err
	}
	users, err := s.Store.DB().Users()
	if err != nil {
		return err
	}
	roles, err := s.Store.DB().TeamRoles(eng)
	if err != nil {
		return err
	}
	for _, u := range users {
		if slices.Contains(members, u.Username) {
			role := roles[u.Username]
			v.Members = append(v.Members, member{Name: u.Username, Account: u.Role, Role: role, RoleName: cmp.Or(memberRoles[role], u.Role),
				CanSet: v.CanTeam && (v.CanLead || role != store.MemberLead)})
		} else if v.CanTeam && !u.Disabled {
			v.Others = append(v.Others, option{Value: u.Username, Label: u.Role})
		}
	}
	return nil
}

// memberRoles are the names of the roles on a team.
var memberRoles = map[string]string{store.MemberReviewer: "Reviewer", store.MemberLead: "Lead"}

func (s *Server) engTeamAdd(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	u, ok, err := s.Auth.Account(r.FormValue("user"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ok {
		http.Error(w, "unknown user", http.StatusBadRequest)
		return
	}
	if err := s.Store.AddMembers(eng, []string{u.Username}, auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/e/"+eng+"/settings", http.StatusSeeOther)
}

// engTeamRole gives a member of the team a role in the engagement, or takes it
// away (""); the store says who may.
func (s *Server) engTeamRole(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	err := s.Store.SetMemberRole(eng, r.FormValue("user"), r.FormValue("role"), auth.UserFrom(r.Context()))
	if errors.Is(err, store.ErrInvalidValue) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/e/"+eng+"/settings", http.StatusSeeOther)
}

func (s *Server) engTeamRemove(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	if _, err := s.Store.Engagement(eng); err != nil {
		s.fail(w, err)
		return
	}
	u := auth.UserFrom(r.Context())
	if err := s.Store.RemoveMember(eng, r.FormValue("user"), u); err != nil {
		s.fail(w, err)
		return
	}
	if !s.Store.CanSee(u, eng) { // an admin who took themselves off
		http.Redirect(w, r, "/engagements", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/e/"+eng+"/settings", http.StatusSeeOther)
}
