package web

import (
	"errors"
	"net/http"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// Required two-factor login: the gate in front of every page, the page with
// the recovery codes behind it, and the setting in Admin › Users.

// twoFactorGate lets an account that has to set up two-factor login reach
// only the Set up page and Log out. It asks at every request, so a session
// that is open when an admin requires it is held too. A temporary password
// comes first (mustChangeGate): that gate's page is let through here.
func (s *Server) twoFactorGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := auth.UserFrom(r.Context())
		if u.MustChange || r.URL.Path == "/settings/two-factor" || (r.Method == http.MethodPost && r.URL.Path == "/logout") {
			next.ServeHTTP(w, r)
			return
		}
		need, err := s.Store.NeedsTwoFactor(u)
		if err != nil {
			s.fail(w, err)
			return
		}
		if need {
			sendFirst(w, r, "/settings/two-factor", "Set up two-factor login first")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// factorRecoveryPage shows the recovery codes once to an account that had to
// set it up, before it goes on.
func (s *Server) factorRecoveryPage(w http.ResponseWriter, r *http.Request) {
	codes := s.flash.take(r, "recovery")
	if codes == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	p := &page{Bare: true, User: auth.UserFrom(r.Context())}
	p.Settings.Factor.Codes = codes
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, "two_factor_recovery.html", p)
}

// factorKept reports whether u may not turn two-factor login off. A key the
// server cannot read (a backup without its key file) may go: u sets up a new
// one at once, and would else live on recovery codes alone.
func (s *Server) factorKept(u config.User) (bool, error) {
	kept, err := s.Store.RequiresTwoFactor(u)
	return kept && s.Auth.Readable(u.Username), err
}

// unlessKept is next for an account that may turn two-factor login off.
func (s *Server) unlessKept(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		kept, err := s.factorKept(auth.UserFrom(r.Context()))
		switch {
		case err != nil:
			s.fail(w, err)
		case kept && r.Method == http.MethodPost:
			http.Error(w, "Two-factor login is required", http.StatusForbidden)
		case kept:
			http.Redirect(w, r, "/settings", http.StatusSeeOther)
		default:
			next(w, r)
		}
	}
}

// factorRules are the choices of Require two-factor login, the setting ticked.
func (s *Server) factorRules() ([]option, error) {
	v, err := s.Store.TwoFactorRule()
	admins := "Admins, directors, leads"
	if s.flow().Simple {
		admins = "Admins"
	}
	return []option{
		{Value: store.FactorOff, Label: "Off", On: v == store.FactorOff},
		{Value: store.FactorAdmins, Label: admins, On: v == store.FactorAdmins},
		{Value: store.FactorAll, Label: "Everyone", On: v == store.FactorAll},
	}, err
}

// factorRuleSave stores it (Store.SetTwoFactorRule, which writes the audit
// row).
func (s *Server) factorRuleSave(w http.ResponseWriter, r *http.Request) {
	err := s.Store.SetTwoFactorRule(r.FormValue("two_factor"), auth.UserFrom(r.Context()))
	switch {
	case errors.Is(err, store.ErrOwnFactorFirst):
		s.usersPage(w, r, http.StatusBadRequest, usersAdmin{FactorErr: "Set up your own first"})
	case errors.Is(err, store.ErrInvalidValue):
		http.Error(w, "two_factor is off, admins or all", http.StatusBadRequest)
	case err != nil:
		s.fail(w, err)
	default:
		http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
	}
}
