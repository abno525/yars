package web

import (
	"errors"
	"net/http"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// An account with a temporary password (an admin's Add user or Reset
// password) sets a new one before anything else.

func (s *Server) routesPassword(mux *http.ServeMux) {
	mux.HandleFunc("GET /password", s.passwordPage)
	mux.HandleFunc("POST /password", s.passwordSet)
}

// mustChangeGate lets an account with a temporary password reach only the
// set-password page and Log out: a page leads there, an htmx request is
// sent there (HX-Redirect), anything else is refused.
func (s *Server) mustChangeGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !auth.UserFrom(r.Context()).MustChange || r.URL.Path == "/password" || (r.Method == http.MethodPost && r.URL.Path == "/logout") {
			next.ServeHTTP(w, r)
			return
		}
		sendFirst(w, r, "/password", "Set a new password first")
	})
}

// sendFirst answers a request that a gate holds back: a page goes to path, an
// htmx request is sent there, anything else is refused with msg.
func sendFirst(w http.ResponseWriter, r *http.Request, path, msg string) {
	switch {
	case r.Header.Get("HX-Request") == "true":
		w.Header().Set("HX-Redirect", path)
		http.Error(w, msg, http.StatusForbidden)
	case r.Method == http.MethodGet && r.URL.Path != "/events":
		http.Redirect(w, r, path, http.StatusSeeOther)
	default:
		http.Error(w, msg, http.StatusForbidden)
	}
}

func (s *Server) passwordPage(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	if !u.MustChange {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, "password.html", &page{Bare: true, User: u})
}

func (s *Server) passwordSet(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	if !u.MustChange {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	pw := r.FormValue("new")
	msg := passwordProblem(pw, r.FormValue("repeat"))
	if msg == "" && s.Auth.Verify(u.Username, pw) {
		msg = "Choose a password other than the temporary one"
	}
	if msg != "" {
		s.renderStatus(w, http.StatusBadRequest, "password.html", &page{Bare: true, User: u, Error: msg})
		return
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.fail(w, err)
		return
	}
	// every session of the account ends (the temporary one too); this
	// browser signs in again with the new password
	err = s.Store.SetOwnPassword(hash, u)
	if errors.Is(err, db.ErrAccountChanged) { // reset again meanwhile, which ended this session
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.signInAgain(w, u, hash)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// signInAgain gives this browser a new session after u stored a password of
// their own (its hash), which ended every session. It asks for no code: u is
// the account as the request found it, signed in. One that was changed
// meanwhile (an admin's reset) gets none ("") and is sent to the login.
func (s *Server) signInAgain(w http.ResponseWriter, u config.User, hash string) (session string) {
	u.PasswordHash = hash
	tok, err := s.Auth.StartSession(u)
	if err != nil {
		return ""
	}
	s.Auth.SetCookie(w, tok)
	return tok
}
