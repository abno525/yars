package web

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/abno525/yars/internal/auth"
)

// Two-factor login: the login's second page, which asks for the code.

// pendingCookie holds the login that waits for its code (auth.Start). It
// opens nothing: only the code's page reads it.
const pendingCookie = "yars_login"

func (s *Server) pendingCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: pendingCookie, Value: value, Path: "/login", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: s.Auth.Secure, MaxAge: maxAge}
}

func (s *Server) setPending(w http.ResponseWriter, pending string) {
	http.SetCookie(w, s.pendingCookie(pending, int(auth.PendingFor.Seconds())))
}

// waitingLogin is the login this browser has to give a code for, and its
// account; without one the request is sent to the login page, and the handler
// writes nothing. Nor does it when the account cannot be read: that is answered
// here.
func (s *Server) waitingLogin(w http.ResponseWriter, r *http.Request, next string) (pending, username string, ok bool) {
	if c, err := r.Cookie(pendingCookie); err == nil {
		name, err := s.Auth.Waiting(c.Value)
		if err == nil {
			return c.Value, name, true
		}
		if !errors.Is(err, auth.ErrRefused) {
			s.fail(w, err)
			return "", "", false
		}
	}
	http.Redirect(w, r, loginPath("/login", next), http.StatusSeeOther)
	return "", "", false
}

// renderCode writes the code's page. While the name is locked out the login
// goes on waiting until after the countdown, and its cookie with it.
func (s *Server) renderCode(w http.ResponseWriter, status int, pending, username, next, msg string) {
	p := &page{Bare: true, Error: msg, Form: url.Values{"username": {username}}, Next: next}
	if s.showLock(p, username); p.LockLeft != "" {
		if left := s.Auth.Hold(pending); left > 0 {
			http.SetCookie(w, s.pendingCookie(pending, int(left.Seconds())))
		}
	}
	s.renderStatus(w, status, "login_code.html", p)
}

func (s *Server) loginCodePage(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if pending, name, ok := s.waitingLogin(w, r, next); ok {
		s.renderCode(w, http.StatusOK, pending, name, next, "")
	}
}

func (s *Server) loginCode(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.FormValue("next")) // the client's: judged again, as at the login
	pending, name, ok := s.waitingLogin(w, r, next)
	if !ok {
		return
	}
	tok, _, err := s.Auth.Finish(pending, r.PostFormValue("code"))
	if err != nil && !errors.Is(err, auth.ErrRefused) {
		s.fail(w, err)
		return
	}
	if err != nil {
		s.Auth.LogFailedLogin("login", name, r)
		s.renderCode(w, http.StatusUnauthorized, pending, name, next, "Wrong code")
		return
	}
	http.SetCookie(w, s.pendingCookie("", -1))
	s.Auth.SetCookie(w, tok)
	if next == "" {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}
