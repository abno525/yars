package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/abno525/yars/internal/auth"
)

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, "login.html", &page{Bare: true, loginPart: loginPart{Next: safeNext(r.URL.Query().Get("next"))}})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	// a disabled account gets the same answer as a wrong password
	tok, pending, err := s.Auth.Start(r.FormValue("username"), r.FormValue("password"))
	if err != nil && !errors.Is(err, auth.ErrRefused) {
		s.fail(w, err)
		return
	}
	// the page to go on to: the form's field is the client's, so it is judged
	// again here (safeNext); it goes into no log line
	next := safeNext(r.FormValue("next"))
	if err != nil {
		s.Auth.LogFailedLogin("login", r.FormValue("username"), r)
		// the username stays filled in (never the password)
		form := url.Values{"username": {r.FormValue("username")}}
		p := &page{Bare: true, Error: "Wrong username or password", Form: form, loginPart: loginPart{Next: next}}
		s.showLock(p, r.FormValue("username"))
		s.renderStatus(w, http.StatusUnauthorized, "login.html", p)
		return
	}
	if pending != "" {
		s.setPending(w, pending)
		http.Redirect(w, r, loginPath("/login/code", next), http.StatusSeeOther)
		return
	}
	s.Auth.SetCookie(w, tok)
	if next == "" {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// showLock puts the rest of username's lockout on a login page.
func (s *Server) showLock(p *page, username string) {
	if until, locked := s.Auth.LockedUntil(username); locked {
		left := time.Until(until)
		p.LockLeft, p.LockSecs = lockLeft(left), max(int(left.Round(time.Second).Seconds()), 0)
	}
}

// notConfirmed is what a page says to a signed-in account whose password or
// code auth refused with err: wrong, or while the name is locked out for how
// long. Another error is answered here, and ok is false.
func (s *Server) notConfirmed(w http.ResponseWriter, r *http.Request, err error, wrong string) (msg string, ok bool) {
	if !errors.Is(err, auth.ErrRefused) && !errors.Is(err, auth.ErrMustChange) {
		s.fail(w, err)
		return "", false
	}
	if until, locked := s.Auth.LockedUntil(auth.UserFrom(r.Context()).Username); locked {
		return "Too many attempts, try again in " + lockLeft(time.Until(until)), true
	}
	return wrong, true
}

// lockLeft shows the rest of a lockout as m:ss.
func lockLeft(d time.Duration) string {
	sec := max(int(d.Round(time.Second).Seconds()), 0)
	ss := strconv.Itoa(sec % 60)
	if len(ss) < 2 {
		ss = "0" + ss
	}
	return strconv.Itoa(sec/60) + ":" + ss
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.CookieName); err == nil {
		// a session that goes on keeps its cookie: Log out can be pressed again
		if err := s.Auth.Logout(c.Value); err != nil {
			s.fail(w, err)
			return
		}
	}
	s.Auth.ClearCookie(w)
	http.SetCookie(w, &http.Cookie{Name: lastEngCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.Auth.Secure})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
