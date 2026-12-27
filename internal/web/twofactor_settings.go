package web

import (
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// Two-factor login in Settings: the account's own panel and its pages.

// factorView is the Two-factor login panel of Settings, and its pages: one
// form each (Set up, New codes, Turn off).
type factorView struct {
	On, Unreadable bool
	Kept           bool          // required: no Turn off
	Since          template.HTML // the day it was turned on
	Left, Of       int           // recovery codes
	Codes          string        // new recovery codes, a line each, shown once

	Title, Action, Button string
	Danger                bool
	Key                   []string      // the new key in groups of four (Set up only)
	QR                    template.HTML // the same as a picture for the app
	Setup                 string        // the same, sealed (setupFor)
	Account, Time         string        // Time: the server's clock, UTC
	Error                 string
}

// setupFor is how long a key on the Set up page can be turned on.
const setupFor = 15 * time.Minute

func (s *Server) routesTwoFactor(mux *http.ServeMux) {
	mux.HandleFunc("GET /settings/two-factor", s.factorSetUpPage)
	mux.HandleFunc("POST /settings/two-factor", s.factorSetUp)
	mux.HandleFunc("GET /settings/two-factor/codes", s.factorChangePage(factorCodes))
	mux.HandleFunc("POST /settings/two-factor/codes", s.factorChange(factorCodes, s.factorNewCodes))
	mux.HandleFunc("GET /settings/two-factor/off", s.unlessKept(s.factorChangePage(factorOff)))
	mux.HandleFunc("POST /settings/two-factor/off", s.unlessKept(s.factorChange(factorOff, s.factorTurnOff)))
	mux.HandleFunc("GET /settings/two-factor/recovery", s.factorRecoveryPage)
}

var (
	factorOn    = factorView{Title: "Set up two-factor login", Action: "/settings/two-factor", Button: "Turn on"}
	factorCodes = factorView{Title: "New recovery codes", Action: "/settings/two-factor/codes", Button: "New codes"}
	factorOff   = factorView{Title: "Turn off two-factor login", Action: "/settings/two-factor/off", Button: "Turn off", Danger: true}
)

// factorState is the panel's data.
func (s *Server) factorState(u config.User) (factorView, error) {
	f, on, err := s.Store.DB().TwoFactor(u.Username)
	if err != nil || !on {
		return factorView{}, err
	}
	kept, err := s.factorKept(u)
	if err != nil {
		return factorView{}, err
	}
	left, err := s.Store.DB().RecoveryLeft(u.Username)
	return factorView{On: true, Kept: kept, Unreadable: !s.Auth.Readable(u.Username), Since: day(f.Created), Left: left, Of: auth.RecoveryCodes}, err
}

// renderFactor writes one of the pages; no browser cache keeps it.
func (s *Server) renderFactor(w http.ResponseWriter, r *http.Request, v factorView) {
	// one that is held at the gate has no navigation: it leads nowhere
	u := auth.UserFrom(r.Context())
	p, file := &page{Bare: true, User: u}, "two_factor_first.html"
	held, err := s.Store.NeedsTwoFactor(u)
	if err == nil && !held {
		file = "two_factor.html"
		p, err = s.base(r, "")
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Nav, p.Settings.Factor = "settings", v
	w.Header().Set("Cache-Control", "no-store")
	status := http.StatusOK
	if v.Error != "" {
		status = http.StatusBadRequest
	}
	s.renderStatus(w, status, file, p)
}

// sealSetup is a new key as the Set up form carries it: nothing is stored
// before a code of it was right. It names the account and the time. The text
// of a stored key begins otherwise (auth), so neither stands for the other.
func (s *Server) sealSetup(username, sec string, at time.Time) (string, error) {
	box, err := s.secrets()
	if err != nil {
		return "", err
	}
	return box.Encrypt("setup\n" + username + "\n" + strconv.FormatInt(at.Unix(), 10) + "\n" + sec)
}

// openSetup is the key of a Set up form; false for another account's, one
// older than setupFor and a changed one.
func (s *Server) openSetup(username, setup string) (string, bool) {
	box, err := s.secrets()
	if err != nil {
		return "", false
	}
	plain, err := box.Decrypt(setup)
	if err != nil {
		return "", false
	}
	f := strings.Split(plain, "\n")
	if len(f) != 4 || f[0] != "setup" || f[1] != username {
		return "", false
	}
	at, err := strconv.ParseInt(f[2], 10, 64)
	if err != nil || time.Since(time.Unix(at, 0)) > setupFor {
		return "", false
	}
	return f[3], true
}

// factorSetUpForm shows the Set up page: with the key sec that setup seals,
// or with a new one (sec "").
func (s *Server) factorSetUpForm(w http.ResponseWriter, r *http.Request, sec, setup, msg string) {
	u, now := auth.UserFrom(r.Context()), time.Now()
	if sec == "" {
		var err error
		if sec, err = auth.NewSecret(); err == nil {
			setup, err = s.sealSetup(u.Username, sec, now)
		}
		if err != nil {
			s.fail(w, err)
			return
		}
	}
	v := factorOn
	var err error
	if v.QR, err = qrSVG(auth.KeyURI(sec, u.Username)); err != nil {
		s.fail(w, err)
		return
	}
	v.Setup, v.Account, v.Time, v.Error = setup, u.Username, now.UTC().Format("15:04:05 UTC"), msg
	for i := 0; i < len(sec); i += 4 {
		v.Key = append(v.Key, sec[i:min(i+4, len(sec))])
	}
	s.renderFactor(w, r, v)
}

func (s *Server) factorSetUpPage(w http.ResponseWriter, r *http.Request) {
	if auth.UserFrom(r.Context()).TwoFactor {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	s.factorSetUpForm(w, r, "", "", "")
}

// factorSetUp turns the second factor on: a code of the new key, then the
// password. With one on already nothing changes, or an open session and the
// password would be enough to put another phone in its place.
func (s *Server) factorSetUp(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	if u.TwoFactor {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	setup := r.PostFormValue("setup")
	sec, ok := s.openSetup(u.Username, setup)
	if !ok {
		s.factorSetUpForm(w, r, "", "", "Key expired")
		return
	}
	// not counted as a login try: the key is the sender's own
	step, ok := s.Auth.MatchNew(sec, r.PostFormValue("code"))
	if !ok {
		s.factorSetUpForm(w, r, sec, setup, "Wrong code")
		return
	}
	if err := s.Auth.Confirm(r, r.PostFormValue("password")); err != nil {
		if msg, ok := s.notConfirmed(w, r, err, "Password is wrong"); ok {
			s.factorSetUpForm(w, r, sec, setup, msg)
		}
		return
	}
	codes, err := s.Auth.TurnOn(u, sec, step, sessionOf(r), ownFactor(u, "on"))
	if errors.Is(err, db.ErrTwoFactorOn) { // by another request meanwhile
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	if errors.Is(err, db.ErrAccountChanged) { // reset or disabled meanwhile
		s.factorSetUpForm(w, r, sec, setup, "Password is wrong")
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.showCodes(w, r, codes)
}

// ownFactor is the line in the audit log of a change u makes to their own
// second factor.
func ownFactor(u config.User, detail string) db.Line {
	return db.Line{Actor: u.Username, Action: "user.2fa", Target: u.Username, Detail: detail}
}

// sessionOf is the token of this browser's session.
func sessionOf(r *http.Request) string {
	c, err := r.Cookie(auth.CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// showCodes goes to Settings, which shows the recovery codes once; from the
// gate to a page of their own.
func (s *Server) showCodes(w http.ResponseWriter, r *http.Request, codes []string) {
	s.flash.put(r, "recovery", strings.Join(codes, "\n"))
	to := "/settings#two-factor"
	// the account as this request found it; both pages show the codes
	if held, _ := s.Store.NeedsTwoFactor(auth.UserFrom(r.Context())); held {
		to = "/settings/two-factor/recovery"
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) factorChangePage(v factorView) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.UserFrom(r.Context()).TwoFactor {
			http.Redirect(w, r, "/settings", http.StatusSeeOther)
			return
		}
		s.renderFactor(w, r, v)
	}
}

// factorChange is a change of a second factor that is on: the password, then
// a code of the app or a recovery code, then do. The password comes first, so
// a mistake in it uses no code up. Both count as login tries. do answers only
// when it returns no error.
func (s *Server) factorChange(form factorView, do func(http.ResponseWriter, *http.Request, config.User) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, v := auth.UserFrom(r.Context()), form
		if !u.TwoFactor {
			http.Redirect(w, r, "/settings", http.StatusSeeOther)
			return
		}
		wrong, err := "Password is wrong", s.Auth.Confirm(r, r.PostFormValue("password"))
		if err == nil {
			wrong, err = "Wrong code", s.Auth.ConfirmCode(r, r.PostFormValue("code"))
		}
		if err != nil {
			var ok bool
			if v.Error, ok = s.notConfirmed(w, r, err, wrong); ok {
				s.renderFactor(w, r, v)
			}
			return
		}
		switch err = do(w, r, u); {
		case errors.Is(err, db.ErrAccountChanged): // reset meanwhile
			v.Error = "Password is wrong"
			s.renderFactor(w, r, v)
		case err != nil:
			s.fail(w, err)
		}
	}
}

func (s *Server) factorNewCodes(w http.ResponseWriter, r *http.Request, u config.User) error {
	codes, err := s.Auth.NewCodes(u, ownFactor(u, "new recovery codes"))
	if err == nil {
		s.showCodes(w, r, codes)
	}
	return err
}

func (s *Server) factorTurnOff(w http.ResponseWriter, r *http.Request, u config.User) error {
	_, err := s.Auth.TurnOff(u, sessionOf(r), ownFactor(u, "off"))
	if err == nil {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
	}
	return err
}
