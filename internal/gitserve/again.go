package gitserve

import (
	"net/http"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
)

// again asks once more whether a request that was let in may go on: its body can
// take as long as bytes arrive. The token is still valid, or the password is
// still the one that logged in as u and no second factor is missing now; the
// account is enabled and still reaches eng. It returns false after it answered
// as a new request would be answered. A password is not checked again: that is
// no login attempt, and bcrypt is slow.
func (s *Server) again(w http.ResponseWriter, r *http.Request, name, pw string, u config.User, tok *db.TokenInfo, eng string) bool {
	var now config.User
	var err error
	if tok != nil {
		var info db.TokenInfo
		if now, info, err = s.Tokens.Lookup(pw, db.TokenGit); err == nil && info.ID != tok.ID {
			err = auth.ErrRefused
		}
	} else {
		var ok bool
		switch now, ok, err = s.Auth.Account(name); {
		case err != nil:
		case !ok || now.PasswordHash != u.PasswordHash:
			err = auth.ErrRefused
		case now.MustChange:
			err = auth.ErrMustChange
		case now.TwoFactor:
			err = auth.ErrTwoFactor
		default:
			err = s.factorFirst(now)
		}
	}
	if err != nil {
		s.refuseLogin(w, r, err)
		return false
	}
	if s.CanSee != nil && !s.CanSee(now, eng) {
		noEngagement(w)
		return false
	}
	return true
}

// factorFirst is why the password of u opens nothing yet: ErrSetUpTwoFactor for
// an account that has to set two-factor login up first.
func (s *Server) factorFirst(u config.User) error {
	if s.NeedsTwoFactor == nil {
		return nil
	}
	need, err := s.NeedsTwoFactor(u)
	if err == nil && need {
		err = auth.ErrSetUpTwoFactor
	}
	return err
}

// refuseLogin answers a login that err refuses: what the account has to do
// first, or that a login is needed. Any other err is the server's failure: git
// asks for no other password then, and the cause is in the log.
func (s *Server) refuseLogin(w http.ResponseWriter, r *http.Request, err error) {
	switch err {
	case auth.ErrMustChange, auth.ErrTwoFactor, auth.ErrSetUpTwoFactor:
		http.Error(w, err.Error(), http.StatusForbidden)
	case auth.ErrRefused:
		w.Header().Set("WWW-Authenticate", `Basic realm="yars", charset="UTF-8"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
	default:
		logs.Or(s.Logger).Error("git: a login is not checked", "req", logs.ReqID(r.Context()), "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	}
}
