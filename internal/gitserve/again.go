package gitserve

import (
	"net/http"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// again asks once more whether a request that was let in may go on: its body can
// take as long as bytes arrive, and a push waits for its repository's lock. The
// token is still valid, or the password is still the one that logged in as u
// and no second factor is missing now; the account is enabled and still
// reaches eng. It returns the account as it is now, or false after it answered
// as a new request would be answered. A password is not checked again: that is
// no login attempt, and bcrypt is slow.
func (s *Server) again(w http.ResponseWriter, name, pw string, u config.User, tok *db.TokenInfo, eng string) (config.User, bool) {
	var now config.User
	var err error
	if tok != nil {
		var info db.TokenInfo
		if now, info, err = s.Tokens.Lookup(pw, db.TokenGit); err == nil && info.ID != tok.ID {
			err = auth.ErrRefused
		}
	} else {
		var ok bool
		switch now, ok = s.Auth.Lookup(name); {
		case !ok || now.PasswordHash != u.PasswordHash:
			err = auth.ErrRefused
		case now.MustChange:
			err = auth.ErrMustChange
		case now.TwoFactor:
			err = auth.ErrTwoFactor
		case s.NeedsTwoFactor != nil && s.NeedsTwoFactor(now):
			err = auth.ErrSetUpTwoFactor
		}
	}
	if err != nil {
		refuseLogin(w, err)
		return now, false
	}
	if eng != "" && s.CanSee != nil && !s.CanSee(now, eng) {
		noEngagement(w)
		return now, false
	}
	return now, true
}

// refuseLogin answers a login that err refuses: what the account has to do
// first, else that a login is needed.
func refuseLogin(w http.ResponseWriter, err error) {
	if err == auth.ErrMustChange || err == auth.ErrTwoFactor || err == auth.ErrSetUpTwoFactor {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="yars", charset="UTF-8"`)
	http.Error(w, "authentication required", http.StatusUnauthorized)
}
