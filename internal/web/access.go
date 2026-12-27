package web

import (
	"errors"
	"net/http"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// What still refuses, beside store.ErrNotFound.
var (
	errNoSession   = errors.New("the session has ended")
	errNewPassword = errors.New("a new password is to be set")
	errTwoFactor   = errors.New("two-factor login is to be set up")
)

// still is what the gates in front of every handler ask (the session, a
// temporary password, a second factor that is required, the team of eng;
// "" = none), asked again in a request that takes long: the account as it is
// now, or why it may not go on.
func (s *Server) still(r *http.Request, eng string) (config.User, error) {
	u, err := s.Auth.Still(r)
	switch {
	case errors.Is(err, auth.ErrRefused):
		return config.User{}, errNoSession
	case err != nil:
		return config.User{}, err
	case u.MustChange:
		return config.User{}, errNewPassword
	}
	if need, err := s.Store.NeedsTwoFactor(u); err != nil {
		return config.User{}, err
	} else if need {
		return config.User{}, errTwoFactor
	}
	if eng != "" && !s.Store.CanSee(u, eng) {
		return config.User{}, store.ErrNotFound
	}
	return u, nil
}

// signedOut answers still's own refusals, and reports whether err is one.
func signedOut(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, errNoSession):
		http.Error(w, "Session expired", http.StatusUnauthorized)
	case errors.Is(err, errNewPassword):
		http.Error(w, "Set a new password first", http.StatusForbidden)
	case errors.Is(err, errTwoFactor):
		http.Error(w, "Set up two-factor login first", http.StatusForbidden)
	default:
		return false
	}
	return true
}

// teamGate answers 404 for an engagement the user is not on the team of
// (directors and admins see all), as if it did not exist. A router finds the
// engagement in the address, the same kind that picks the handler behind the
// gate, so the two never read one address in two ways.
func (s *Server) teamGate(next http.Handler) http.Handler {
	ask := func(engOf func(*http.Request) string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// an invalid id names no engagement: its handler rejects it
			if eng := engOf(r); store.ValidID(eng) && !s.Store.CanSee(auth.UserFrom(r.Context()), eng) {
				http.NotFound(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	ofPath := ask(func(r *http.Request) string { return r.PathValue("eng") })
	gate := http.NewServeMux()
	gate.Handle("/e/{eng}", ofPath)
	gate.Handle("/e/{eng}/{rest...}", ofPath)
	gate.Handle("/events", ask(func(r *http.Request) string { return r.URL.Query().Get("eng") }))
	gate.Handle("/", next)
	return gate
}
