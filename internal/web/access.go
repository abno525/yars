package web

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// engOf is the engagement a request is about: the {eng} of /e/{eng}/…, or
// the eng parameter of the event stream ("" = none). It reads the path as
// http.ServeMux does, each segment decoded by itself: /%65/{eng} is /e/{eng}.
func engOf(r *http.Request) string {
	first, rest, ok := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	if ok && pathSegment(first) == "e" {
		seg, _, _ := strings.Cut(rest, "/")
		return pathSegment(seg)
	}
	if r.URL.Path == "/events" {
		return r.URL.Query().Get("eng")
	}
	return ""
}

// pathSegment is a segment of an escaped path, decoded; one that cannot be
// decoded stays as it is.
func pathSegment(s string) string {
	if d, err := url.PathUnescape(s); err == nil {
		return d
	}
	return s
}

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
	u, ok := s.Auth.Still(r)
	switch {
	case !ok:
		return config.User{}, errNoSession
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
// (directors and admins see all), as if it did not exist.
func (s *Server) teamGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// an invalid id names no engagement: its handler rejects it as before
		if eng := engOf(r); store.ValidID(eng) && !s.Store.CanSee(auth.UserFrom(r.Context()), eng) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
