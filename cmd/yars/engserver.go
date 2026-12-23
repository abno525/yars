package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// engServer is the server of an engagement clone, with the login git saved.
type engServer struct {
	client     *http.Client // git's own settings for the server
	base, host string       // http[s]://<host>/git/e/<id>, and <host>
	user, pass string
	// origin is the clone's own URL (it may carry the login), dir the clone
	origin, dir string
}

// errNoOrigin: the clone is not one of /git/e/<id>.
var errNoOrigin = errors.New("this clone's origin is not a YARS engagement (/git/e/<id>)")

// notAsked says that a server gave no answer, and why.
type notAsked struct{ host, reason string }

func (e *notAsked) Error() string { return "could not ask " + e.host + ": " + e.reason }

// askContext is the context of asking a server for at most d; its cause says
// so once the time is up.
func askContext(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(context.Background(), d, fmt.Errorf("no answer within %s", d))
}

// engURL turns an origin URL (http[s]://host[:port]/git/e/<id>[.git]) into
// the engagement's address on its server (without the login a URL may carry)
// and its ID; ok is false for any other URL.
func engURL(origin string) (base, eng string, ok bool) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", false
	}
	id, ok := strings.CutPrefix(strings.TrimSuffix(strings.TrimSuffix(u.Path, "/"), ".git"), "/git/e/")
	if !ok || id == "" || strings.Contains(id, "/") {
		return "", "", false
	}
	out := url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/git/e/" + id}
	return out.String(), id, true
}

// engLoginOf is engServerOf without the HTTP client: it asks git only.
func engLoginOf(ctx context.Context, dir string) (*engServer, error) {
	out, _ := gitCmd(ctx, dir, "config", "--get", "remote.origin.url").Output()
	s := &engServer{origin: strings.TrimSpace(string(out)), dir: dir}
	var ok bool
	if s.base, _, ok =engURL(s.origin); !ok {
		return nil, errNoOrigin
	}
	s.host = strings.TrimPrefix(strings.TrimPrefix(s.base, "http://"), "https://")
	s.host, _, _ = strings.Cut(s.host, "/")
	var err error
	s.user, s.pass, err = gitCredential(ctx, dir, s.origin)
	if ctx.Err() != nil {
		return nil, &notAsked{s.host, context.Cause(ctx).Error()}
	}
	if err != nil {
		return nil, fmt.Errorf("%w for %s; save one for git (a credential helper, then git fetch once; or a Git token in the clone URL)", errNoLogin, s.host)
	}
	return s, nil
}

// engServerOf is the server of the engagement clone at dir. Its error is
// errNoOrigin, errNoLogin (in words for the person) or a *notAsked: what a
// command prints, before what it did not do for it.
func engServerOf(ctx context.Context, dir string) (*engServer, error) {
	s, err := engLoginOf(ctx, dir)
	if err != nil {
		return nil, err
	}
	if s.client, err = gitHTTPClient(ctx, dir, s.origin); err != nil {
		return nil, &notAsked{s.host, err.Error()}
	}
	return s, nil
}

// forgetLogin has git's helper forget a login the server refused, as git
// does after a 401. One in the clone's URL stays.
func (s *engServer) forgetLogin(ctx context.Context) {
	if !loginInURL(s.origin) {
		rejectCredential(ctx, s.dir, s.origin, s.user, s.pass)
	}
}
