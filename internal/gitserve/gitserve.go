// Package gitserve gives out each engagement's repository, at /git/e/<id>, over
// git smart HTTP (git http-backend) behind YARS accounts: to clone and to
// fetch. Nothing is pushed: every commit is one of the store's. The main
// repository, with the settings, is given to nobody. The package also puts the
// repositories in order when the server starts.
package gitserve

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
)

// DefaultMaxBody is the largest request body accepted: the list of commits a
// clone has and wants, 50 bytes for each.
const DefaultMaxBody = 32 << 20

// What a git client shows who works as with an earlier version: NoPush answers
// a push, NoMain a clone or a pull of everything at once.
const (
	NoPush = "YARS takes no pushes: make the change on the website or over MCP"
	NoMain = "each engagement is cloned alone: /git/e/<id>"
)

type Server struct {
	Repo *gitrepo.Repo // the main repository, whose folder has the engagements'
	Auth *auth.Auth
	// Tokens, when set, accepts git tokens (kind git) in place of the
	// password; a token limited to engagements reaches only those.
	Tokens *auth.Tokens
	// CanSee, when set, decides who may reach an engagement's repo (its
	// team, directors, admins); others get 404.
	CanSee func(u config.User, eng string) bool
	// NeedsTwoFactor, when set, reports whether u has to set two-factor login
	// up first: its password is refused with that, a token goes on working.
	NeedsTwoFactor func(u config.User) (bool, error)
	// MaxBody caps the body of a git request, with or without a length; each
	// is spooled to a temporary file before git starts. 0 = DefaultMaxBody.
	MaxBody int64
	// IdleTimeout is how long a git request may send nothing while its body
	// is read, and take nothing while its answer is written, before it is
	// cut (408 for a body). A body or an answer that keeps moving is never
	// cut. 0 = DefaultIdleTimeout.
	IdleTimeout time.Duration
	// Logger takes what git http-backend and its CGI wrapper write to
	// stderr, a line each, and the server's own; nil writes none.
	Logger *slog.Logger

	mu      sync.Mutex
	cache   map[string]cached
	flights map[string]*flight // credential checks running, keyed as cache
}

type cached struct {
	user config.User
	exp  time.Time
}

// flight is one credential check in progress; done closes when u and err
// are set.
type flight struct {
	done chan struct{}
	u    config.User
	err  error
}

// DropOldSetup takes away what a server that took pushes and gave out the main
// repository left in the data folder: the pre-receive hook of each repository,
// which runs a command that is gone, the settings that let git take a push into
// a work tree, and the views of the main repository that accounts cloned. A
// hook that is not YARS's stays, with the settings beside it, and so does
// what is no view. Run it on start.
func DropOldSetup(main *gitrepo.Repo) error {
	views := filepath.Join(main.Dir, ".yars", "views")
	if fi, err := os.Lstat(views); err == nil && fi.IsDir() {
		ents, err := os.ReadDir(views)
		if err != nil {
			return err
		}
		for _, e := range ents {
			// a view's name is 16 bytes in hex; a link is no folder here
			if e.IsDir() && len(e.Name()) == 32 && strings.Trim(e.Name(), "0123456789abcdef") == "" {
				if err := os.RemoveAll(filepath.Join(views, e.Name())); err != nil {
					return err
				}
			}
		}
		os.Remove(views) // it stays when something else is in it
	}
	dirs := []string{main.Dir}
	ents, _ := os.ReadDir(filepath.Join(main.Dir, "engagements"))
	for _, e := range ents {
		if store.ValidID(e.Name()) {
			dirs = append(dirs, filepath.Join(main.Dir, "engagements", e.Name()))
		}
	}
	for _, dir := range dirs {
		hook := filepath.Join(dir, ".git", "hooks", "pre-receive")
		if b, err := os.ReadFile(hook); err != nil || !strings.Contains(string(b), " hook pre-receive --data ") {
			continue // none, or somebody's own
		}
		r := &gitrepo.Repo{Dir: dir}
		for _, key := range []string{"http.receivepack", "receive.denyCurrentBranch", "receive.denyNonFastForwards", "receive.denyDeletes", "receive.fsckObjects", "core.hooksPath"} {
			if err := r.UnsetConfig(key); err != nil {
				return err
			}
		}
		// last: a start that is cut off before finds it, and does the rest
		if err := os.Remove(hook); err != nil {
			return err
		}
	}
	return nil
}

// RestoreTrees puts the main repo's and every engagement repo's work tree
// back to HEAD: a change that was cut off, or an edit by hand that nobody
// committed, leaves a tree that is not HEAD. Only tracked files are
// put back; what a stop left untracked is CleanLeftovers' to remove. A
// repository without a commit is left as it is. Run it on start, before the
// config is loaded or anything is committed.
func RestoreTrees(main *gitrepo.Repo) error {
	if _, err := main.RestoreHead(); err != nil {
		return err
	}
	ents, _ := os.ReadDir(filepath.Join(main.Dir, "engagements"))
	for _, e := range ents {
		if !store.ValidID(e.Name()) {
			continue
		}
		r, err := gitrepo.Open(filepath.Join(main.Dir, "engagements", e.Name()))
		if err != nil {
			continue // not a repository of its own
		}
		if _, err := r.RestoreHead(); err != nil {
			return err
		}
	}
	return nil
}

// RemoveStaleLocks removes git's stale lock files (gitrepo.RemoveStaleLocks)
// from the main repository and every engagement's, and returns what it removed
// for the log (Eng "" is the main repository). waiting is told the engagement
// it waits for. The error names what is left in any of them; it goes on to the
// next one. Run it on start, before RestoreTrees.
func RemoveStaleLocks(main *gitrepo.Repo, stale time.Duration, waiting func(eng string)) ([]Cleaned, error) {
	var out []Cleaned
	var left []error
	remove := func(eng, dir string) {
		n, err := gitrepo.RemoveStaleLocks(dir, stale, func() { waiting(eng) })
		if n > 0 {
			out = append(out, Cleaned{Eng: eng, N: n})
		}
		if err != nil {
			left = append(left, err)
		}
	}
	remove("", main.Dir)
	ents, _ := os.ReadDir(filepath.Join(main.Dir, "engagements"))
	for _, e := range ents {
		if !store.ValidID(e.Name()) {
			continue
		}
		remove(e.Name(), filepath.Join(main.Dir, "engagements", e.Name()))
	}
	return out, errors.Join(left...)
}

// Cleaned is what CleanLeftovers or RemoveStaleLocks removed from one
// repository.
type Cleaned struct {
	Eng string
	N   int // files; an empty folder is removed and not counted
}

// CleanLeftovers removes, from the findings folder of every engagement
// repository, what no commit holds. YARS writes a finding's files and then
// commits them: a stop in between leaves a new finding's folder or a new
// attachment behind, and every read would take it for real (a changed
// tracked file is put back by RestoreTrees). It returns what it removed, per
// engagement, for the log: counts only, a folder's name holds a title.
//
// Only the start of yars serve calls it, after RestoreTrees and before
// anything is read or written, and never while another server runs on the
// data folder: that server's files between write and commit look the same.
// The main repository is never cleaned: its root holds the database, the
// accounts and the key, all untracked.
func CleanLeftovers(main *gitrepo.Repo) ([]Cleaned, error) {
	var out []Cleaned
	ents, _ := os.ReadDir(filepath.Join(main.Dir, "engagements"))
	for _, e := range ents {
		if !store.ValidID(e.Name()) {
			continue
		}
		r, err := gitrepo.Open(filepath.Join(main.Dir, "engagements", e.Name()))
		if err != nil {
			continue // not a repository of its own: never the main one's files
		}
		n, err := r.CleanUntracked("findings")
		if err != nil {
			return out, err
		}
		if n > 0 {
			out = append(out, Cleaned{Eng: e.Name(), N: n})
		}
	}
	return out, nil
}

// engRepo opens engagements/<id> when it is a repository of its own.
func (s *Server) engRepo(id string) (*gitrepo.Repo, bool) {
	if !store.ValidID(id) {
		return nil, false
	}
	r, err := gitrepo.Open(filepath.Join(s.Repo.Dir, "engagements", id))
	return r, err == nil
}

// check verifies Basic credentials, caching successes for 10 minutes so git's
// several requests per operation don't each pay for bcrypt. A cached login
// still needs the account to exist with the same password hash and without a
// second factor, and uses the account's current role.
func (s *Server) check(user, pw string) (config.User, error) {
	h := sha256.Sum256([]byte(user + ":" + pw))
	key := hex.EncodeToString(h[:])
	s.mu.Lock()
	if s.cache == nil {
		s.cache = map[string]cached{}
	}
	c, ok := s.cache[key]
	s.mu.Unlock()
	if ok && time.Now().Before(c.exp) {
		cur, found, err := s.Auth.Account(user)
		if err != nil {
			return config.User{}, err
		}
		if found && cur.PasswordHash == c.user.PasswordHash && !cur.TwoFactor {
			return cur, nil
		}
		s.mu.Lock()
		delete(s.cache, key)
		s.mu.Unlock()
	}
	// a miss: expired logins leave the cache
	now := time.Now()
	s.mu.Lock()
	for k, c := range s.cache {
		if !now.Before(c.exp) {
			delete(s.cache, k)
		}
	}
	s.mu.Unlock()
	return s.checkOnce(key, user, pw)
}

// checkOnce checks credentials once for all the requests that bring the
// same ones (key) while the check runs, and caches a success: git's first
// requests of a clone come at once, and as many login attempts in flight
// would pass the lockout's limit and be refused. Only a pass is
// shared: a refused request checks again on its own, so wrong passwords
// count as before.
func (s *Server) checkOnce(key, user, pw string) (config.User, error) {
	s.mu.Lock()
	if f, ok := s.flights[key]; ok {
		s.mu.Unlock()
		<-f.done
		if f.err != auth.ErrRefused {
			return f.u, f.err
		}
		u, err := s.Auth.CheckErr(user, pw)
		if err == nil {
			s.mu.Lock()
			s.cache[key] = cached{u, time.Now().Add(10 * time.Minute)}
			s.mu.Unlock()
		}
		return u, err
	}
	if s.flights == nil {
		s.flights = map[string]*flight{}
	}
	// refused until the check says otherwise (a panic in it too)
	f := &flight{done: make(chan struct{}), err: auth.ErrRefused}
	s.flights[key] = f
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if f.err == nil {
			s.cache[key] = cached{f.u, time.Now().Add(10 * time.Minute)}
		}
		delete(s.flights, key)
		s.mu.Unlock()
		close(f.done)
	}()
	f.u, f.err = s.Auth.CheckErr(user, pw)
	return f.u, f.err
}

// route maps a request path below /git/e/ to the engagement and its repository.
func (s *Server) route(p string) (r *gitrepo.Repo, eng string, ok bool) {
	eng, _, _ = strings.Cut(strings.TrimPrefix(p, "/git/e/"), "/")
	r, ok = s.engRepo(eng)
	return r, eng, ok
}

// noEngagement answers for an engagement that does not exist and for one the
// account is not on alike: a login tells nobody which engagements there are.
func noEngagement(w http.ResponseWriter) {
	http.Error(w, "no such engagement, or you are not on its team", http.StatusNotFound)
}

// routeWord is the route of a git request as its log line names it: one of
// a few fixed words for the kind of request, never the path (the engagement
// has its own field).
func routeWord(p string) string {
	switch {
	case strings.HasSuffix(p, "/info/refs"):
		return "git info/refs"
	case strings.HasSuffix(p, "/git-upload-pack"):
		return "git upload-pack"
	case strings.HasSuffix(p, "/git-receive-pack"):
		return "git receive-pack"
	case strings.HasSuffix(p, "/HEAD"):
		return "git HEAD"
	case strings.Contains(p, "/objects/"):
		return "git objects"
	}
	return "git -"
}

// Handler serves /git/e/<id>/... via git http-backend.
func (s *Server) Handler() http.Handler {
	gitPath, gitErr := exec.LookPath("git")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the request's log line: a fixed word for the kind of request, then
		// who asks and the engagement once they are known. The name a refused
		// request gave is a client's text and stays out of it.
		rq := logs.RequestFrom(r.Context())
		rq.SetRoute(routeWord(r.URL.Path))
		// authenticate first: without a login nothing reveals which
		// engagements exist
		name, pw, ok := r.BasicAuth()
		var u config.User
		var tok *db.TokenInfo
		err := auth.ErrRefused
		switch {
		case !ok: // no bcrypt for requests without credentials
		case s.Tokens != nil && strings.HasPrefix(pw, "yars_"):
			var info db.TokenInfo
			var owner config.User
			owner, info, err = s.Tokens.Lookup(pw, db.TokenGit)
			if (err == nil || err == auth.ErrMustChange) && info.User != name {
				err = auth.ErrRefused // the token's own account only
			}
			u, tok = owner, &info
		default:
			if u, err = s.check(name, pw); err == auth.ErrRefused {
				// a wrong password over git is a failed login too
				s.Auth.LogFailedLogin("git login", name, r)
			}
		}
		if err != nil {
			s.refuseLogin(w, r, err)
			return
		}
		rq.SetUser(u.Username)
		if tok != nil {
			rq.SetToken(tok.ID)
		} else if err := s.factorFirst(u); err != nil {
			// asked for each request, never kept with the login: an admin can
			// require it while git's password is in the cache
			s.refuseLogin(w, r, err)
			return
		}
		if p := r.URL.Path; !strings.HasPrefix(p, "/git/e/") {
			switch {
			case !strings.HasPrefix(p+"/", "/git/yars/"): // the main repository's old address
				http.NotFound(w, r)
			case isPush(r):
				http.Error(w, NoPush, http.StatusForbidden)
			default:
				http.Error(w, NoMain, http.StatusNotFound)
			}
			return
		}
		repo, eng, ok := s.route(r.URL.Path)
		if !ok {
			noEngagement(w)
			return
		}
		rq.SetTarget(eng, "") // an engagement that exists
		if s.CanSee != nil && !s.CanSee(u, eng) {
			noEngagement(w)
			return
		}
		if tok != nil && !tok.AllowsEng(eng) {
			http.Error(w, "this token is not valid for this repository", http.StatusForbidden)
			return
		}
		if isPush(r) { // before its body is read
			http.Error(w, NoPush, http.StatusForbidden)
			return
		}
		if gitErr != nil {
			http.Error(w, "git not available", http.StatusInternalServerError)
			return
		}
		env := []string{
			"GIT_PROJECT_ROOT=" + repo.Dir,
			"GIT_HTTP_EXPORT_ALL=1",
			// a push does not come this far; git itself would refuse it too,
			// whatever the repository's own settings say
			"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.receivepack", "GIT_CONFIG_VALUE_0=false",
		}
		// what git http-backend writes to stderr, and the CGI wrapper's own
		// errors, are lines of the service log
		stderr := logs.NewLineWriter(s.Logger, slog.LevelWarn, "git http-backend", slog.String("eng", eng), slog.String("user", u.Username))
		defer stderr.Flush()
		h := &cgi.Handler{
			Path:       gitPath,
			Root:       "/git/e/" + eng,
			Args:       []string{"http-backend"},
			Dir:        repo.Dir,
			Env:        env,
			InheritEnv: []string{"PATH", "HOME", "TMPDIR"},
			Logger:     slog.NewLogLogger(logs.StdHandler(s.Logger, "git http-backend: CGI error"), slog.LevelWarn),
			Stderr:     stderr,
		}
		// don't leak the password into git's environment (HTTP_AUTHORIZATION)
		r2 := r.Clone(r.Context())
		r2.Header.Del("Authorization")
		idle := s.idle()
		rc := http.NewResponseController(w)
		if r2.Method == http.MethodPost {
			// every body is read whole into a temporary file before git starts:
			// a client that stops sending holds no process. (A body without a
			// length must be spooled anyway: git sends one bigger than its
			// http.postBuffer chunked, and net/http/cgi refuses chunked bodies.)
			limit := s.MaxBody
			if limit <= 0 {
				limit = DefaultMaxBody
			}
			tooBigMsg := fmt.Sprintf("request body over %d MiB", limit>>20)
			if r2.ContentLength > limit {
				http.Error(w, tooBigMsg, http.StatusRequestEntityTooLarge)
				return
			}
			// the read deadline moves ahead with each read: a body on a slow
			// line goes on as long as bytes arrive. After a whole body it is
			// lifted (git may work for long); after a failed read it stays
			// and the body is closed, so net/http answers and drops the
			// connection instead of waiting for the rest
			body := &idleReader{r: http.MaxBytesReader(w, r2.Body, limit), idle: idle, set: rc.SetReadDeadline}
			f, err := spool(body)
			if err != nil {
				r2.Body.Close()
				var tooBig *http.MaxBytesError
				var ne net.Error
				switch {
				case errors.As(err, &tooBig):
					http.Error(w, tooBigMsg, http.StatusRequestEntityTooLarge)
				case errors.As(err, &ne) && ne.Timeout():
					// said to the client (git: RPC failed; HTTP 408) and in the log
					logs.Or(s.Logger).Warn("git: a request body stalled and was cut off", "eng", eng, "user", u.Username, "bytes", body.n, "idle", idle.String())
					http.Error(w, fmt.Sprintf("no data for %s: the request was cut off", idle), http.StatusRequestTimeout)
				default:
					http.Error(w, "could not read the request body", http.StatusBadRequest)
				}
				return
			}
			rc.SetReadDeadline(time.Time{}) // an error: not a net/http connection (tests)
			defer func() { f.Close(); os.Remove(f.Name()) }()
			r2.Body, r2.ContentLength, r2.TransferEncoding = f, body.n, nil
			// the body can have taken long: what let the request in is asked again
			if !s.again(w, r, name, pw, u, tok, eng) {
				return
			}
		}
		// an answer is written under an idle deadline too: a client that stops
		// reading ends the request. The last of it is flushed after this
		// handler returns, within the same time.
		out := &idleWriter{ResponseWriter: w, rc: rc, idle: idle}
		defer func() { rc.SetWriteDeadline(time.Now().Add(idle)) }()
		h.ServeHTTP(out, r2)
	})
}

// spool copies a request body to a temporary file (0600) and returns it
// rewound; after an error no file is left.
func spool(body io.Reader) (*os.File, error) {
	f, err := os.CreateTemp("", "yars-git-body-*")
	if err != nil {
		return nil, err
	}
	if _, err = io.Copy(f, body); err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}

// isPush reports whether r is part of a push (receive-pack). Of several
// service parameters git takes the last: any one of them counts.
func isPush(r *http.Request) bool {
	return strings.HasSuffix(r.URL.Path, "/git-receive-pack") ||
		strings.HasSuffix(r.URL.Path, "/info/refs") && slices.Contains(r.URL.Query()["service"], "git-receive-pack")
}
