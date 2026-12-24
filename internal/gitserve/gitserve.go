// Package gitserve exposes the data repos over git smart HTTP (git
// http-backend) behind YARS accounts, and installs the pre-receive hook that
// enforces the push rules: the main repo at /git/yars (settings plus every
// engagement as a submodule; an account that does not see all of them may get
// a view of it, Server.View) and each engagement's own repo at /git/e/<id>.
package gitserve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/policy"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
)

// RepoName is the fixed name in the clone URL: http(s)://host/git/yars.
const RepoName = "yars"

// DefaultMaxBody is the largest request body (a push) accepted.
const DefaultMaxBody = 2 << 30

// LintMaxBody caps a posted finding (POST /git/e/<id>/lint).
const LintMaxBody = 1 << 20

// lintReadTimeout bounds reading a posted finding: /git/ has no read
// deadline (pushes take long), but a finding is at most LintMaxBody.
var lintReadTimeout = 60 * time.Second

type Server struct {
	Repo *gitrepo.Repo
	Auth *auth.Auth
	// HookCmd is the command line the pre-receive hook execs (empty = no hook).
	HookCmd string
	// InheritEnv names extra environment variables passed to git and the
	// hook (e.g. the AI key variable, so AI rules also run on pushes).
	InheritEnv []string
	// Sync, when set, brings the main repo's engagement pointers up to date;
	// it runs before the main repo is fetched.
	Sync func() error
	// Invalidate, when set, is told after every push which repo it went to
	// (an engagement id, "" for the main repo), so cached HEADs are dropped.
	Invalidate func(eng string)
	// Receive, when set, wraps each push (eng "" = the main repo): it must
	// call serve (git receiving the push as u) once, and can hold off
	// other writes meanwhile and tell what the push changed.
	Receive func(eng string, u config.User, serve func())
	// Tokens, when set, accepts git tokens (kind git) in place of the
	// password: a read-only token can fetch but not push, and a token
	// limited to engagements reaches only those (not the main repo).
	Tokens *auth.Tokens
	// CanSee, when set, decides who may reach an engagement's repo (its
	// team, directors, admins); others get 404.
	CanSee func(u config.User, eng string) bool
	// NeedsTwoFactor, when set, reports whether u has to set two-factor login
	// up first: its password is refused with that, a token goes on working.
	NeedsTwoFactor func(u config.User) bool
	// View, when set, is the repository u gets for the main one (nil: the
	// main one itself). refresh: a clone or a fetch begins.
	View func(u config.User, refresh bool) (*gitrepo.Repo, error)
	// MaxBody caps the body of a git request (a push, a fetch), with or
	// without a length; each is spooled to a temporary file before git
	// starts. 0 = DefaultMaxBody.
	MaxBody int64
	// IdleTimeout is how long a git request may send nothing while its body
	// is read, and take nothing while its answer is written, before it is
	// cut (408 for a body). A body or an answer that keeps moving is never
	// cut. 0 = DefaultIdleTimeout.
	IdleTimeout time.Duration
	// Lint, when set, answers POST /git/e/<id>/lint: it checks a posted
	// finding.md with the rules of kinds and stores no commit and no check
	// run (yars lint --staged). kinds is rules.All for a password login and
	// for a token with the Run checks action, rules.Fast for any other
	// token: scripts and AI do not run on a body such a token picks.
	Lint func(ctx context.Context, eng string, raw []byte, kinds rules.Kind) ([]rules.Violation, error)
	// Reserve, when set, answers POST /git/e/<id>/reserve: the next count
	// finding IDs, reserved for u.
	Reserve func(eng string, count int, u config.User) ([]string, error)
	// Sections, when set, are the section names of a new finding, which that
	// answer has too.
	Sections func() []string
	// Logger takes what git http-backend and its CGI wrapper write to
	// stderr, a line each; nil writes none.
	Logger *slog.Logger

	mu      sync.Mutex
	cache   map[string]cached
	flights map[string]*flight // credential checks running, keyed as cache
	ready   map[string]string  // repos already configured for pushes: the hook each got ("" = none)

	setupMu     sync.Mutex       // one repository setup at a time (git's config lock)
	beforeSetup func(dir string) // tests: called as a repository's setup starts
}

// ensureSetup sets r up for pushes unless it is already: the first requests
// to a new engagement repository wait for one setup instead of racing.
func (s *Server) ensureSetup(r *gitrepo.Repo) error {
	isReady := func() bool {
		s.mu.Lock()
		hook, ok := s.ready[r.Dir]
		s.mu.Unlock()
		if !ok {
			return false
		}
		// a folder replaced while the server ran has lost its hook
		_, err := os.Stat(hook)
		return hook == "" || err == nil
	}
	if isReady() {
		return nil
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if isReady() { // set up while this one waited
		return nil
	}
	return s.setupRepo(r)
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

// Setup configures the main repo and every engagement repo for pushes and
// (re)writes their pre-receive hooks. Engagement repos created later are
// set up on their first request.
func (s *Server) Setup() error {
	if err := s.setupRepo(s.Repo); err != nil {
		return err
	}
	ents, _ := os.ReadDir(filepath.Join(s.Repo.Dir, "engagements"))
	for _, e := range ents {
		if r, ok := s.engRepo(e.Name()); ok {
			if err := s.setupRepo(r); err != nil {
				return err
			}
		}
	}
	return nil
}

// RestoreTrees puts the main repo's and every engagement repo's work tree
// back to HEAD. A push interrupted between git checking its tree out and
// moving the branch leaves a tree that is not HEAD. Only tracked files are
// put back; what a stop left untracked is CleanLeftovers' to remove. A
// repository without a commit is left as it is. Run it on start, before the
// config is loaded or anything is committed.
func RestoreTrees(main *gitrepo.Repo) error {
	if _, err := main.RestoreHead(); err != nil {
		return err
	}
	ents, _ := os.ReadDir(filepath.Join(main.Dir, "engagements"))
	for _, e := range ents {
		if !engIDRe.MatchString(e.Name()) || strings.Contains(e.Name(), "..") {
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
// from the main repository, every engagement's and the clone views
// (store.MainView), and returns what it removed for the log (Eng "" is the
// main repository or a view of it). waiting is told the engagement it waits
// for. The error names what is left in any of them; it goes on to the next
// one. Run it on start, before RestoreTrees.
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
		if !engIDRe.MatchString(e.Name()) || strings.Contains(e.Name(), "..") {
			continue
		}
		remove(e.Name(), filepath.Join(main.Dir, "engagements", e.Name()))
	}
	views := filepath.Join(main.Dir, ".yars", "views")
	ents, _ = os.ReadDir(views)
	for _, e := range ents {
		if e.IsDir() {
			remove("", filepath.Join(views, e.Name()))
		}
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
		if !engIDRe.MatchString(e.Name()) || strings.Contains(e.Name(), "..") {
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

func (s *Server) setupRepo(r *gitrepo.Repo) error {
	if s.beforeSetup != nil {
		s.beforeSetup(r.Dir)
	}
	gd, err := r.GitDir()
	if err != nil {
		return err
	}
	hooks := filepath.Join(gd, "hooks")
	hook := ""
	for k, v := range map[string]string{
		"http.receivepack":            "true",
		"receive.denyCurrentBranch":   "updateInstead",
		"receive.denyNonFastForwards": "true",
		"receive.denyDeletes":         "true",
		"receive.fsckObjects":         "true",
		// a global/system core.hooksPath would silently skip our hook
		"core.hooksPath": hooks,
	} {
		if err := r.SetConfig(k, v); err != nil {
			return err
		}
	}
	if s.HookCmd != "" {
		cmd := s.HookCmd
		// an engagement repo's hook names its engagement (ids are [A-Za-z0-9._-])
		if filepath.Dir(r.Dir) == filepath.Join(s.Repo.Dir, "engagements") && engIDRe.MatchString(filepath.Base(r.Dir)) {
			cmd += " --eng " + filepath.Base(r.Dir)
		}
		hook = filepath.Join(hooks, "pre-receive")
		if err := makeHooks(gd); err != nil {
			return err
		}
		if err := os.WriteFile(hook, []byte("#!/bin/sh\nexec "+cmd+"\n"), 0o700); err != nil {
			return err
		}
	}
	s.mu.Lock()
	if s.ready == nil {
		s.ready = map[string]string{}
	}
	s.ready[r.Dir] = hook
	s.mu.Unlock()
	return nil
}

// makeHooks makes the hooks folder of the repository gitDir, and nothing above
// it: an engagement that was deleted meanwhile must not get a folder again.
func makeHooks(gitDir string) error {
	err := os.Mkdir(filepath.Join(gitDir, "hooks"), 0o700)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	return err
}

var engIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// engRepo opens engagements/<id> when it is a repository of its own.
func (s *Server) engRepo(id string) (*gitrepo.Repo, bool) {
	if !engIDRe.MatchString(id) || strings.Contains(id, "..") {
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
		if cur, found := s.Auth.Lookup(user); found && cur.PasswordHash == c.user.PasswordHash && !cur.TwoFactor {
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
// would pass the lockout's limit (D27) and be refused. Only a pass is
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

// mainServicePath accepts only git's own request paths under the main
// repo's URL, so nested repositories (engagements/<id>) can't be reached
// through it.
func mainServicePath(rest string) bool {
	switch rest {
	case "", "/info/refs", "/git-upload-pack", "/git-receive-pack", "/HEAD":
		return true
	}
	return strings.HasPrefix(rest, "/objects/") && !strings.Contains(rest, "..")
}

// route maps a request path to its repository, URL root and engagement id
// ("" for the main repo): /git/yars is the main repo, /git/e/<id> an
// engagement repo.
func (s *Server) route(p string) (*gitrepo.Repo, string, string, bool) {
	root := "/git/" + RepoName
	if rest, ok := strings.CutPrefix(p, root); ok && mainServicePath(rest) {
		return s.Repo, root, "", true
	}
	rest, ok := strings.CutPrefix(p, "/git/e/")
	if !ok {
		return nil, "", "", false
	}
	id, _, _ := strings.Cut(rest, "/")
	r, ok := s.engRepo(id)
	if !ok {
		return nil, "", "", false
	}
	return r, "/git/e/" + id, id, true
}

// NoEngagement is the text of noEngagement's answer. yars new tells it from
// the 404 of a server that has no such address.
const NoEngagement = "no such engagement, or you are not on its team"

// noEngagement answers for an engagement that does not exist and for one the
// account is not on alike: a login tells nobody which engagements there are.
func noEngagement(w http.ResponseWriter) {
	http.Error(w, NoEngagement, http.StatusNotFound)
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
	case strings.HasSuffix(p, "/lint"):
		return "git lint"
	case strings.HasSuffix(p, "/reserve"):
		return "git reserve"
	case strings.HasSuffix(p, "/HEAD"):
		return "git HEAD"
	case strings.Contains(p, "/objects/"):
		return "git objects"
	}
	return "git -"
}

// Handler serves /git/yars/... and /git/e/<id>/... via git http-backend.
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
			if err != auth.ErrRefused && info.User != name {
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
			refuseLogin(w, err)
			return
		}
		rq.SetUser(u.Username)
		if tok != nil {
			rq.SetToken(tok.ID)
		} else if s.NeedsTwoFactor != nil && s.NeedsTwoFactor(u) {
			// asked for each request, never kept with the login: an admin can
			// require it while git's password is in the cache
			refuseLogin(w, auth.ErrSetUpTwoFactor)
			return
		}
		repo, root, eng, ok := s.route(r.URL.Path)
		if !ok {
			if strings.HasPrefix(r.URL.Path, "/git/e/") {
				noEngagement(w)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		rq.SetTarget(eng, "") // an engagement that exists ("" = the main repo)
		if eng != "" && s.CanSee != nil && !s.CanSee(u, eng) {
			noEngagement(w)
			return
		}
		if tok != nil {
			if tok.Restricted() && (eng == "" || !tok.AllowsEng(eng)) {
				http.Error(w, "this token is not valid for this repository", http.StatusForbidden)
				return
			}
			if isPush(r) && !tok.Allows("create") && !tok.Allows("edit") {
				http.Error(w, "this token can fetch but not push", http.StatusForbidden)
				return
			}
		}
		if eng != "" && r.URL.Path == root+"/lint" {
			// answered here, after the login, the team and the token's
			// engagements. Any token may lint, a read-only one too (the
			// pre-commit hook works with it). The pattern and built-in
			// rules run: a commit does not wait for scripts and AI calls.
			// Those run on the posted body only when the request asks for
			// every rule (?all=1, yars lint --staged --all) and the login
			// may: a token with the Run checks action, as over MCP, or a
			// password, which is the account itself. The parameter can only
			// ask; it never gives a token more than its actions.
			kinds := rules.Fast
			if r.URL.Query().Get("all") == "1" && (tok == nil || tok.Allows("checks")) {
				kinds = rules.All
			}
			s.lint(w, r, u, eng, kinds)
			return
		}
		if eng != "" && r.URL.Path == root+"/reserve" {
			// answered here too, for the same logins; a token has to be one that
			// may create findings
			s.reserve(w, r, u, tok, eng)
			return
		}
		if gitErr != nil {
			http.Error(w, "git not available", http.StatusInternalServerError)
			return
		}
		begins := strings.HasSuffix(r.URL.Path, "/info/refs")
		if eng == "" && s.Sync != nil && begins {
			// clones and fetches of the main repo see current engagement pointers
			if err := s.Sync(); err != nil {
				http.Error(w, "could not update engagement pointers", http.StatusInternalServerError)
				return
			}
		}
		var view *gitrepo.Repo
		if eng == "" && s.View != nil {
			// every request of an account that does not see all engagements
			// goes to its own view: without one there is no answer
			if view, err = s.View(u, begins); err != nil {
				logs.Or(s.Logger).Error("git: the clone view could not be prepared", "user", u.Username, "err", err)
				http.Error(w, "could not prepare the repository", http.StatusInternalServerError)
				return
			}
		}
		if view != nil {
			if isPush(r) {
				http.Error(w, "the settings are a director's to push; findings are pushed in engagements/<id>", http.StatusForbidden)
				return
			}
			repo = view // no setup: it takes no push, so it gets no hook
		} else if err := s.ensureSetup(repo); err != nil {
			http.Error(w, "repository setup failed", http.StatusInternalServerError)
			return
		}
		env := []string{
			"GIT_PROJECT_ROOT=" + repo.Dir,
			"GIT_HTTP_EXPORT_ALL=1",
			"REMOTE_USER=" + u.Username,
			fmt.Sprintf("GIT_COMMITTER_NAME=%s", u.Username),
			"GIT_COMMITTER_EMAIL=" + u.GitAuthor().Email,
		}
		if tok != nil {
			// the hook checks each change against the token's scopes
			env = append(env, policy.TokenScopesEnv+"="+strings.Join(tok.Scopes, ","))
		}
		// what git http-backend writes to stderr, and the CGI wrapper's own
		// errors, are lines of the service log
		stderr := logs.NewLineWriter(s.Logger, slog.LevelWarn, "git http-backend", slog.String("eng", eng), slog.String("user", u.Username))
		defer stderr.Flush()
		h := &cgi.Handler{
			Path:       gitPath,
			Root:       root,
			Args:       []string{"http-backend"},
			Dir:        repo.Dir,
			Env:        env,
			InheritEnv: s.inherit(),
			Logger:     slog.NewLogLogger(logs.StdHandler(s.Logger, "git http-backend: CGI error"), slog.LevelWarn),
			Stderr:     stderr,
		}
		// the identity travels as REMOTE_USER; don't leak the password into
		// the environment of git and the hook (HTTP_AUTHORIZATION)
		r2 := r.Clone(r.Context())
		r2.Header.Del("Authorization")
		idle := s.idle()
		rc := http.NewResponseController(w)
		if r2.Method == http.MethodPost {
			// every body is read whole into a temporary file before git starts
			// and before a push takes its repository's lock: a client that
			// stops sending holds neither. (A body without a length must be
			// spooled anyway: git sends a pack bigger than its http.postBuffer
			// chunked, and net/http/cgi refuses chunked bodies.)
			limit := s.MaxBody
			if limit <= 0 {
				limit = DefaultMaxBody
			}
			tooBigMsg := fmt.Sprintf("request body over %d MiB", limit>>20)
			if r2.ContentLength > limit {
				http.Error(w, tooBigMsg, http.StatusRequestEntityTooLarge)
				return
			}
			// the read deadline moves ahead with each read: a large push on a
			// slow line goes on as long as bytes arrive. After a whole body it
			// is lifted (git may work for long); after a failed read it stays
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
					// said to the pusher (git: RPC failed; HTTP 408) and in the log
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
			if u, ok = s.again(w, name, pw, u, tok, eng); !ok {
				return
			}
			if eng == "" && s.View != nil {
				now, err := s.View(u, false)
				if err != nil {
					logs.Or(s.Logger).Error("git: the clone view could not be prepared", "user", u.Username, "err", err)
					http.Error(w, "could not prepare the repository", http.StatusInternalServerError)
					return
				}
				if (now == nil) != (view == nil) {
					http.Error(w, "what your account sees changed: run the command again", http.StatusForbidden)
					return
				}
			}
		}
		// an answer is written under an idle deadline too: a client that stops
		// reading ends the request. The last of it is flushed after this
		// handler returns, within the same time.
		out := &idleWriter{ResponseWriter: w, rc: rc, idle: idle}
		defer func() { rc.SetWriteDeadline(time.Now().Add(idle)) }()
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/git-receive-pack") {
			h.ServeHTTP(out, r2)
			return
		}
		// a push: git's answer is kept in a file while the push runs under
		// its repository's lock (Receive), and sent once the lock is free
		ans, err := newAnswer()
		if err != nil {
			http.Error(w, "could not keep git's answer", http.StatusInternalServerError)
			return
		}
		defer ans.close()
		if s.Receive != nil {
			s.Receive(eng, u, func() {
				if _, err := os.Lstat(filepath.Join(repo.Dir, ".git")); err != nil {
					noEngagement(ans) // deleted while this push waited for the lock
					return
				}
				if _, ok := s.again(ans, name, pw, u, tok, eng); !ok {
					return // taken off while it waited
				}
				h.ServeHTTP(ans, r2)
			})
		} else {
			h.ServeHTTP(ans, r2)
		}
		if s.Invalidate != nil {
			// the push (if the hook accepted it) has landed: HEAD may have moved
			s.Invalidate(eng)
		}
		ans.send(out)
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

// lintViolation is one violation in the lint answer.
type lintViolation struct {
	Rule    string `json:"rule"`
	Level   string `json:"level"`
	Message string `json:"message"`
	Target  string `json:"target"`
	Quote   string `json:"quote"`
}

// lint answers POST /git/e/<eng>/lint: the body is a finding.md as it would
// be committed; the answer is {"violations":[…]} (an empty list when clean),
// 422 {"error":…} for a file that does not parse. Nothing is stored. kinds
// are the rules that run (Server.Lint). The rules' AI calls are recorded under
// u (D24).
func (s *Server) lint(w http.ResponseWriter, r *http.Request, u config.User, eng string, kinds rules.Kind) {
	if s.Lint == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tooBigMsg := fmt.Sprintf("a finding over %d KiB", LintMaxBody>>10)
	if r.ContentLength > LintMaxBody {
		http.Error(w, tooBigMsg, http.StatusRequestEntityTooLarge)
		return
	}
	// a client that stalls part way does not hold the handler. After a
	// whole body the deadline is lifted before the rules run (an expired
	// one would cancel the request's context, the AI rules); after a failed
	// read it stays, and the body is closed, so net/http answers and drops
	// the connection instead of waiting for the rest
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(lintReadTimeout))
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, LintMaxBody))
	if err == nil {
		rc.SetReadDeadline(time.Time{})
	} else {
		r.Body.Close()
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, tooBigMsg, http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "could not read the request body", http.StatusBadRequest)
		return
	}
	ctx := rules.WithCaller(r.Context(), rules.Caller{User: u.Username, Eng: eng})
	vs, err := s.Lint(ctx, eng, raw, kinds)
	answer := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	switch {
	case errors.Is(err, store.ErrInvalidValue):
		answer(http.StatusUnprocessableEntity, map[string]string{"error": strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": ")})
		return
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)
		return
	case err != nil:
		http.Error(w, "could not check the finding", http.StatusInternalServerError)
		return
	}
	out := make([]lintViolation, 0, len(vs))
	for _, v := range vs {
		out = append(out, lintViolation{Rule: v.Rule, Level: v.Level, Message: v.Message, Target: v.Target, Quote: v.Quote})
	}
	answer(http.StatusOK, map[string][]lintViolation{"violations": out})
}

// isPush reports whether r is part of a push (receive-pack).
func isPush(r *http.Request) bool {
	return strings.HasSuffix(r.URL.Path, "/git-receive-pack") ||
		(strings.HasSuffix(r.URL.Path, "/info/refs") && r.URL.Query().Get("service") == "git-receive-pack")
}

func (s *Server) inherit() []string {
	env := []string{"PATH", "HOME", "TMPDIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"}
	return append(env, s.InheritEnv...)
}
