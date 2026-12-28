// Package auth implements local accounts and sessions, stored in the YARS
// database. Accounts are read on every check, so changes made with the CLI
// (useradd, role, passwd, userdel) apply without a restart.
package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/secret"
)

const CookieName = "yars_session"

type ctxKey struct{}

type Auth struct {
	// Secure marks the session cookie Secure (the site is served over HTTPS).
	Secure bool
	// Logger takes the failed-login and lockout lines; nil writes none.
	Logger *slog.Logger
	// LoginURL is where Require sends a page request without a session; nil
	// means "/login". The website sets it, to come back to the page after the
	// login; what it returns is used as the redirect's address as it is.
	LoginURL func(*http.Request) string
	// Fail is how Require answers a request whose session cannot be read; nil
	// writes a line and answers 500. The website sets it to its own internal
	// error.
	Fail func(http.ResponseWriter, error)
	// Box opens the box that encrypts the keys of the second factor
	// (web.Server.Handler sets it to the server's own when nil).
	Box func() (*secret.Box, error)

	db    *db.DB
	dummy []byte
	now   func() time.Time // tests; nil = time.Now

	pendingMu sync.Mutex
	pending   map[string]pendingLogin // logins that wait for a code, by hashSecret of their token
}

func (a *Auth) log() *slog.Logger { return logs.Or(a.Logger) }

// defaultCost is the bcrypt cost of every stored password and of the dummy
// hash. Nothing outside this package can change cost: no flag, env var,
// config or exported setter. Only this package's own tests lower it.
const defaultCost = 12

var cost = defaultCost

// The dummy hash is the same for every Auth, so it is made once per process.
var (
	dummyOnce sync.Once
	dummyHash []byte
)

func New(d *db.DB) *Auth {
	dummyOnce.Do(func() { dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy"), cost) })
	return &Auth{db: d, dummy: dummyHash}
}

// Users returns all accounts sorted by username: none, and a line in the log,
// when they cannot be read.
func (a *Auth) Users() []config.User {
	us, err := a.db.Users()
	if err != nil {
		a.log().Error("the accounts are not read", "err", err)
	}
	return us
}

// Account returns one active account (a disabled one is not found).
func (a *Auth) Account(name string) (config.User, bool, error) {
	u, ok, err := a.db.User(name)
	if err != nil || !ok || u.Disabled {
		return config.User{}, false, err
	}
	return u, true, nil
}

// Lookup is Account for a caller with no error to answer: one that cannot be
// read is not found, and the log says why.
func (a *Auth) Lookup(name string) (config.User, bool) {
	u, ok, err := a.Account(name)
	if err != nil {
		a.log().Error("an account is not read", "err", err)
	}
	return u, ok
}

// MinPassword is the shortest password YARS accepts, in characters, and
// MaxPasswordBytes the longest, in bytes (bcrypt's limit): on the website
// (setup, Admin › Users, a password change) and from yars useradd and yars
// passwd.
const (
	MinPassword      = 10
	MaxPasswordBytes = 72
)

// PasswordProblem says what is wrong with pw as a new password ("" = fine),
// for the reader to prefix: "at least 10 characters" or "at most 72 bytes".
func PasswordProblem(pw string) string {
	switch {
	case utf8.RuneCountInString(pw) < MinPassword:
		return fmt.Sprintf("at least %d characters", MinPassword)
	case len(pw) > MaxPasswordBytes:
		return fmt.Sprintf("at most %d bytes", MaxPasswordBytes)
	}
	return ""
}

func HashPassword(pw string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), cost)
	return string(h), err
}

// hashSecret is how session and API tokens are stored: never in plain text.
func hashSecret(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// Check verifies credentials without creating a session (git HTTP auth, a
// current password). Unknown users take as long as wrong passwords. A
// temporary password (MustChange) is good for logging in to set a new one
// only, so Check refuses it.
func (a *Auth) Check(username, pw string) (config.User, bool) {
	u, err := a.CheckErr(username, pw)
	return u, err == nil
}

// ErrMustChange refuses a good password or token of an account whose
// temporary password is not replaced yet: it says what to do.
var ErrMustChange = errors.New("set a new password first (log in on the website)")

// ErrRefused is every other refusal of credentials.
var ErrRefused = errors.New("authentication required")

// CheckErr is Check with the reason of a refusal (ErrMustChange,
// ErrTwoFactor or ErrRefused): git's password login, where no code can be
// asked.
func (a *Auth) CheckErr(username, pw string) (config.User, error) {
	u, err := a.verify(username, pw)
	switch {
	case err != nil:
		return config.User{}, err
	case u.MustChange:
		return config.User{}, ErrMustChange
	case u.TwoFactor:
		return config.User{}, ErrTwoFactor
	}
	return u, nil
}

// Verify reports whether pw is the account's password now (a temporary one
// included), for a signed-in user's own checks: it is no login attempt.
func (a *Auth) Verify(username, pw string) bool {
	u, ok := a.Lookup(username)
	return ok && bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(pw)) == nil
}

// verify is every password login (web, git over HTTP): an attempt of the
// username is reserved first, so a name locked out (5 failures, then
// 15 minutes) gets no guess at all, whether or not it has an account. A
// success clears the count; the failure that reaches the limit starts the
// lockout (failed). With a second factor a right password never clears the
// count, only a good code does (Code): else who knows the password could
// guess codes for ever. An MCP account has no password: a try of one takes as
// long, and ends as, a try of a name without an account. The error of a wrong
// password and of a locked name is ErrRefused; any other is the database's.
func (a *Auth) verify(username, pw string) (config.User, error) {
	if err := a.attempt(username); err != nil {
		return config.User{}, err
	}
	u, ok, err := a.Account(username)
	if err != nil {
		return config.User{}, err
	}
	ok = ok && !u.MCP
	hash := a.dummy
	if ok {
		hash = []byte(u.PasswordHash)
	}
	good := bcrypt.CompareHashAndPassword(hash, []byte(pw)) == nil && ok
	switch {
	case !good:
		return config.User{}, a.failed(username)
	case u.TwoFactor:
		return u, a.db.LoginHalf(username)
	}
	_, _, err = a.db.LoginDone(username, true)
	return u, err
}

// attempt reserves a try of username (db.LoginAttempt), a password or a code;
// ErrRefused while the name is locked out.
func (a *Auth) attempt(username string) error {
	ok, locked, until, err := a.db.LoginAttempt(username)
	if err != nil {
		return err
	}
	if locked {
		a.lockedOut(username, until)
	}
	if !ok {
		return ErrRefused
	}
	return nil
}

// failed ends a try of username that was wrong: ErrRefused.
func (a *Auth) failed(username string) error {
	locked, until, err := a.db.LoginDone(username, false)
	if err != nil {
		return err
	}
	if locked {
		a.lockedOut(username, until)
	}
	return ErrRefused
}

// lockedOut writes a lockout of username that starts now to the audit log and
// the service log. The name is what somebody typed: it is the row's target,
// cut, and not its actor.
func (a *Auth) lockedOut(username string, until time.Time) {
	name := config.CutName(username)
	// UTC, and marked so: the page writes the viewer's zone into its own times only
	a.db.AuditLogged(a.log(), db.FailedLoginActor, db.LoginLocked, name, "until "+until.UTC().Format("2006-01-02 15:04")+" UTC")
	// the caller logs the failure with its address (LogFailedLogin, Confirm)
	a.log().Warn("login locked", "user", name, "until", until.Format(time.RFC3339))
}

// logCut cuts a client's text to n characters for a log line (the log's
// handlers quote it, which keeps it on one line).
func logCut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// LogFailedLogin writes a refused password login (what: "login" on the
// website, "git login" over git) to the service log, where fail2ban or a
// log collector reads it, as "login failed" or "git login failed": the name
// as typed, cut (user), and the address the request came from (remote).
// Behind a proxy that address is the proxy's; the X-Forwarded-For header is
// added, labelled (forwarded_for), only when the server was started as one
// behind a proxy or with a certificate (Secure): a client can send the
// header too, so it is never shown as the address. The password is never
// logged.
func (a *Auth) LogFailedLogin(what, username string, r *http.Request) {
	if what == "git login" {
		a.log().Warn("git login failed", a.whoFrom(username, r)...)
		return
	}
	a.log().Warn("login failed", a.whoFrom(username, r)...)
}

// whoFrom are the fields of a refused password's or code's line.
func (a *Auth) whoFrom(username string, r *http.Request) []any {
	attrs := []any{"user", config.CutName(username), "remote", r.RemoteAddr}
	if f := r.Header.Get("X-Forwarded-For"); a.Secure && f != "" {
		attrs = append(attrs, "forwarded_for", logCut(f, 100))
	}
	if id := logs.ReqID(r.Context()); id != "" { // the request's own line has the same
		attrs = append(attrs, "req", id)
	}
	return attrs
}

// LockedUntil reports whether username is locked out of password logins
// now, and until when.
func (a *Auth) LockedUntil(username string) (time.Time, bool) {
	t, ok, err := a.db.LockedUntil(username)
	if err != nil {
		a.log().Error("a lockout is not read", "err", err)
	}
	return t, ok
}

// Login is Start for an account without a second factor (the first run); one
// that needs a code is refused.
func (a *Auth) Login(username, pw string) (string, bool) {
	tok, _, err := a.Start(username, pw)
	if err != nil && err != ErrRefused {
		a.log().Error("a login is not checked", "err", err)
	}
	return tok, err == nil && tok != ""
}

// Logout ends the session of token; with an error it goes on.
func (a *Auth) Logout(token string) error { return a.db.DeleteSession(hashSecret(token)) }

// User is the account r is signed in as; ErrRefused without a session.
func (a *Auth) User(r *http.Request) (config.User, error) { return a.signedIn(r, a.db.SessionUser) }

// Still is User for a request that was let in before and is still being
// answered (an open event stream, a large upload): the account as it is now,
// while its session holds. It is no use of the session: nothing is written.
func (a *Auth) Still(r *http.Request) (config.User, error) { return a.signedIn(r, a.db.SessionAlive) }

// signedIn is the active account of r's session, which session finds.
func (a *Auth) signedIn(r *http.Request, session func(hash string) (string, bool, error)) (config.User, error) {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return config.User{}, ErrRefused
	}
	name, ok, err := session(hashSecret(c.Value))
	if err != nil {
		return config.User{}, err
	}
	if !ok {
		return config.User{}, ErrRefused
	}
	u, ok, err := a.Account(name)
	if err == nil && !ok {
		err = ErrRefused
	}
	return u, err
}

// notRead answers a request whose session cannot be read: it is no request
// without one.
func (a *Auth) notRead(w http.ResponseWriter, err error) {
	if a.Fail != nil {
		a.Fail(w, err)
		return
	}
	a.log().Error("a session is not read", "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func (a *Auth) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := a.User(r)
		if err != nil && err != ErrRefused {
			a.notRead(w, err)
			return
		}
		if err != nil {
			// htmx requests from an open page: the page keeps what was typed
			if r.Header.Get("HX-Request") == "true" {
				http.Error(w, "Session expired", http.StatusUnauthorized)
				return
			}
			to := "/login"
			if a.LoginURL != nil {
				to = a.LoginURL(r)
			}
			http.Redirect(w, r, to, http.StatusSeeOther)
			return
		}
		// a page load renews the cookie: an active session does not expire
		// its idle time after login (htmx requests from an open page do not)
		if r.Method == http.MethodGet && r.Header.Get("HX-Request") != "true" {
			if c, err := r.Cookie(CookieName); err == nil {
				a.SetCookie(w, c.Value)
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	})
}

func UserFrom(ctx context.Context) config.User {
	u, _ := ctx.Value(ctxKey{}).(config.User)
	return u
}

// SetCookie writes the session cookie for token (Secure over HTTPS). The
// cookie lives as long as the session would without another use: the
// retention's session days, or what is left of the session's absolute limit
// when that is less (db.SessionLeft).
func (a *Auth) SetCookie(w http.ResponseWriter, token string) {
	left := db.SessionIdle
	if a.db != nil {
		left = a.db.SessionLeft(hashSecret(token))
	}
	// at least a second: a Max-Age of 0 would make it a browser-session cookie
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: a.Secure, MaxAge: max(int(left.Seconds()), 1)})
}

// ClearCookie removes the session cookie (with the attributes it was set with).
func (a *Auth) ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: a.Secure})
}
