package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

// The second factor: a login checks the password (Start), then a code of the
// account's app or a recovery code (Finish). Between the two the browser has
// a token that opens nothing; it is kept in memory, so a restart asks for the
// password again.

// ErrTwoFactor refuses a password where no code can be asked: git.
var ErrTwoFactor = errors.New("two-factor login is on: use a Git token as the password (Settings › Tokens)")

// ErrSetUpTwoFactor refuses a good password over git of an account that has
// to have a second factor and has none yet.
var ErrSetUpTwoFactor = errors.New("set up two-factor login first (log in on the website)")

const (
	// PendingFor is how long a login waits for its code (longer over a
	// lockout: Hold).
	PendingFor = 5 * time.Minute
	// maxPending is how many logins of one account wait at once.
	maxPending = 10
)

// pendingLogin is a login whose password was right and whose code is still
// to come: the account, the password hash it was checked against, when, and
// until when it waits.
type pendingLogin struct {
	user, hash string
	at, end    time.Time
}

func (a *Auth) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// newToken is 32 random bytes in hex: a session's or a pending login's.
func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Start checks a password. token is a new session; with a second factor it
// is "" and pending names the login that waits for its code. A temporary
// password logs in: the session may only set a new password (web: the
// set-password page). A wrong password is ErrRefused and goes to the audit log;
// any other error says nothing about the password.
func (a *Auth) Start(username, pw string) (token, pending string, err error) {
	u, err := a.verify(username, pw)
	if err != nil {
		a.failedRow(db.LoginFail, username, err)
		return "", "", err
	}
	if u.TwoFactor {
		pending, err = a.wait(u)
		return "", pending, err
	}
	token, err = a.StartSession(u)
	return token, "", err
}

// failedRow writes the audit row of a password or code of username that err
// refuses, and none for another error.
func (a *Auth) failedRow(action, username string, err error) {
	if err != ErrRefused {
		return
	}
	if err := a.db.AuditLoginFail(action, username); err != nil {
		a.log().Error("a failed login is not in the audit log", "action", action, "err", err)
	}
}

// wait keeps u's login until its code comes. Those that ended are swept, and
// over maxPending the account's oldest goes.
func (a *Auth) wait(u config.User) (string, error) {
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	now := a.clock()
	a.pendingMu.Lock()
	defer a.pendingMu.Unlock()
	if a.pending == nil {
		a.pending = map[string]pendingLogin{}
	}
	n, oldest := 0, ""
	for k, p := range a.pending {
		if now.After(p.end) {
			delete(a.pending, k)
			continue
		}
		if p.user == u.Username {
			if n++; oldest == "" || p.at.Before(a.pending[oldest].at) {
				oldest = k
			}
		}
	}
	if n >= maxPending {
		delete(a.pending, oldest)
	}
	a.pending[hashSecret(tok)] = pendingLogin{user: u.Username, hash: u.PasswordHash, at: now, end: now.Add(PendingFor)}
	return tok, nil
}

// waiting is the account of a pending login as it is now. A login whose time
// is over, or whose account was disabled, got another password or lost its
// second factor since, is over: ErrRefused. With any other error it goes on
// waiting.
func (a *Auth) waiting(pending string) (config.User, error) {
	key := hashSecret(pending)
	a.pendingMu.Lock()
	p, ok := a.pending[key]
	a.pendingMu.Unlock()
	if !ok {
		return config.User{}, ErrRefused
	}
	u, ok, err := a.Account(p.user)
	if err != nil {
		return config.User{}, err
	}
	if !ok || a.clock().After(p.end) || u.PasswordHash != p.hash || !u.TwoFactor {
		a.endPending(key)
		return config.User{}, ErrRefused
	}
	return u, nil
}

func (a *Auth) endPending(key string) {
	a.pendingMu.Lock()
	defer a.pendingMu.Unlock()
	delete(a.pending, key)
}

// Waiting is the account of a pending login; ErrRefused when none waits.
func (a *Auth) Waiting(pending string) (username string, err error) {
	u, err := a.waiting(pending)
	return u.Username, err
}

// Hold keeps a pending login over a lockout of its account, which lasts
// longer than PendingFor: it then waits until PendingFor after the lockout's
// end. left is how long that is from now, 0 when nothing is held.
func (a *Auth) Hold(pending string) (left time.Duration) {
	u, err := a.waiting(pending)
	if err != nil {
		return 0
	}
	until, locked := a.LockedUntil(u.Username)
	if !locked {
		return 0
	}
	key := hashSecret(pending)
	a.pendingMu.Lock()
	defer a.pendingMu.Unlock()
	p, ok := a.pending[key]
	if !ok {
		return 0
	}
	if end := until.Add(PendingFor); end.After(p.end) {
		p.end = end
		a.pending[key] = p
	}
	return p.end.Sub(a.clock())
}

// Finish ends the login pending with a code from the app or a recovery code.
// A wrong code (ErrRefused) leaves it waiting; it is an audit row of its own,
// since somebody has the password. Any other error leaves it waiting too, and
// says nothing about the code.
func (a *Auth) Finish(pending, code string) (token, username string, err error) {
	u, err := a.waiting(pending)
	if err != nil {
		return "", "", err
	}
	if err := a.Code(u.Username, code); err != nil {
		a.failedRow(db.LoginCodeFail, u.Username, err)
		return "", u.Username, err
	}
	a.endPending(hashSecret(pending))
	token, err = a.StartSession(u)
	return token, u.Username, err
}

// StartSession makes a session for u, who proved itself already, and its
// audit row. u is the account as it was when that was checked; an account
// changed since is refused (db.StartSession). Every session is made here.
func (a *Auth) StartSession(u config.User) (string, error) {
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	if ok, err := a.db.StartSession(hashSecret(tok), u); err != nil {
		return "", err
	} else if !ok {
		return "", ErrRefused
	}
	a.db.AuditLogged(a.log(), u.Username, "login", "", "")
	return tok, nil
}

// Confirm checks the password of the account that r is signed in as. It counts
// as a login try: a wrong one, and any while the name is locked out, is
// ErrRefused and stands in the audit log as a failed login does. Its line in
// the service log has a message of its own, so what reads the failed logins
// there bans nobody who is signed in. A temporary password confirms nothing
// (ErrMustChange).
func (a *Auth) Confirm(r *http.Request, pw string) error {
	name := UserFrom(r.Context()).Username
	u, err := a.verify(name, pw)
	switch {
	case err == ErrRefused:
		a.failedRow(db.LoginFail, name, err)
		a.log().Warn("wrong password of a signed-in account", a.whoFrom(name, r)...)
	case err == nil && u.MustChange:
		return ErrMustChange
	}
	return err
}

// ConfirmCode is Confirm for a code (Code).
func (a *Auth) ConfirmCode(r *http.Request, code string) error {
	name := UserFrom(r.Context()).Username
	err := a.Code(name, code)
	if err == ErrRefused {
		a.failedRow(db.LoginCodeFail, name, err)
		a.log().Warn("wrong code of a signed-in account", a.whoFrom(name, r)...)
	}
	return err
}

// Code checks a code of the account (its app's or a recovery code), counts
// it as a login try and uses it up. ErrRefused is a wrong one; while the name
// is locked out none is tried.
func (a *Auth) Code(username, code string) error {
	if err := a.attempt(username); err != nil {
		return err
	}
	ok, err := a.useCode(username, code)
	if err != nil {
		return err
	}
	if !ok {
		return a.failed(username)
	}
	_, _, err = a.db.LoginDone(username, true)
	return err
}

// useCode uses code up; false for a wrong one. The error is the database's: a
// key that does not decrypt matches no code, and the recovery codes still work.
func (a *Auth) useCode(username, code string) (bool, error) {
	f, ok, err := a.db.TwoFactor(username)
	if err != nil || !ok {
		return false, err
	}
	if c := appCode(code); c != "" {
		sec, err := a.open(username, f.Secret)
		if err != nil {
			a.log().Error("two-factor key not readable", "user", username, "err", err)
			return false, nil
		}
		step, ok := matchStep(sec, c, a.clock(), f.Last)
		if !ok {
			return false, nil
		}
		return a.db.UseStep(username, step)
	}
	ok, left, err := a.db.UseRecovery(username, recoveryHash(username, code))
	if err != nil || !ok {
		return false, err
	}
	a.db.AuditLogged(a.log(), username, "login.recovery", username, strconv.Itoa(left)+" left")
	return true, nil
}

// appCode is code without its spaces when it is six digits, else "" (a
// recovery code has letters and is longer).
func appCode(code string) string {
	c := strings.Join(strings.Fields(code), "")
	if len(c) != 6 || strings.Trim(c, "0123456789") != "" {
		return ""
	}
	return c
}

// sealed is what the key of username is encrypted as: with the name, so a
// row copied to another account opens nothing.
func sealed(username, secret string) string { return "2fa\n" + username + "\n" + secret }

var errNoBox = errors.New("no key to encrypt with")

func (a *Auth) seal(username, secret string) (string, error) {
	if a.Box == nil {
		return "", errNoBox
	}
	box, err := a.Box()
	if err != nil {
		return "", err
	}
	return box.Encrypt(sealed(username, secret))
}

func (a *Auth) open(username, enc string) (string, error) {
	if a.Box == nil {
		return "", errNoBox
	}
	box, err := a.Box()
	if err != nil {
		return "", err
	}
	plain, err := box.Decrypt(enc)
	if err != nil {
		return "", err
	}
	sec, ok := strings.CutPrefix(plain, sealed(username, ""))
	if !ok {
		return "", errors.New("the key is another account's")
	}
	return sec, nil
}

// Readable reports whether the key of username's second factor decrypts:
// after a restore without the server's key it does not, and only the
// recovery codes work.
func (a *Auth) Readable(username string) bool {
	f, ok, err := a.db.TwoFactor(username)
	if err != nil || !ok {
		return false
	}
	_, err = a.open(username, f.Secret)
	return err == nil
}

// MatchNew checks a code against a key that is not stored yet: the step it is
// of (TurnOn takes it).
func (a *Auth) MatchNew(secret, code string) (step int64, ok bool) {
	return matchStep(secret, appCode(code), a.clock(), 0)
}

// TurnOn stores secret as u's second factor (db.ErrTwoFactorOn when it has
// one) and returns its recovery codes. u is the account as it was before its
// password was checked; one changed since is refused
// (db.ErrAccountChanged). The code of step was used for it. Every session of
// the account ends but keep ("" = none kept). line is its line in the audit log
// (db.Line), as below.
func (a *Auth) TurnOn(u config.User, secret string, step int64, keep string, line ...db.Line) ([]string, error) {
	enc, err := a.seal(u.Username, secret)
	if err != nil {
		return nil, err
	}
	codes, hashes, err := recoverySet(u.Username)
	if err != nil {
		return nil, err
	}
	return codes, a.db.SetTwoFactor(u, enc, step, hashes, hashSecret(keep), line...)
}

// NewCodes replaces u's recovery codes. u is the account as it was before its
// password was checked, here and in TurnOff: one that got another since is
// refused (db.ErrAccountChanged).
func (a *Auth) NewCodes(u config.User, line ...db.Line) ([]string, error) {
	codes, hashes, err := recoverySet(u.Username)
	if err != nil {
		return nil, err
	}
	return codes, a.db.SetRecovery(u, hashes, line...)
}

// TurnOff ends u's own second factor and its sessions but keep; false when it
// had none.
func (a *Auth) TurnOff(u config.User, keep string, line ...db.Line) (bool, error) {
	return a.db.DropOwnTwoFactor(u, hashSecret(keep), line...)
}

func recoverySet(username string) (codes, hashes []string, err error) {
	codes, err = newRecoveryCodes()
	for _, c := range codes {
		hashes = append(hashes, recoveryHash(username, c))
	}
	return codes, hashes, err
}
