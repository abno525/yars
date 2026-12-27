package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/abno525/yars/internal/config"
)

// Login lockout: 5 failed attempts for a username, then 15 minutes in
// which none is tried. Counted per username, not per address, for names
// with no account too (so a lockout says nothing about whether one exists).
const (
	LoginTries   = 5
	LoginLockout = 15 * time.Minute
)

// loginRows bounds the table against sprayed usernames (pruneLogins); a
// variable so tests can lower it.
var loginRows = 10000

// loginKey is what the tries of username are counted under: the name itself,
// or a hash of one longer than a new account's can be. A key is itself longer,
// so no typed name is the key of another.
func loginKey(username string) string {
	if !config.LongName(username) {
		return username
	}
	h := sha256.Sum256([]byte(username))
	return "…" + hex.EncodeToString(h[:])
}

// LoginAttempt reserves an attempt for username before its password is
// checked, in one transaction, so parallel attempts can never get more than
// LoginTries guesses. It answers false (with the end of the lockout) while
// the name is locked out; otherwise the caller checks the password and then
// calls LoginDone. Failures older than LoginLockout no longer count. One that
// comes while LoginTries others are being checked starts the lockout itself:
// lockedNow reports it, here and in LoginDone, so each lockout is told once.
func (d *DB) LoginAttempt(username string) (ok, lockedNow bool, until time.Time, err error) {
	now, key := d.now().UTC(), loginKey(username)
	err = d.Tx(func(tx *Tx) error {
		var count int
		var last, lockedS string
		err := tx.QueryRow("SELECT count, last, locked_until FROM login_attempts WHERE username = ?", key).Scan(&count, &last, &lockedS)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if locked, perr := time.Parse(time.RFC3339, lockedS); perr == nil {
			if now.Before(locked) {
				until = locked
				return nil
			}
			count = 0 // the lockout is over: a fresh start
		}
		if t, perr := time.Parse(time.RFC3339, last); perr == nil && now.Sub(t) > LoginLockout {
			count = 0
		}
		count++
		lockedS = ""
		if count > LoginTries {
			// more attempts than tries in flight at once: this one waits
			until = now.Add(LoginLockout).Truncate(time.Second)
			lockedS, lockedNow = until.Format(time.RFC3339), true
		}
		if _, err := tx.Exec(`INSERT INTO login_attempts(username, count, last, locked_until) VALUES (?, ?, ?, ?)
			ON CONFLICT(username) DO UPDATE SET count = excluded.count, last = excluded.last, locked_until = excluded.locked_until`,
			key, count, now.Format(time.RFC3339), lockedS); err != nil {
			return err
		}
		ok = lockedS == ""
		return pruneLogins(tx, now)
	})
	return ok, lockedNow, until, err
}

// pruneLogins drops rows that no longer count, then, over loginRows, the
// oldest rows that are not locked out: a lockout is never dropped early,
// however many other names are sprayed. Locked rows are not capped: each
// took LoginTries password checks to make and ends after LoginLockout, so
// the hashing rate bounds them (and a full table never refuses new names).
func pruneLogins(tx *Tx, now time.Time) error {
	old, ns := now.Add(-LoginLockout).Format(time.RFC3339), now.Format(time.RFC3339)
	if _, err := tx.Exec("DELETE FROM login_attempts WHERE last < ? AND locked_until < ?", old, ns); err != nil {
		return err
	}
	_, err := tx.Exec(`DELETE FROM login_attempts WHERE username IN (SELECT username FROM login_attempts WHERE locked_until < ?
		ORDER BY last DESC LIMIT -1 OFFSET ?)`, ns, loginRows)
	return err
}

// LoginDone ends an attempt LoginAttempt allowed: a success clears the
// name's count; a failure keeps it, and the one that reaches LoginTries
// locks the name out (lockedNow reports that this attempt did).
func (d *DB) LoginDone(username string, success bool) (lockedNow bool, until time.Time, err error) {
	now, key := d.now().UTC(), loginKey(username)
	err = d.Tx(func(tx *Tx) error {
		if success {
			_, err := tx.Exec("DELETE FROM login_attempts WHERE username = ?", key)
			return err
		}
		var count int
		var lockedS string
		err := tx.QueryRow("SELECT count, locked_until FROM login_attempts WHERE username = ?", key).Scan(&count, &lockedS)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil || count < LoginTries || lockedS != "" {
			return err
		}
		until = now.Add(LoginLockout).Truncate(time.Second)
		lockedNow = true
		_, err = tx.Exec("UPDATE login_attempts SET locked_until = ? WHERE username = ?", until.Format(time.RFC3339), key)
		return err
	})
	return lockedNow, until, err
}

// LockedUntil reports whether username is locked out now, and until when.
func (d *DB) LockedUntil(username string) (time.Time, bool, error) {
	var lockedS string
	err := d.QueryRow("SELECT locked_until FROM login_attempts WHERE username = ?", loginKey(username)).Scan(&lockedS)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	t, perr := time.Parse(time.RFC3339, lockedS)
	if perr != nil || !d.now().UTC().Before(t) {
		return time.Time{}, false, nil
	}
	return t, true, nil
}

// Lockouts lists the usernames locked out now, with when each lockout ends. An
// account's name is there as it is, any other long one as its loginKey.
func (d *DB) Lockouts() (map[string]time.Time, error) {
	until, err := pairs[string, string](d, "SELECT username, locked_until FROM login_attempts WHERE locked_until != ''")
	if err != nil {
		return nil, err
	}
	long, err := column(d, "SELECT username FROM users WHERE length(username) > ?", config.MaxUsername)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, name := range long {
		names[loginKey(name)] = name
	}
	now := d.now().UTC()
	out := map[string]time.Time{}
	for u, s := range until {
		if t, err := time.Parse(time.RFC3339, s); err == nil && now.Before(t) {
			if name, ok := names[u]; ok {
				u = name
			}
			out[u] = t
		}
	}
	return out, nil
}

// ClearLockout ends username's lockout and count (an admin's doing).
func (d *DB) ClearLockout(username string, line ...Line) error {
	return d.Tx(func(tx *Tx) error {
		if _, err := tx.Exec("DELETE FROM login_attempts WHERE username = ?", loginKey(username)); err != nil {
			return err
		}
		return tx.lines(line)
	})
}
