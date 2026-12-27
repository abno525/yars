package db

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/abno525/yars/internal/config"
)

// The second factor of an account: its encrypted key and the recovery codes
// (hashes). A row in two_factor is what "on" means (User.TwoFactor).

// ErrTwoFactorOn: the account has a second factor already.
var ErrTwoFactorOn = errors.New("two-factor login is on already")

// TwoFactor is an account's second factor: the encrypted key, the last step
// whose code was used, and when it was turned on.
type TwoFactor struct {
	Secret  string
	Last    int64
	Created string
}

// ErrAccountChanged: the account was disabled, deleted or got another
// password since it was checked.
var ErrAccountChanged = errors.New("the account changed meanwhile")

// SetTwoFactor turns the second factor of u on; ErrTwoFactorOn when it is on,
// and ErrAccountChanged when u is no longer enabled with u's password hash
// (as in StartSession: whoever a reset shut out must not leave their own key
// behind) or is an MCP account; then nothing changes. secretEnc is encrypted,
// step the one whose code was used for it, hashes are the recovery codes. Every
// session of the account ends but the one stored as keep ("" = none kept): they
// were opened with a password alone.
func (d *DB) SetTwoFactor(u config.User, secretEnc string, step int64, hashes []string, keep string, line ...Line) error {
	name := u.Username
	return d.Tx(func(tx *Tx) error {
		res, err := tx.Exec(`INSERT INTO two_factor(username, secret, last_step, created)
			SELECT username, ?, ?, ? FROM users WHERE username = ? AND disabled = 0 AND mcp_account = 0 AND password_hash = ?
			ON CONFLICT(username) DO NOTHING`, secretEnc, step, tx.stamp(), name, u.PasswordHash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			if on, err := hasTwoFactor(tx, name); err != nil {
				return err
			} else if on {
				return ErrTwoFactorOn
			}
			return ErrAccountChanged
		}
		if err := putRecovery(tx, name, hashes); err != nil {
			return err
		}
		if err := endSessions(tx, name, keep); err != nil {
			return err
		}
		return tx.lines(line)
	})
}

func hasTwoFactor(tx *Tx, name string) (bool, error) {
	var n int
	err := tx.QueryRow("SELECT count(*) FROM two_factor WHERE username = ?", name).Scan(&n)
	return n > 0, err
}

// putRecovery replaces the account's recovery codes.
func putRecovery(tx *Tx, name string, hashes []string) error {
	if _, err := tx.Exec("DELETE FROM recovery_codes WHERE username = ?", name); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec("INSERT INTO recovery_codes(username, hash) VALUES (?, ?)", name, h); err != nil {
			return err
		}
	}
	return nil
}

// endSessions ends the account's sessions but the one stored as keep.
func endSessions(tx *Tx, name, keep string) error {
	_, err := tx.Exec("DELETE FROM sessions WHERE username = ? AND hash <> ?", name, keep)
	return err
}

// StartSession stores a session of u if the account is still enabled and has
// u's password hash and u's TwoFactor; false when not. A password check takes
// long, so a login that began before one of them changed would else make its
// session after the change ended all of them. An MCP account never gets one.
func (d *DB) StartSession(hash string, u config.User) (bool, error) {
	res, err := d.Exec(`INSERT INTO sessions(hash, username, created, last_seen)
		SELECT ?, username, ?, ? FROM users WHERE username = ? AND disabled = 0 AND mcp_account = 0 AND password_hash = ? AND `+hasFactor+` = ?`,
		hash, d.stamp(), d.stamp(), u.Username, u.PasswordHash, b2i(u.TwoFactor))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// TwoFactor returns the account's second factor; false when it has none.
func (d *DB) TwoFactor(name string) (TwoFactor, bool, error) {
	var f TwoFactor
	err := d.QueryRow("SELECT secret, last_step, created FROM two_factor WHERE username = ?", name).Scan(&f.Secret, &f.Last, &f.Created)
	if errors.Is(err, sql.ErrNoRows) {
		return TwoFactor{}, false, nil
	}
	return f, err == nil, err
}

// UseStep records that the code of step was used; false when a code of it
// or a later one was used already.
func (d *DB) UseStep(name string, step int64) (bool, error) {
	var ok bool
	err := d.Tx(func(tx *Tx) error {
		res, err := tx.Exec("UPDATE two_factor SET last_step = ? WHERE username = ? AND last_step < ?", step, name, step)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		ok = n == 1
		return err
	})
	return ok && err == nil, err
}

// UseRecovery uses up a recovery code; left is how many remain.
func (d *DB) UseRecovery(name, hash string) (ok bool, left int, err error) {
	err = d.Tx(func(tx *Tx) error {
		res, err := tx.Exec("UPDATE recovery_codes SET used = ? WHERE username = ? AND hash = ? AND used = ''", tx.stamp(), name, hash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil
		}
		ok = true
		return tx.QueryRow(recoveryLeft, name).Scan(&left)
	})
	return ok && err == nil, left, err
}

// SetRecovery replaces the recovery codes of u, whose second factor is on;
// ErrAccountChanged when u's password was set since u was read.
func (d *DB) SetRecovery(u config.User, hashes []string, line ...Line) error {
	name := u.Username
	return d.Tx(func(tx *Tx) error {
		if err := samePassword(tx, u); err != nil {
			return err
		}
		if on, err := hasTwoFactor(tx, name); err != nil {
			return err
		} else if !on {
			return fmt.Errorf("%s has no two-factor login", name)
		}
		if err := putRecovery(tx, name, hashes); err != nil {
			return err
		}
		return tx.lines(line)
	})
}

const recoveryLeft = "SELECT count(*) FROM recovery_codes WHERE username = ? AND used = ''"

// RecoveryLeft counts the codes not used yet.
func (d *DB) RecoveryLeft(name string) (int, error) {
	var n int
	err := d.QueryRow(recoveryLeft, name).Scan(&n)
	return n, err
}

// DropTwoFactor turns it off and ends the account's sessions but the one
// stored as keep ("" = none kept). It reports whether it was on; when not,
// nothing changes.
func (d *DB) DropTwoFactor(name, keep string, line ...Line) (was bool, err error) {
	err = d.Tx(func(tx *Tx) (err error) {
		was, err = tx.dropTwoFactor(name, keep, line)
		return err
	})
	return was && err == nil, err
}

// DropOwnTwoFactor is DropTwoFactor by u itself; ErrAccountChanged when u's
// password was set since u was read.
func (d *DB) DropOwnTwoFactor(u config.User, keep string, line ...Line) (was bool, err error) {
	err = d.Tx(func(tx *Tx) (err error) {
		if err = samePassword(tx, u); err == nil {
			was, err = tx.dropTwoFactor(u.Username, keep, line)
		}
		return err
	})
	return was && err == nil, err
}

func (tx *Tx) dropTwoFactor(name, keep string, line []Line) (bool, error) {
	res, err := tx.Exec("DELETE FROM two_factor WHERE username = ?", name)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return false, nil
	}
	if err := putRecovery(tx, name, nil); err != nil {
		return false, err
	}
	if err := endSessions(tx, name, keep); err != nil {
		return false, err
	}
	return true, tx.lines(line)
}

// TwoFactorCount is the number of accounts with a second factor.
func (d *DB) TwoFactorCount() (int, error) {
	var n int
	err := d.QueryRow("SELECT count(*) FROM two_factor").Scan(&n)
	return n, err
}

// LoginHalf gives back the try LoginAttempt reserved: the password was
// right, and the code is still to come. Earlier failures keep counting.
func (d *DB) LoginHalf(username string) error {
	return d.Tx(func(tx *Tx) error {
		_, err := tx.Exec("UPDATE login_attempts SET count = max(count - 1, 0) WHERE username = ? AND locked_until = ''", loginKey(username))
		return err
	})
}
