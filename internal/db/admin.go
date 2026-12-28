package db

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/abno525/yars/internal/config"
)

// Server settings: values edited on the admin pages. They are settings,
// not content, so no change counter moves.

// RequireTwoFactorKey is who has to have two-factor login: "admins" or
// "all". Unset: nobody, as before 1.1.
const RequireTwoFactorKey = "login.two_factor"

// BackupKeysKey holds the public keys backups are encrypted to, one a line.
// Unset: backups are plain, as before 1.1.
const BackupKeysKey = "backup.keys"

// AdminsSeeAllKey is "off" when an admin who is no director sees only the
// engagements whose team they are on. Unset: all of them, as before 1.1.
const AdminsSeeAllKey = "access.admins_see_all"

// SetSetting stores value under key; an empty value removes the key.
func (d *DB) SetSetting(key, value string) error { return setSetting(d, key, value) }

// SetSetting is SetSetting inside a transaction: settings that belong together
// are stored all or none. The transaction moves the change counter, so readers
// look once for a change there is not.
func (tx *Tx) SetSetting(key, value string) error { return setSetting(tx, key, value) }

func setSetting(e execer, key, value string) error {
	var err error
	if value == "" {
		_, err = e.Exec("DELETE FROM server_settings WHERE key = ?", key)
	} else {
		_, err = e.Exec(`INSERT INTO server_settings(key, value) VALUES (?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	}
	return err
}

// Setting returns the value stored under key ("" when unset).
func (d *DB) Setting(key string) (string, error) { return setting(d, key) }

// Setting is Setting inside a transaction.
func (tx *Tx) Setting(key string) (string, error) { return setting(tx, key) }

func setting(q querier, key string) (string, error) {
	var v string
	err := q.QueryRow("SELECT value FROM server_settings WHERE key = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// Settings returns every setting whose key starts with prefix.
func (d *DB) Settings(prefix string) (map[string]string, error) { return settings(d, prefix) }

func settings(q querier, prefix string) (map[string]string, error) {
	return pairs[string, string](q, "SELECT key, value FROM server_settings WHERE substr(key, 1, ?) = ?", len(prefix), prefix)
}

// SessionInfo is one signed-in browser (the cookie itself is never stored). ID
// is the start of the hash its session is stored by: SQLite gives the number of
// a deleted row to a new one, and a session that ended must not stand for
// another.
type SessionInfo struct {
	ID, User, Created, LastSeen string
}

const sessionID = "substr(hash, 1, 16)"

// Sessions lists every session, most recently used first.
func (d *DB) Sessions() ([]SessionInfo, error) {
	return list(d, func(r scanner) (s SessionInfo, err error) {
		err = r.Scan(&s.ID, &s.User, &s.Created, &s.LastSeen)
		return s, err
	}, "SELECT "+sessionID+", username, created, last_seen FROM sessions ORDER BY last_seen DESC, rowid DESC")
}

// ErrNoSession is a session that ended already, ErrNoToken a token that is
// revoked or another account's.
var (
	ErrNoSession = errors.New("no such session")
	ErrNoToken   = errors.New("no token")
)

// DeleteSessionID ends session id (as listed by Sessions) and returns whose it
// was and since when.
func (d *DB) DeleteSessionID(id string) (user, created string, err error) {
	err = d.QueryRow("DELETE FROM sessions WHERE "+sessionID+" = ? RETURNING username, created", id).Scan(&user, &created)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNoSession
	}
	return user, created, err
}

// Snapshot writes a consistent copy of the database to path (VACUUM INTO);
// path must not exist yet, or be an empty file.
func (d *DB) Snapshot(path string) error {
	_, err := d.Exec("VACUUM INTO ?", path)
	return err
}

// DiskFull reports whether err is SQLite's for a disk with no room left; it
// is no syscall.ENOSPC.
func DiskFull(err error) bool {
	var e *sqlite.Error
	return errors.As(err, &e) && e.Code() == sqlite3.SQLITE_FULL
}

// Size is the database's size in bytes (pages in use and free).
func (d *DB) Size() (int64, error) {
	var n int64
	err := d.QueryRow("SELECT p.page_count * s.page_size FROM pragma_page_count() p, pragma_page_size() s").Scan(&n)
	return n, err
}

// Check runs SQLite's quick integrity check ("ok" when sound).
func (d *DB) Check() (string, error) {
	var res string
	err := d.QueryRow("PRAGMA quick_check").Scan(&res)
	return res, err
}

// Integrity runs SQLite's full integrity check ("ok" when sound): slower
// than Check, it reads every page and index (Admin › System, Run integrity).
func (d *DB) Integrity() (string, error) {
	var res string
	err := d.QueryRow("PRAGMA integrity_check").Scan(&res)
	return res, err
}

// ChatCount is the number of chat messages (events included).
func (d *DB) ChatCount() (int, error) {
	var n int
	err := d.QueryRow("SELECT count(*) FROM chat").Scan(&n)
	return n, err
}

// Version reads the schema version of the open database.
func (d *DB) Version() (int, error) {
	var v int
	err := d.QueryRow("PRAGMA user_version").Scan(&v)
	return v, err
}

// AuditFilter selects audit entries: by actor, by action (the action or its
// group: "login" also matches "login.fail"; "settings" also matches
// "setting.retention" and the others stored under "setting"), a page of them.
type AuditFilter struct {
	Actor, Action string
	Limit, Offset int
}

// AuditQuery returns one page of matching entries, newest first, and how
// many match in all.
func (d *DB) AuditQuery(f AuditFilter) ([]AuditEntry, int, error) {
	var where []string
	var args []any
	if f.Actor != "" {
		where, args = append(where, "actor = ?"), append(args, f.Actor)
	}
	if f.Action != "" {
		// setting.retention and two more are stored without the s
		where = append(where, "(action = ? OR substr(action, 1, ?) = ? OR ? = 'settings' AND substr(action, 1, 8) = 'setting.')")
		args = append(args, f.Action, len(f.Action)+1, f.Action+".", f.Action)
	}
	w := ""
	if len(where) > 0 {
		w = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := d.QueryRow("SELECT count(*) FROM audit"+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 {
		f.Limit = 100
	}
	out, err := d.audits(w+" ORDER BY id DESC LIMIT ? OFFSET ?", append(args, f.Limit, max(f.Offset, 0))...)
	return out, total, err
}

// audits reads rows of the audit log. The names in a lockout's row are typed
// by anyone: whatever their length, they are read cut.
func (d *DB) audits(where string, args ...any) ([]AuditEntry, error) {
	name := func(col string) string {
		return "CASE action WHEN '" + LoginLocked + "' THEN substr(" + col + ", 1, " + strconv.Itoa(config.MaxUsername+1) + ") ELSE " + col + " END"
	}
	return list(d, func(r scanner) (a AuditEntry, err error) {
		err = r.Scan(&a.ID, &a.TS, &a.Actor, &a.Action, &a.Target, &a.Detail)
		if a.Action == LoginLocked {
			a.Actor, a.Target = config.CutName(a.Actor), config.CutName(a.Target)
		}
		return a, err
	}, "SELECT id, ts, "+name("actor")+", action, "+name("target")+", detail FROM audit"+where, args...)
}

// AuditActors lists everyone who appears in the audit log, sorted. A name that
// stands as the actor of a failed login or a lockout alone was typed by anyone:
// it is left out.
func (d *DB) AuditActors() ([]string, error) {
	return column(d, "SELECT DISTINCT actor FROM audit WHERE action NOT IN (?, ?) OR actor = ? ORDER BY actor", LoginFail, LoginLocked, FailedLoginActor)
}
