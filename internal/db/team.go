package db

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/config"
)

// Engagement teams: who works on an engagement. Directors see every engagement
// whether or not they are on its team, and so do admins unless AdminsSeeAllKey
// is "off".

// AddMembers puts users on eng's team (already members are kept).
func (d *DB) AddMembers(eng string, users ...string) error {
	return d.TxFor(eng, func(tx *Tx) error { return tx.AddMembers(eng, users...) })
}

// AddMembers is AddMembers inside a transaction.
func (tx *Tx) AddMembers(eng string, users ...string) error {
	tx.touch(eng)
	joined := tx.stamp()
	for _, u := range users {
		if _, err := tx.Exec("INSERT OR IGNORE INTO engagement_members(eng, username, joined) VALUES (?, ?, ?)", eng, u, joined); err != nil {
			return err
		}
	}
	return nil
}

// BackfillTeams finishes the v5 team backfill once (pending since v11):
// every account goes on each engagement in engs (the ones on disk) whose
// team is empty and was never changed by hand. Without any account yet it
// waits for a later call, unless engs is empty: then there is nothing to
// fill, and every engagement made from now on gets its team by hand (a new
// data folder, whose first account /setup makes while the server runs).
func (d *DB) BackfillTeams(engs []string) error {
	return d.Tx(func(tx *Tx) error {
		var pending int
		if err := tx.QueryRow("SELECT count(*) FROM server_settings WHERE key = ?", teamBackfillKey).Scan(&pending); err != nil || pending == 0 {
			return err
		}
		if len(engs) == 0 {
			_, err := tx.Exec("DELETE FROM server_settings WHERE key = ?", teamBackfillKey)
			return err
		}
		users, err := column(tx, "SELECT username FROM users ORDER BY username")
		if err != nil || len(users) == 0 {
			return err
		}
		for _, eng := range engs {
			var n int
			if err := tx.QueryRow(`SELECT (SELECT count(*) FROM engagement_members WHERE eng = ?) +
				(SELECT count(*) FROM audit WHERE target = ? AND action IN ('eng.create', 'eng.member.add', 'eng.member.remove'))`, eng, eng).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				if err := tx.AddMembers(eng, users...); err != nil {
					return err
				}
			}
		}
		_, err = tx.Exec("DELETE FROM server_settings WHERE key = ?", teamBackfillKey)
		return err
	})
}

// RemoveMember takes user off eng's team and deletes user's notifications
// of eng, in one transaction.
func (d *DB) RemoveMember(eng, user string) error {
	return d.TxFor(eng, func(tx *Tx) error { return tx.RemoveMember(eng, user) })
}

// RemoveMember is RemoveMember inside a transaction (one of TxFor(eng)).
func (tx *Tx) RemoveMember(eng, user string) error {
	if _, err := tx.Exec("DELETE FROM engagement_members WHERE eng = ? AND username = ?", eng, user); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM board_seen WHERE eng = ? AND username = ?", eng, user); err != nil {
		return err
	}
	_, err := tx.Exec("DELETE FROM notifications WHERE eng = ? AND username = ?", eng, user)
	return err
}

// Members lists eng's team, sorted.
func (d *DB) Members(eng string) ([]string, error) { return members(d, eng) }

// Members is Members inside a transaction.
func (tx *Tx) Members(eng string) ([]string, error) { return members(tx, eng) }

func members(q querier, eng string) ([]string, error) {
	out, err := column(q, "SELECT username FROM engagement_members WHERE eng = ? ORDER BY username", eng)
	if out == nil && err == nil {
		out = []string{}
	}
	return out, err
}

// IsMember reports whether user is on eng's team.
func (d *DB) IsMember(eng, user string) (bool, error) {
	var n int
	err := d.QueryRow("SELECT count(*) FROM engagement_members WHERE eng = ? AND username = ?", eng, user).Scan(&n)
	return n > 0, err
}

// MemberOf returns the engagements whose team user is on.
func (d *DB) MemberOf(user string) (map[string]bool, error) {
	return set[string](d, "SELECT eng FROM engagement_members WHERE username = ?", user)
}

// MemberRole is the role user has on eng's team: "" (the account's, or no
// member), "reviewer" or "lead".
func (d *DB) MemberRole(eng, user string) (string, error) { return memberRole(d, eng, user) }

// MemberRole is MemberRole inside a transaction.
func (tx *Tx) MemberRole(eng, user string) (string, error) { return memberRole(tx, eng, user) }

func memberRole(q querier, eng, user string) (string, error) {
	var role string
	err := q.QueryRow("SELECT role FROM engagement_members WHERE eng = ? AND username = ?", eng, user).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return role, err
}

// MemberRoles are the roles user has on teams, by engagement; one where the
// account's role counts is left out.
func (d *DB) MemberRoles(user string) (map[string]string, error) { return memberRoles(d, user) }

func memberRoles(q querier, user string) (map[string]string, error) {
	return pairs[string, string](q, "SELECT eng, role FROM engagement_members WHERE username = ? AND role <> ''", user)
}

// TeamRoles are the roles on eng's team, by user; who has the account's is left
// out.
func (d *DB) TeamRoles(eng string) (map[string]string, error) { return teamRoles(d, eng) }

// TeamRoles is TeamRoles inside a transaction.
func (tx *Tx) TeamRoles(eng string) (map[string]string, error) { return teamRoles(tx, eng) }

func teamRoles(q querier, eng string) (map[string]string, error) {
	return pairs[string, string](q, "SELECT username, role FROM engagement_members WHERE eng = ? AND role <> ''", eng)
}

// MembersWithRole are the enabled accounts that have role on a team, by
// engagement and in the order of their names: Username, Role and MCP only.
func (d *DB) MembersWithRole(role string) (map[string][]config.User, error) {
	out := map[string][]config.User{}
	if err := each(d, func(r scanner) error {
		var eng string
		var u config.User
		err := r.Scan(&eng, &u.Username, &u.Role, &u.MCP)
		out[eng] = append(out[eng], u)
		return err
	}, `SELECT m.eng, u.username, u.role, u.mcp_account FROM engagement_members m JOIN users u ON u.username = m.username
		WHERE m.role = ? AND u.disabled = 0 ORDER BY m.eng, u.username`, role); err != nil {
		return nil, err
	}
	return out, nil
}

// SetMemberRole gives user a role on eng's team; false: not on the team. The
// engagement counts as changed, so what is kept per state of it is read again.
func (tx *Tx) SetMemberRole(eng, user, role string) (bool, error) {
	res, err := tx.Exec("UPDATE engagement_members SET role = ? WHERE eng = ? AND username = ?", role, eng, user)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	tx.touch(eng)
	return true, nil
}

// ErrArchived: the engagement is archived, so it can be read but not changed.
var ErrArchived = errors.New("the engagement is archived (read only)")

// EngMeta is what the database knows about an engagement beyond its files.
type EngMeta struct {
	Archived               bool
	ArchivedAt, ArchivedBy string
}

// EngMeta returns eng's archive state. A deleted engagement reads as archived
// when it was deleted, for good: its row in engagement_meta is gone, and a save
// that waited for the lock would make its folder again.
func (d *DB) EngMeta(eng string) (EngMeta, error) {
	var m EngMeta
	err := d.QueryRow(`SELECT at, by FROM (SELECT 0 AS o, deleted_at AS at, deleted_by AS by FROM deleted_engagements WHERE eng = ?1
		UNION ALL SELECT 1, archived_at, archived_by FROM engagement_meta WHERE eng = ?1) ORDER BY o LIMIT 1`, eng).Scan(&m.ArchivedAt, &m.ArchivedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return EngMeta{}, nil
	}
	m.Archived = m.ArchivedAt != ""
	return m, err
}

// archivedSQL is whether the engagement ?1 is archived. A deleted one is, as in
// EngMeta.
const archivedSQL = `(EXISTS(SELECT 1 FROM deleted_engagements WHERE eng = ?1)
	OR EXISTS(SELECT 1 FROM engagement_meta WHERE eng = ?1 AND archived_at <> ''))`

// Archived reports, inside a transaction, whether eng is archived, so a
// write can't slip in next to an archive.
func (tx *Tx) Archived(eng string) (bool, error) {
	var is bool
	err := tx.QueryRow("SELECT "+archivedSQL, eng).Scan(&is)
	return is, err
}

// ArchivedEngagements returns every archived engagement with its state.
func (d *DB) ArchivedEngagements() (map[string]EngMeta, error) {
	out := map[string]EngMeta{}
	if err := each(d, func(r scanner) error {
		var e string
		m := EngMeta{Archived: true}
		err := r.Scan(&e, &m.ArchivedAt, &m.ArchivedBy)
		out[e] = m
		return err
	}, "SELECT eng, archived_at, archived_by FROM engagement_meta WHERE archived_at != ''"); err != nil {
		return nil, err
	}
	return out, nil
}

// Archive makes eng read-only, recording who did it and when.
func (d *DB) Archive(eng, by string, line ...Line) error {
	return d.TxFor(eng, func(tx *Tx) error {
		if _, err := tx.Exec(`INSERT INTO engagement_meta(eng, archived_at, archived_by) VALUES (?, ?, ?)
			ON CONFLICT(eng) DO UPDATE SET archived_at = excluded.archived_at, archived_by = excluded.archived_by`, eng, d.stamp(), by); err != nil {
			return err
		}
		return tx.lines(line)
	})
}

// Unarchive opens eng for changes again.
func (d *DB) Unarchive(eng string, line ...Line) error {
	return d.TxFor(eng, func(tx *Tx) error {
		if _, err := tx.Exec("UPDATE engagement_meta SET archived_at = '', archived_by = '' WHERE eng = ?", eng); err != nil {
			return err
		}
		return tx.lines(line)
	})
}

// AuditEntry is one line of the audit log.
type AuditEntry struct {
	ID                                int64
	TS, Actor, Action, Target, Detail string
}

// Audit appends to the audit log. It is not a content or workflow change,
// so no change counter moves.
func (d *DB) Audit(actor, action, target, detail string) error {
	_, err := d.Exec("INSERT INTO audit(ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)", d.stamp(), actor, action, target, detail)
	return err
}

// AuditLogged is Audit for a change that is made already: when the line cannot
// be written, the change stays and lg, the service log, says so.
func (d *DB) AuditLogged(lg *slog.Logger, actor, action, target, detail string) {
	if err := d.Audit(actor, action, target, detail); err != nil {
		lg.Error("a change is not in the audit log", "action", action, "user", actor, "err", err)
	}
}

// Audit is Audit inside a transaction: the line stands or falls with what it
// is about.
func (tx *Tx) Audit(actor, action, target, detail string) error {
	_, err := tx.Exec("INSERT INTO audit(ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)", tx.stamp(), actor, action, target, detail)
	return err
}

// Line is a line for the audit log that a change takes along. It is written in
// the transaction of the change: without the line there is no change, and none
// that is told as failed stands.
type Line struct{ Actor, Action, Target, Detail string }

func (tx *Tx) lines(ls []Line) error {
	for _, l := range ls {
		if err := tx.Audit(l.Actor, l.Action, l.Target, l.Detail); err != nil {
			return err
		}
	}
	return nil
}

// FailedLoginActor is the audit actor of failed logins: the typed name is
// anyone's choice, so it goes in the target, never in the actor list.
const FailedLoginActor = "(anonymous)"

// The actions AuditLoginFail records: a wrong name or password, and a wrong
// code after a right password (somebody has the password). LoginLocked is the
// lockout that follows several of them; its names are cut as theirs are.
const (
	LoginFail     = "login.fail"
	LoginCodeFail = "login.code.fail"
	LoginLocked   = "login.lockout"
)

// AuditLoginFail records a failed login (action) for the typed name: repeats
// within the hour update one row with a count ("3 attempts"), so failures
// can't grow the log without bound.
func (d *DB) AuditLoginFail(action, name string) error {
	name = config.CutName(name) // typed by anyone: keep the log small
	return d.Tx(func(tx *Tx) error {
		now := d.now()
		n := 1
		var id int64
		var detail string
		err := tx.QueryRow(`SELECT id, detail FROM audit WHERE action = ? AND actor = ? AND target = ? AND ts >= ?
			ORDER BY id DESC LIMIT 1`, action, FailedLoginActor, name, now.Add(-time.Hour).UTC().Format(time.RFC3339)).Scan(&id, &detail)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		default:
			// the row moves to the top of the log with the new count
			prev, _ := strconv.Atoi(strings.Fields(detail + " 0")[0])
			n = prev + 1
			if _, err := tx.Exec("DELETE FROM audit WHERE id = ?", id); err != nil {
				return err
			}
		}
		text := "1 attempt"
		if n > 1 {
			text = strconv.Itoa(n) + " attempts"
		}
		_, err = tx.Exec("INSERT INTO audit(ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)", d.stamp(), FailedLoginActor, action, name, text)
		return err
	})
}

// AuditLog returns the newest limit entries, newest first.
func (d *DB) AuditLog(limit int) ([]AuditEntry, error) {
	return d.audits(" ORDER BY id DESC LIMIT ?", limit)
}

// Connection is a personal key for an outside service (stored encrypted).
type Connection struct{ Service, Created string }

// SetConnection stores (or replaces) user's encrypted key for service.
func (d *DB) SetConnection(user, service, secretEnc string, line ...Line) error {
	return d.Tx(func(tx *Tx) error {
		_, err := tx.Exec(`INSERT INTO connections(username, service, secret_enc, created) VALUES (?, ?, ?, ?)
			ON CONFLICT(username, service) DO UPDATE SET secret_enc = excluded.secret_enc, created = excluded.created`,
			user, service, secretEnc, d.stamp())
		if err != nil && strings.Contains(err.Error(), "FOREIGN KEY") {
			return fmt.Errorf("no user %s", user)
		}
		if err != nil {
			return err
		}
		return tx.lines(line)
	})
}

// Connection returns user's encrypted key for service.
func (d *DB) Connection(user, service string) (string, bool, error) {
	var enc string
	err := d.QueryRow("SELECT secret_enc FROM connections WHERE username = ? AND service = ?", user, service).Scan(&enc)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return enc, err == nil, err
}

// Connections lists user's connected services.
func (d *DB) Connections(user string) ([]Connection, error) {
	return list(d, func(r scanner) (c Connection, err error) {
		err = r.Scan(&c.Service, &c.Created)
		return c, err
	}, "SELECT service, created FROM connections WHERE username = ? ORDER BY service", user)
}

// DeleteConnection removes user's key for service.
func (d *DB) DeleteConnection(user, service string, line ...Line) error {
	return d.Tx(func(tx *Tx) error {
		if _, err := tx.Exec("DELETE FROM connections WHERE username = ? AND service = ?", user, service); err != nil {
			return err
		}
		return tx.lines(line)
	})
}

// SetNotify turns delivery of event over channel on or off for user.
func (d *DB) SetNotify(user, event, channel string, on bool) error {
	return d.SetNotifyChoices(user, []NotifyChoice{{Event: event, Channel: channel, On: on}})
}

// NotifyChoice is one event/channel switch.
type NotifyChoice struct {
	Event, Channel string
	On             bool
}

// SetNotifyChoices applies all of user's choices in one transaction: all
// of them or none.
func (d *DB) SetNotifyChoices(user string, cs []NotifyChoice) error {
	return d.Tx(func(tx *Tx) error {
		for _, c := range cs {
			var err error
			if c.On {
				_, err = tx.Exec("INSERT OR IGNORE INTO notify_prefs(username, event, channel) VALUES (?, ?, ?)", user, c.Event, c.Channel)
			} else {
				_, err = tx.Exec("DELETE FROM notify_prefs WHERE username = ? AND event = ? AND channel = ?", user, c.Event, c.Channel)
			}
			if err != nil {
				return err
			}
		}
		// from now on the user's own choice counts, not the default
		_, err := tx.Exec("UPDATE users SET notify_set = 1 WHERE username = ?", user)
		return err
	})
}

// DefaultChannel is where every event goes for a user who never chose.
const DefaultChannel = "app"

// notifySet reports whether user ever saved notification choices.
func (d *DB) notifySet(user string) bool {
	var set int
	d.QueryRow("SELECT notify_set FROM users WHERE username = ?", user).Scan(&set)
	return set == 1
}

// Wants reports whether user wants event delivered over channel: the saved
// choice, or in app only when the user never chose.
func (d *DB) Wants(user, event, channel string) bool {
	if !d.notifySet(user) {
		return channel == DefaultChannel
	}
	var n int
	d.QueryRow("SELECT COUNT(*) FROM notify_prefs WHERE username = ? AND event = ? AND channel = ?", user, event, channel).Scan(&n)
	return n > 0
}

// NotifyChoices is NotifyPrefs with the default (every event in app) for a
// user who never chose.
func (d *DB) NotifyChoices(user string, events []string) (map[string][]string, error) {
	if d.notifySet(user) {
		return d.NotifyPrefs(user)
	}
	out := map[string][]string{}
	for _, e := range events {
		out[e] = []string{DefaultChannel}
	}
	return out, nil
}

// NotifyPrefs returns user's channels per event (sorted).
func (d *DB) NotifyPrefs(user string) (map[string][]string, error) {
	out := map[string][]string{}
	if err := each(d, func(r scanner) error {
		var e, c string
		err := r.Scan(&e, &c)
		out[e] = append(out[e], c)
		return err
	}, "SELECT event, channel FROM notify_prefs WHERE username = ? ORDER BY channel", user); err != nil {
		return nil, err
	}
	return out, nil
}
