package db

import (
	"fmt"
	"strconv"
	"time"
)

// Retention is how long things are kept, in days (Admin › System). 0
// keeps the audit log and the check runs for good. The check run days also
// keep what else quotes finding text or chat: stored rule results, finished
// webhook deliveries and notifications (an unread one at least
// UnreadNoticeDays). SessionDays is how long
// a session lives without being used; 0 there is the default, 14 days
// (SessionIdle): a session is never kept for good, and none lives longer
// than SessionMax from its login. ArchiveDays is how long an archived
// engagement is kept before it is deleted; 0 keeps it for good.
type Retention struct {
	AuditDays, CheckRunDays, SessionDays int
	ArchiveDays                          int
	ArchiveFrom                          time.Time // when the archive grace began; SetRetention passes over it
}

// Setting keys and defaults.
const (
	RetainAuditKey       = "retention.audit_days"     // default 0
	RetainCheckRunKey    = "retention.check_run_days" // default 90
	RetainSessionKey     = "retention.session_days"   // default 14
	RetainArchiveKey     = "retention.archive_days"   // default 0
	RetainArchiveFromKey = "retention.archive_from"   // when the archive days were changed last, or a backup restored
)

// retainMax is the longest retention one may set (ten years).
const retainMax = 3650

const (
	// ArchiveMinDays is the least number of archive days but 0: a 3 typed for
	// a 30 deletes nothing.
	ArchiveMinDays = 30
	// ArchiveGraceDays is how long no engagement is deleted after the archive
	// days were changed or a backup restored: time to see the dates and to
	// change the number back.
	ArchiveGraceDays = 7
)

// archiveDaysOK reports whether n is a number of archive days one may set.
func archiveDaysOK(n int) bool { return n == 0 || n >= ArchiveMinDays && n <= retainMax }

// DeleteOn is when an engagement archived at archivedAt is deleted: the
// archive days after it, and not before the grace is over. ok is false when
// the days are 0 and when either time does not read: it is not deleted then.
func (r Retention) DeleteOn(archivedAt string) (on time.Time, ok bool) {
	at, err := time.Parse(time.RFC3339, archivedAt)
	if r.ArchiveDays == 0 || r.ArchiveFrom.IsZero() || err != nil {
		return time.Time{}, false
	}
	on = at.UTC().AddDate(0, 0, r.ArchiveDays)
	if grace := r.ArchiveFrom.UTC().AddDate(0, 0, ArchiveGraceDays); grace.After(on) {
		on = grace
	}
	return on, true
}

// UnreadNoticeDays is the least a notification nobody read is kept when the
// check run days prune notifications: fewer days there delete the read ones
// sooner, not the list of someone who was away.
const UnreadNoticeDays = 90

// Base identifies the numbers of r, for a save that must not write over others.
func (r Retention) Base() string {
	return fmt.Sprintf("%d-%d-%d-%d", r.AuditDays, r.CheckRunDays, r.SessionDays, r.ArchiveDays)
}

// Retention returns the settings with the defaults applied (one query: it
// is read on every request through SessionUser).
func (d *DB) Retention() (Retention, error) { return retention(d) }

// Retention is Retention inside a transaction.
func (tx *Tx) Retention() (Retention, error) { return retention(tx) }

func retention(q querier) (Retention, error) {
	r := Retention{AuditDays: 0, CheckRunDays: 90, SessionDays: 14}
	set, err := settings(q, "retention.")
	if err != nil {
		return r, err
	}
	for key, n := range map[string]*int{RetainAuditKey: &r.AuditDays, RetainCheckRunKey: &r.CheckRunDays, RetainSessionKey: &r.SessionDays} {
		if v, ok := set[key]; ok && v != "" {
			if days, err := strconv.Atoi(v); err == nil && days >= 0 && days <= retainMax {
				*n = days
			}
		}
	}
	// a number or a time that does not read deletes no engagement
	if days, err := strconv.Atoi(set[RetainArchiveKey]); err == nil && archiveDaysOK(days) {
		r.ArchiveDays = days
	}
	if from, err := time.Parse(time.RFC3339, set[RetainArchiveFromKey]); err == nil {
		r.ArchiveFrom = from
	}
	return r, nil
}

// StartArchiveGrace lets no archived engagement be deleted by its age for
// ArchiveGraceDays from now.
func (d *DB) StartArchiveGrace() error { return d.SetSetting(RetainArchiveFromKey, d.stamp()) }

// SetRetention stores the settings; each value is 0–3650, the archive days
// not 1–29, or nothing is stored. Another number of archive days begins the
// grace. All of them are stored or none.
func (d *DB) SetRetention(r Retention) error {
	return d.Tx(func(tx *Tx) error { return tx.SetRetention(r) })
}

// SetRetention is SetRetention inside a transaction.
func (tx *Tx) SetRetention(r Retention) error {
	vals := [][2]any{{RetainAuditKey, r.AuditDays}, {RetainCheckRunKey, r.CheckRunDays}, {RetainSessionKey, r.SessionDays}}
	for _, kv := range vals {
		if n := kv[1].(int); n < 0 || n > retainMax {
			return fmt.Errorf("%s: %d is not between 0 and %d days", kv[0], n, retainMax)
		}
	}
	if !archiveDaysOK(r.ArchiveDays) {
		return fmt.Errorf("%s: %d is not 0 or between %d and %d days", RetainArchiveKey, r.ArchiveDays, ArchiveMinDays, retainMax)
	}
	old, err := tx.Retention()
	if err != nil {
		return err
	}
	for _, kv := range vals {
		if err := tx.SetSetting(kv[0].(string), strconv.Itoa(kv[1].(int))); err != nil {
			return err
		}
	}
	// a number without a grace would delete nothing for good
	if r.ArchiveDays != old.ArchiveDays || r.ArchiveDays > 0 && old.ArchiveFrom.IsZero() {
		if err := tx.SetSetting(RetainArchiveFromKey, tx.stamp()); err != nil {
			return err
		}
	}
	return tx.SetSetting(RetainArchiveKey, strconv.Itoa(r.ArchiveDays))
}

// Pruned counts what a Prune deleted (AIUsage: calls to the AI provider,
// which the audit days keep as long as the audit log and never fewer than
// AILimitDays; RuleResults: stored
// script and AI results, which the check run days keep; Deliveries: finished
// webhook deliveries, and Notifications, both kept by the check run days
// too).
type Pruned struct{ Audit, CheckRuns, Sessions, AIUsage, RuleResults, Deliveries, Notifications int }

// Prune deletes what is older than r allows at now: audit entries, finished
// check runs other than each finding's latest (their results and steps go
// with them), stored rule results, finished webhook deliveries other than
// each webhook's newest, notifications (an unread one only once it is
// UnreadNoticeDays old), and sessions not used for
// SessionDays or made longer than SessionMax ago. A value of 0 keeps that kind for good,
// except sessions: 0 there is the default idle time. Idempotency keys older
// than KeyTTL go whatever r says; they are not counted.
func (d *DB) Prune(now time.Time, r Retention) (Pruned, error) {
	var p Pruned
	cutoff := func(days int) string { return now.AddDate(0, 0, -days).UTC().Format(time.RFC3339) }
	del := func(n *int, q string, args ...any) error {
		res, err := d.Exec(q, args...)
		if err != nil {
			return err
		}
		k, err := res.RowsAffected()
		*n = int(k)
		return err
	}
	if r.AuditDays > 0 {
		if err := del(&p.Audit, "DELETE FROM audit WHERE ts < ?", cutoff(r.AuditDays)); err != nil {
			return p, err
		}
		// the AI spend limit sums the last AILimitDays days of usage: the rows
		// stay that long with fewer audit days too, or the limit would forget
		// what was spent
		if err := del(&p.AIUsage, "DELETE FROM ai_usage WHERE ts < ?", cutoff(max(r.AuditDays, AILimitDays))); err != nil {
			return p, err
		}
	}
	if r.CheckRunDays > 0 {
		// the latest run of a finding stays whatever its age (the Require
		// Check gate reads it), and so do the runs on its content: the open
		// checks read them for rules that failed in it (all of them when it
		// was cut off), and their results hold open violations' threads
		if err := del(&p.CheckRuns, `DELETE FROM check_runs WHERE finished != '' AND finished < ?
			AND id NOT IN (SELECT max(id) FROM check_runs GROUP BY eng, fid)
			AND content_hash != (SELECT n.content_hash FROM check_runs n
				WHERE n.eng = check_runs.eng AND n.fid = check_runs.fid ORDER BY n.id DESC LIMIT 1)`, cutoff(r.CheckRunDays)); err != nil {
			return p, err
		}
		// they quote finding text: kept no longer than the runs (a check
		// runs the rule again)
		if err := del(&p.RuleResults, "DELETE FROM rule_cache WHERE created < ?", now.AddDate(0, 0, -r.CheckRunDays).Unix()); err != nil {
			return p, err
		}
		// a delivery keeps its whole payload (chat text, titles) and a
		// notification its text: both kept no longer than the runs. A delivery
		// still waiting stays, and each webhook's newest one (the Last delivery
		// column reads it, Redeliver copies it). A notification nobody read
		// goes too, or the table grows for every account that never opens its
		// list, but not before it is UnreadNoticeDays old
		if err := del(&p.Deliveries, `DELETE FROM webhook_deliveries WHERE state != ? AND finished != '' AND finished < ?
			AND id NOT IN (SELECT max(id) FROM webhook_deliveries GROUP BY hook_id)`, DeliveryPending, cutoff(r.CheckRunDays)); err != nil {
			return p, err
		}
		if err := del(&p.Notifications, "DELETE FROM notifications WHERE ts < ? AND (read = 1 OR ts < ?)",
			cutoff(r.CheckRunDays), cutoff(max(r.CheckRunDays, UnreadNoticeDays))); err != nil {
			return p, err
		}
	}
	// the answers kept for idempotency keys, which can quote a finding: with
	// no call that brings a key, nothing else takes them (KeyBegin)
	if _, err := d.Exec("DELETE FROM mcp_keys WHERE created < ?", now.Add(-KeyTTL).UTC().Format(time.RFC3339)); err != nil {
		return p, err
	}
	// the sessions no login accepts any more: idle for the session days (the
	// default at 0, as sessionIdle), or made longer than SessionMax ago
	idle := time.Duration(r.SessionDays) * 24 * time.Hour
	if r.SessionDays == 0 {
		idle = SessionIdle
	}
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	if err := del(&p.Sessions, "DELETE FROM sessions WHERE last_seen < ? OR created < ?", at(now.Add(-idle)), at(now.Add(-SessionMax))); err != nil {
		return p, err
	}
	return p, nil
}

// sessionIdle is how long a session lives without being used: the
// retention's session days, or SessionIdle when that is 0.
func (d *DB) sessionIdle() time.Duration {
	r, err := d.Retention()
	if err != nil || r.SessionDays == 0 {
		return SessionIdle
	}
	return time.Duration(r.SessionDays) * 24 * time.Hour
}
