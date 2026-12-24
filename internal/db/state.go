package db

import (
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/abno525/yars/internal/chat"
)

// Reviewer is an assigned reviewer; ClearedHash is the hash of finding.md
// when they cleared it ("" = not cleared). A clearance counts only while the
// file still has that hash, so any change of the text voids it; a change of
// the attachments in verification clears it (store).
//
// SignedHash is the full digest of finding.md at their last sign-off ("" =
// never). It is not a sign-off: it stays when ClearedHash is emptied, so a
// page can show what changed since.
type Reviewer struct{ Name, ClearedHash, SignedHash string }

// State is a finding's workflow state. A finding with no stored state is a
// draft with no reviewers.
type State struct {
	Status                     string
	Reviewers                  []Reviewer
	ReturnedBy, ReturnedReason string
	// RetestSource is the finding a retest's copy came from ("" = no copy).
	// RetestResult is a result not yet in the copy's file (StoredResults).
	RetestSource, RetestResult string
	// ApprovedHash is the finding.md hash at approval; a complete finding
	// whose content no longer matches is back in verification.
	ApprovedHash string
	// WithdrawnBy and WithdrawnReason say who took the finding out of the
	// report and why (status withdrawn).
	WithdrawnBy, WithdrawnReason string
	// WithdrawnType is why in one word (workflow.WithdrawTypes; "" = withdrawn
	// before types). WithdrawnDup is the ID of the finding a duplicate repeats.
	WithdrawnType, WithdrawnDup string
}

func scanState(sc interface{ Scan(...any) error }) (string, State, error) {
	var fid string
	var s State
	err := sc.Scan(&fid, &s.Status, &s.ReturnedBy, &s.ReturnedReason, &s.RetestSource, &s.RetestResult, &s.ApprovedHash,
		&s.WithdrawnBy, &s.WithdrawnReason, &s.WithdrawnType, &s.WithdrawnDup)
	return fid, s, err
}

const stateCols = "fid, status, returned_by, returned_reason, retest_source, retest_result, approved_hash, withdrawn_by, withdrawn_reason, withdrawn_type, withdrawn_dup"

// querier is what both *DB and *Tx can run reads on.
type querier interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}

// State returns one finding's workflow state.
func (d *DB) State(eng, fid string) (State, error) { return stateOf(d, eng, fid) }

// State reads one finding's state inside the transaction, so a
// read-modify-write can't lose a concurrent writer's change.
func (tx *Tx) State(eng, fid string) (State, error) { return stateOf(tx, eng, fid) }

func stateOf(q querier, eng, fid string) (State, error) {
	all, err := states(q, eng, fid)
	if err != nil {
		return State{}, err
	}
	if s, ok := all[fid]; ok {
		return s, nil
	}
	return State{Status: "draft"}, nil
}

// States returns the stored state of every finding in an engagement, by ID.
func (d *DB) States(eng string) (map[string]State, error) { return states(d, eng, "") }

// Known reports whether the database knows a finding ID: a finding had it that
// a push deleted (FindingsGone) or that moved, or a row still names it
// (knownSQL). A new finding must not reuse such an ID, or it would inherit what
// is kept, and links to the old one would open it. The ID counts as it is
// written there: who asks for a number compares KnownIDs by number, as F-1 is
// F-001.
func (d *DB) Known(eng, fid string) (bool, error) {
	var is bool
	err := d.QueryRow("SELECT EXISTS(SELECT 1 FROM ("+knownSQL+") WHERE eng = ? AND fid = ?)", eng, fid).Scan(&is)
	return is, err
}

// knownSQL lists what Known counts. Before used_numbers a deleted draft was
// recorded nowhere, so every table that names a finding by its ID counts, and
// the folder that a scan issue became.
const knownSQL = `SELECT eng, fid FROM used_numbers UNION SELECT eng, fid FROM finding_state UNION SELECT eng, fid FROM reviewers UNION SELECT eng, fid FROM chat
	UNION SELECT from_eng, from_fid FROM moves UNION SELECT to_eng, to_fid FROM moves WHERE to_eng <> ''
	UNION SELECT eng, withdrawn_dup FROM finding_state WHERE substr(withdrawn_dup, 1, 2) = 'F-'
	UNION SELECT eng, fid FROM check_runs UNION SELECT eng, fid FROM dismissals UNION SELECT eng, fid FROM redactions UNION SELECT eng, fid FROM template_seen
	UNION SELECT eng, fid FROM notifications WHERE eng <> '' AND fid <> ''
	UNION SELECT eng, finding FROM board_notes WHERE finding NOT IN ('', '` + pendingFinding + `')
	UNION SELECT eng, finding FROM export_remote WHERE substr(finding, 1, 2) = 'F-' UNION SELECT eng, finding FROM export_files WHERE substr(finding, 1, 2) = 'F-'
	UNION SELECT eng, substr(ref, 1, 1 + instr(substr(ref || '-', 3), '-')) FROM scan_issues WHERE state = 'finding' AND substr(ref, 1, 2) = 'F-'`

// KnownIDs lists the finding IDs of an engagement that Known reports, sorted
// as text.
func (d *DB) KnownIDs(eng string) ([]string, error) {
	return column(d, "SELECT fid FROM ("+knownSQL+") WHERE eng = ? ORDER BY fid", eng)
}

// KnownEngagements lists the engagements that hold a finding ID Known
// reports, sorted.
func (d *DB) KnownEngagements() ([]string, error) {
	return column(d, "SELECT DISTINCT eng FROM ("+knownSQL+") ORDER BY eng")
}

// StoredResults lists the engagements with a retest copy whose result is still
// in the database, sorted. The result belongs in the finding's file; 1.0 kept
// it here.
func (d *DB) StoredResults() ([]string, error) {
	return column(d, "SELECT DISTINCT eng FROM finding_state WHERE retest_result <> '' AND retest_source <> '' ORDER BY eng")
}

// ClearRetestResult empties a finding's stored retest result: it is in the
// finding's file.
func (tx *Tx) ClearRetestResult(eng, fid string) error {
	tx.touch(eng)
	_, err := tx.Exec("UPDATE finding_state SET retest_result = '' WHERE eng = ? AND fid = ?", eng, fid)
	return err
}

// column reads a query's one text column.
func column(d *DB, q string, args ...any) ([]string, error) {
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// purgeTables are the tables with a row per engagement in the column eng that
// go with it. A new table with that column belongs here or in keptTables
// (purge_test.go).
var purgeTables = []string{"finding_state", "reviewers", "chat", "chat_edits", "chat_hidden", "check_runs", "dismissals", "engagement_members", "engagement_meta",
	"board_notes", "board_messages", "board_seen", "redactions", "purged_blobs", "report_issues", "id_reservations", "template_seen",
	"used_numbers", "scan_issues", "scan_imports", "engagement_contacts", "engagement_accounts", "export_history", "export_remote", "export_files", "notifications"}

// deletedEvent is store.EventEngDeleted: the one webhook delivery that
// outlives its engagement.
const deletedEvent = "engagement.deleted"

// purgeSQL are the statements that delete the rows of the engagements that
// match: "= ?" for one, or "IN (…)". Besides purgeTables these are the
// results of its check runs, the assets of its scan issues, the webhook
// deliveries whose payload names it (one that is no JSON names none) and its
// journal rows (intentKey). Of the moves those from it go, and those to it
// that are not done: the finding is still where it was, and the row would lock
// it. One that is done leads nowhere then and keeps the old number taken. Each
// takes the arguments of match once.
func purgeSQL(match string) []string {
	out := []string{"DELETE FROM check_results WHERE run_id IN (SELECT id FROM check_runs WHERE eng " + match + ")",
		"DELETE FROM scan_assets WHERE issue IN (SELECT id FROM scan_issues WHERE eng " + match + ")"}
	for _, t := range purgeTables {
		out = append(out, "DELETE FROM "+t+" WHERE eng "+match)
	}
	return append(out,
		"DELETE FROM moves WHERE from_eng "+match,
		"DELETE FROM moves WHERE done = 0 AND to_eng "+match,
		"UPDATE moves SET to_eng = '', to_fid = '', to_dir = '' WHERE to_eng "+match,
		"DELETE FROM webhook_deliveries WHERE event <> '"+deletedEvent+"' AND CASE WHEN json_valid(payload) THEN json_extract(payload, '$.engagement') END "+match,
		// 8 is the place after "intent:"; no LIKE: "_" is allowed in an ID
		"DELETE FROM server_settings WHERE substr(key, 1, 7) = '"+intentPrefix+"' AND substr(key, 8, instr(key, '/') - 8) "+match)
}

// numberedTables are the purged tables whose rows are written again by their
// number alone, by a check or a send that can still be at work when the row is
// purged. SQLite gives the number of a deleted newest row to the next one, so
// a purge keeps the last number (lastIDPrefix) and their inserts take nextID.
var numberedTables = []string{"check_runs", "webhook_deliveries"}

// lastIDPrefix starts the setting that holds the last number of one of
// numberedTables at a purge.
const lastIDPrefix = "last_id."

// nextID is the SQL of the next number of table, one of numberedTables: above
// every row there is and every row a purge took.
func nextID(table string) string {
	return "(SELECT 1 + max(COALESCE((SELECT max(id) FROM " + table + "), 0)," +
		" COALESCE((SELECT CAST(value AS INTEGER) FROM server_settings WHERE key = '" + lastIDPrefix + table + "'), 0)))"
}

// purge runs purgeSQL for match with its arguments in tx, all or nothing with
// what else tx does.
func purge(tx *sql.Tx, match string, args ...any) error {
	for _, t := range numberedTables {
		// before the rows go; a number kept earlier can be the higher one
		if _, err := tx.Exec("INSERT INTO server_settings(key, value) SELECT ?, "+nextID(t)+" - 1 WHERE true"+
			" ON CONFLICT(key) DO UPDATE SET value = excluded.value", lastIDPrefix+t); err != nil {
			return err
		}
	}
	for _, q := range purgeSQL(match) {
		if _, err := tx.Exec(q, args...); err != nil {
			return err
		}
	}
	return dropScanTemplates(tx)
}

// Purge deletes every row of an engagement but those of keptTables
// (purge_test.go): when it is deleted, and when an engagement is made under
// the ID of one that somebody removed by hand.
func (tx *Tx) Purge(eng string) error {
	tx.touch(eng)
	return purge(tx.Tx, "= ?", eng)
}

func states(d querier, eng, fid string) (map[string]State, error) {
	q, args := "SELECT "+stateCols+" FROM finding_state WHERE eng = ?", []any{eng}
	rq, rargs := "SELECT fid, username, COALESCE(cleared_hash, ''), signed_hash FROM reviewers WHERE eng = ?", []any{eng}
	if fid != "" {
		q, args = q+" AND fid = ?", append(args, fid)
		rq, rargs = rq+" AND fid = ?", append(rargs, fid)
	}
	out := map[string]State{}
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		f, s, err := scanState(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out[f] = s
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rrows, err := d.Query(rq+" ORDER BY rowid", rargs...)
	if err != nil {
		return nil, err
	}
	defer rrows.Close()
	for rrows.Next() {
		var f string
		var r Reviewer
		if err := rrows.Scan(&f, &r.Name, &r.ClearedHash, &r.SignedHash); err != nil {
			return nil, err
		}
		s, ok := out[f]
		if !ok {
			s.Status = "draft"
		}
		s.Reviewers = append(s.Reviewers, r)
		out[f] = s
	}
	return out, rrows.Err()
}

// PutState replaces a finding's whole workflow state.
func (tx *Tx) PutState(eng, fid string, s State) error {
	tx.touch(eng)
	if s.Status == "" {
		s.Status = "draft"
	}
	_, err := tx.Exec(`INSERT INTO finding_state(eng, fid, status, returned_by, returned_reason, retest_source, retest_result, approved_hash,
		withdrawn_by, withdrawn_reason, withdrawn_type, withdrawn_dup)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(eng, fid) DO UPDATE SET status = excluded.status, returned_by = excluded.returned_by,
		returned_reason = excluded.returned_reason, retest_source = excluded.retest_source, retest_result = excluded.retest_result,
		approved_hash = excluded.approved_hash, withdrawn_by = excluded.withdrawn_by, withdrawn_reason = excluded.withdrawn_reason,
		withdrawn_type = excluded.withdrawn_type, withdrawn_dup = excluded.withdrawn_dup`,
		eng, fid, s.Status, s.ReturnedBy, s.ReturnedReason, s.RetestSource, s.RetestResult, s.ApprovedHash, s.WithdrawnBy, s.WithdrawnReason, s.WithdrawnType, s.WithdrawnDup)
	if err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM reviewers WHERE eng = ? AND fid = ?", eng, fid); err != nil {
		return err
	}
	for _, r := range s.Reviewers {
		var h any
		if r.ClearedHash != "" {
			h = r.ClearedHash
		}
		if _, err := tx.Exec("INSERT INTO reviewers(eng, fid, username, cleared_hash, signed_hash) VALUES (?, ?, ?, ?, ?)", eng, fid, r.Name, h, r.SignedHash); err != nil {
			return err
		}
	}
	return nil
}

const msgCols = "fid, id, ts, username, text, section, reply, resolves, reopens, event, kind, edited, deleted, deleted_by, token"

func scanMsg(sc interface{ Scan(...any) error }) (string, chat.Message, error) {
	var fid, ts, edited, deleted string
	var m chat.Message
	if err := sc.Scan(&fid, &m.ID, &ts, &m.User, &m.Text, &m.Section, &m.Reply, &m.Resolves, &m.Reopens, &m.Event, &m.Kind, &edited, &deleted, &m.DeletedBy, &m.Token); err != nil {
		return "", m, err
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	m.TS = t
	if err == nil && edited != "" {
		m.Edited, err = time.Parse(time.RFC3339Nano, edited)
	}
	m.Deleted = deleted != ""
	return fid, m, err
}

// EditMessage replaces the text of message id of finding eng/fid and keeps
// the text it had (chat_edits). The row is found by engagement, finding and
// id together: an id of another finding changes nothing (false). The notices
// its writer's messages in that thread left lose their text, as after a
// delete: a notice holds the text of the time it was written, and the writer
// replaced it.
func (tx *Tx) EditMessage(eng, fid, id, text string, at time.Time) (bool, error) {
	tx.touch(eng)
	user, thread, ok, err := tx.liveMessage(eng, fid, id)
	if err != nil || !ok {
		return false, err
	}
	ts := at.UTC().Format(time.RFC3339Nano)
	if _, err := tx.Exec("INSERT INTO chat_edits(eng, fid, msg, ts, text) SELECT eng, fid, id, ?, text FROM chat WHERE eng = ? AND fid = ? AND id = ? AND deleted = ''",
		ts, eng, fid, id); err != nil {
		return false, err
	}
	if _, err := tx.Exec("UPDATE chat SET text = ?, edited = ?, rev = rev + 1 WHERE eng = ? AND fid = ? AND id = ? AND deleted = ''", text, ts, eng, fid, id); err != nil {
		return false, err
	}
	if _, err := tx.Exec(emptyNotices, eng, fid, user, thread); err != nil {
		return false, err
	}
	return true, nil
}

// emptyNotices takes the text out of the notices a writer's messages in one
// thread of a finding left (a notice names the thread, not the message).
const emptyNotices = "UPDATE notifications SET text = '' WHERE eng = ? AND fid = ? AND actor = ? AND thread = ?"

// liveMessage is the writer and the thread (its root's id) of message id of
// finding eng/fid; false when there is none or it was deleted.
func (tx *Tx) liveMessage(eng, fid, id string) (user, thread string, ok bool, err error) {
	var reply string
	err = tx.QueryRow("SELECT username, reply FROM chat WHERE eng = ? AND fid = ? AND id = ? AND deleted = ''", eng, fid, id).Scan(&user, &reply)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if reply == "" {
		reply = id
	}
	return user, reply, true, nil
}

// DeleteMessage empties message id of finding eng/fid and marks it deleted by
// the account by: the row keeps its place, user and time. The earlier texts
// kept for it go too, and the notices its writer's messages in that thread
// left lose their text (a notice names the thread, not the message). The row is
// found by engagement, finding and id together (false: none, or deleted before).
func (tx *Tx) DeleteMessage(eng, fid, id, by string, at time.Time) (bool, error) {
	tx.touch(eng)
	user, thread, ok, err := tx.liveMessage(eng, fid, id)
	if err != nil || !ok {
		return false, err
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{"UPDATE chat SET text = '', deleted = ?, deleted_by = ?, rev = rev + 1 WHERE eng = ? AND fid = ? AND id = ?", []any{at.UTC().Format(time.RFC3339Nano), by, eng, fid, id}},
		// by the message's id alone (unique over the table): the kept texts
		// of a message that moved to another finding since (a merge) go too
		{"DELETE FROM chat_edits WHERE msg = ?", []any{id}},
		{emptyNotices, []any{eng, fid, user, thread}},
	} {
		if _, err := tx.Exec(q.sql, q.args...); err != nil {
			return false, err
		}
	}
	return true, nil
}

// ChatEdits are the earlier texts kept for message id of finding eng/fid,
// oldest first (none after its delete).
func (d *DB) ChatEdits(eng, fid, id string) ([]string, error) {
	return column(d, "SELECT text FROM chat_edits WHERE eng = ? AND fid = ? AND msg = ? ORDER BY id", eng, fid, id)
}

// Messages returns a finding's chat in posting order.
func (d *DB) Messages(eng, fid string) ([]chat.Message, error) { return findingMessages(d, eng, fid) }

// Messages reads a finding's chat inside the transaction (validate, then
// add, without a concurrent post slipping in between).
func (tx *Tx) Messages(eng, fid string) ([]chat.Message, error) { return findingMessages(tx, eng, fid) }

func findingMessages(q querier, eng, fid string) ([]chat.Message, error) {
	all, err := messages(q, "SELECT "+msgCols+" FROM chat WHERE eng = ? AND fid = ? ORDER BY seq", eng, fid)
	return all[fid], err
}

// ChatStamp identifies a finding's chat without reading it: the number of
// messages, the highest message sequence number and the number of edits and
// deletes made to them ("<n>.<seq>.<revisions>"). Any post, workflow event,
// edit, delete or purge changes it.
func (d *DB) ChatStamp(eng, fid string) (string, error) {
	var n, seq, rev int64
	err := d.QueryRow("SELECT COUNT(*), COALESCE(MAX(seq), 0), COALESCE(SUM(rev), 0) FROM chat WHERE eng = ? AND fid = ?", eng, fid).Scan(&n, &seq, &rev)
	return strconv.FormatInt(n, 10) + "." + strconv.FormatInt(seq, 10) + "." + strconv.FormatInt(rev, 10), err
}

// AllMessages returns every finding's chat in an engagement, by finding ID.
func (d *DB) AllMessages(eng string) (map[string][]chat.Message, error) {
	return messages(d, "SELECT "+msgCols+" FROM chat WHERE eng = ? ORDER BY seq", eng)
}

func messages(d querier, q string, args ...any) (map[string][]chat.Message, error) {
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]chat.Message{}
	for rows.Next() {
		fid, m, err := scanMsg(rows)
		if err != nil {
			return nil, err
		}
		out[fid] = append(out[fid], m)
	}
	return out, rows.Err()
}

// SetChatHidden hides (on) or shows a chat thread of a finding for one user.
// It is a personal view setting: no change counter moves.
func (d *DB) SetChatHidden(user, eng, fid, thread string, on bool) error {
	q := "DELETE FROM chat_hidden WHERE username = ? AND eng = ? AND fid = ? AND thread_id = ?"
	if on {
		q = "INSERT OR IGNORE INTO chat_hidden(username, eng, fid, thread_id) VALUES (?, ?, ?, ?)"
	}
	_, err := d.Exec(q, user, eng, fid, thread)
	return err
}

// ChatHidden returns the threads of a finding that user hid.
func (d *DB) ChatHidden(user, eng, fid string) (map[string]bool, error) {
	rows, err := d.Query("SELECT thread_id FROM chat_hidden WHERE username = ? AND eng = ? AND fid = ?", user, eng, fid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// MoveHash points the approval, the sign-offs (and the content kept as last
// signed off) and the check runs of a finding at new where they pointed at
// old (a rename that changed nothing a reviewer read). old and new are the full digests of the file. A value
// stored before the full digest was kept holds its first 16 digits and
// moves too. A run still going is left on old: it checks the content as it
// was and ends out of date.
func (tx *Tx) MoveHash(eng, fid, old, new string) error {
	tx.touch(eng)
	for _, q := range []string{
		"UPDATE finding_state SET approved_hash = ? WHERE eng = ? AND fid = ? AND approved_hash IN (?, ?)",
		"UPDATE reviewers SET cleared_hash = ? WHERE eng = ? AND fid = ? AND cleared_hash IN (?, ?)",
		"UPDATE reviewers SET signed_hash = ? WHERE eng = ? AND fid = ? AND signed_hash IN (?, ?)",
		"UPDATE check_runs SET content_hash = ? WHERE eng = ? AND fid = ? AND content_hash IN (?, ?) AND state <> '" + RunRunning + "'",
	} {
		if _, err := tx.Exec(q, new, eng, fid, old, shortOf(old)); err != nil {
			return err
		}
	}
	return nil
}

// RenameChatSection moves the comments of a finding's section to its new
// name.
func (tx *Tx) RenameChatSection(eng, fid, old, new string) error {
	tx.touch(eng)
	_, err := tx.Exec("UPDATE chat SET section = ? WHERE eng = ? AND fid = ? AND section = ?", new, eng, fid, old)
	return err
}

// AddMessage appends a chat message (or workflow event) to a finding.
func (tx *Tx) AddMessage(eng, fid string, m chat.Message) error {
	tx.touch(eng)
	_, err := tx.Exec("INSERT INTO chat(id, eng, fid, ts, username, text, section, reply, resolves, reopens, event, kind, token) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		m.ID, eng, fid, m.TS.UTC().Format(time.RFC3339Nano), m.User, m.Text, m.Section, m.Reply, m.Resolves, m.Reopens, m.Event, m.Kind, m.Token)
	return err
}
