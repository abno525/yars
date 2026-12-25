// Package db is YARS's SQLite store for everything that is not finding
// content: accounts, API tokens, sessions, workflow state and chat.
package db

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Path is where the database lives inside a data directory (git-ignored).
func Path(dataDir string) string { return filepath.Join(dataDir, ".yars", "yars.db") }

// A migration is one step of the schema, known by its name: a database
// records the names it has applied (schema_migrations), so a step added
// anywhere in the list runs on every database that lacks it, and no step
// runs twice. sql runs first, then fn, in one transaction with the record.
// A name never changes once released. What a step with scrub deletes is
// overwritten in the file, as a deletion's (scrubbing).
type migration struct {
	name  string
	sql   string
	fn    func(*sql.Tx) error
	scrub bool
}

// schemaVersion is the number of migrations: the schema number a current
// database stores in PRAGMA user_version (older builds, snapshots' names,
// backups and yars version read it).
var schemaVersion = len(migrations)

// SchemaVersion is the database schema this build writes.
var SchemaVersion = schemaVersion

// legacySchema is the last schema the builds that kept no names wrote: their
// databases hold only the number N, meaning the first N migrations ran.
const legacySchema = 24

var migrations = []migration{
	// v1
	{name: "001-accounts-state-chat", sql: `CREATE TABLE users (
		username      TEXT PRIMARY KEY,
		email         TEXT NOT NULL DEFAULT '',
		role          TEXT NOT NULL,
		password_hash TEXT NOT NULL DEFAULT '',
		created       TEXT NOT NULL
	);
	CREATE TABLE tokens (
		hash     TEXT PRIMARY KEY,
		username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
		created  TEXT NOT NULL
	);
	CREATE TABLE sessions (
		hash      TEXT PRIMARY KEY,
		username  TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
		created   TEXT NOT NULL,
		last_seen TEXT NOT NULL
	);
	CREATE TABLE finding_state (
		eng             TEXT NOT NULL,
		fid             TEXT NOT NULL,
		status          TEXT NOT NULL DEFAULT 'draft',
		returned_by     TEXT NOT NULL DEFAULT '',
		returned_reason TEXT NOT NULL DEFAULT '',
		retest_source   TEXT NOT NULL DEFAULT '',
		retest_result   TEXT NOT NULL DEFAULT '',
		approved_hash   TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (eng, fid)
	);
	CREATE TABLE reviewers (
		eng          TEXT NOT NULL,
		fid          TEXT NOT NULL,
		username     TEXT NOT NULL,
		cleared_hash TEXT,
		PRIMARY KEY (eng, fid, username)
	);
	CREATE TABLE chat (
		seq      INTEGER PRIMARY KEY AUTOINCREMENT,
		id       TEXT NOT NULL UNIQUE,
		eng      TEXT NOT NULL,
		fid      TEXT NOT NULL,
		ts       TEXT NOT NULL,
		username TEXT NOT NULL,
		text     TEXT NOT NULL DEFAULT '',
		section  TEXT NOT NULL DEFAULT '',
		reply    TEXT NOT NULL DEFAULT '',
		resolves TEXT NOT NULL DEFAULT '',
		reopens  TEXT NOT NULL DEFAULT '',
		event    TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX chat_finding ON chat(eng, fid, seq);
	CREATE TABLE changes (id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL);
	INSERT INTO changes VALUES (1, 0);`},
	// v2: a change counter per engagement, so readers rebuild only what moved
	{name: "002-engagement-change-counters", sql: `CREATE TABLE changes_eng (eng TEXT PRIMARY KEY, seq INTEGER NOT NULL) WITHOUT ROWID;`},
	// v3: withdrawn findings (who and why) and resolved chat threads a user
	// chose to hide
	{name: "003-withdrawn-and-hidden-threads", sql: `ALTER TABLE finding_state ADD COLUMN withdrawn_by TEXT NOT NULL DEFAULT '';
	ALTER TABLE finding_state ADD COLUMN withdrawn_reason TEXT NOT NULL DEFAULT '';
	CREATE TABLE chat_hidden (
		username  TEXT NOT NULL,
		eng       TEXT NOT NULL,
		fid       TEXT NOT NULL,
		thread_id TEXT NOT NULL,
		PRIMARY KEY (username, eng, fid, thread_id)
	) WITHOUT ROWID;`},
	// v4: check runs with their results, dismissed violations, and chat
	// threads opened by YARS (kind = check)
	{name: "004-check-runs-and-dismissals", sql: `ALTER TABLE chat ADD COLUMN kind TEXT NOT NULL DEFAULT '';
	CREATE TABLE check_runs (
		id           INTEGER PRIMARY KEY,
		eng          TEXT NOT NULL,
		fid          TEXT NOT NULL,
		content_hash TEXT NOT NULL,
		started      TEXT NOT NULL,
		finished     TEXT NOT NULL DEFAULT '',
		state        TEXT NOT NULL,
		by_user      TEXT NOT NULL,
		total        INTEGER NOT NULL DEFAULT 0,
		done_count   INTEGER NOT NULL DEFAULT 0,
		error        TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX check_runs_finding ON check_runs(eng, fid, id);
	CREATE TABLE check_results (
		run_id     INTEGER NOT NULL REFERENCES check_runs(id) ON DELETE CASCADE,
		rule       TEXT NOT NULL,
		level      TEXT NOT NULL,
		message    TEXT NOT NULL,
		target     TEXT NOT NULL,
		quote      TEXT NOT NULL DEFAULT '',
		quote_hash TEXT NOT NULL DEFAULT '',
		thread     TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX check_results_run ON check_results(run_id);
	CREATE TABLE dismissals (
		eng        TEXT NOT NULL,
		fid        TEXT NOT NULL,
		rule       TEXT NOT NULL,
		quote_hash TEXT NOT NULL,
		level      TEXT NOT NULL,
		by_user    TEXT NOT NULL,
		at         TEXT NOT NULL,
		PRIMARY KEY (eng, fid, rule, quote_hash)
	) WITHOUT ROWID;`},
	// v5: accounts — the admin flag (directors start as admins), disabled
	// accounts, the theme; scoped tokens with an id (existing ones keep every
	// right); engagement teams (everyone stays on the engagements that
	// already have data), archive, audit log, encrypted personal keys and
	// notification choices
	{name: "005-admin-flag-tokens-teams-audit", sql: `ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE users ADD COLUMN theme TEXT NOT NULL DEFAULT '';
	UPDATE users SET is_admin = 1 WHERE role = 'director';
	CREATE TABLE tokens_v5 (
		id          INTEGER PRIMARY KEY,
		hash        TEXT NOT NULL UNIQUE,
		username    TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
		name        TEXT NOT NULL DEFAULT '',
		kind        TEXT NOT NULL DEFAULT 'mcp',
		scopes      TEXT NOT NULL DEFAULT '"all"',
		engagements TEXT NOT NULL DEFAULT '[]',
		expires     TEXT NOT NULL DEFAULT '',
		last_used   TEXT NOT NULL DEFAULT '',
		last4       TEXT NOT NULL DEFAULT '',
		created     TEXT NOT NULL
	);
	INSERT INTO tokens_v5(hash, username, created) SELECT hash, username, created FROM tokens ORDER BY created;
	DROP TABLE tokens;
	ALTER TABLE tokens_v5 RENAME TO tokens;
	CREATE INDEX tokens_user ON tokens(username);
	CREATE TABLE engagement_members (
		eng      TEXT NOT NULL,
		username TEXT NOT NULL,
		PRIMARY KEY (eng, username)
	) WITHOUT ROWID;
	CREATE INDEX engagement_members_user ON engagement_members(username, eng);
	INSERT INTO engagement_members(eng, username) SELECT c.eng, u.username FROM changes_eng c, users u;
	CREATE TABLE engagement_meta (
		eng         TEXT PRIMARY KEY,
		archived_at TEXT NOT NULL DEFAULT '',
		archived_by TEXT NOT NULL DEFAULT ''
	) WITHOUT ROWID;
	CREATE TABLE audit (
		id     INTEGER PRIMARY KEY,
		ts     TEXT NOT NULL,
		actor  TEXT NOT NULL,
		action TEXT NOT NULL,
		target TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT ''
	);
	CREATE TABLE connections (
		username   TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
		service    TEXT NOT NULL,
		secret_enc TEXT NOT NULL,
		created    TEXT NOT NULL,
		PRIMARY KEY (username, service)
	) WITHOUT ROWID;
	CREATE TABLE notify_prefs (
		username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
		event    TEXT NOT NULL,
		channel  TEXT NOT NULL,
		PRIMARY KEY (username, event, channel)
	) WITHOUT ROWID;`},
	// v6: server settings edited on the admin pages (AI provider, …); secret
	// values are stored encrypted by the caller
	{name: "006-server-settings", sql: `CREATE TABLE server_settings (
		key   TEXT PRIMARY KEY,
		value TEXT NOT NULL
	) WITHOUT ROWID;`},
	// v7: exports and sends to destinations, with what each finding became
	// and whose key sent it
	{name: "007-export-history", sql: `CREATE TABLE export_history (
		id          INTEGER PRIMARY KEY,
		ts          TEXT NOT NULL,
		by_user     TEXT NOT NULL,
		eng         TEXT NOT NULL,
		destination TEXT NOT NULL,
		findings    TEXT NOT NULL DEFAULT '[]',
		ok          INTEGER NOT NULL DEFAULT 0,
		error       TEXT NOT NULL DEFAULT '',
		url         TEXT NOT NULL DEFAULT '',
		sent_as     TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX export_history_eng ON export_history(eng, id);`},
	// v8: outbound webhooks with their delivery queue, in-app notifications,
	// and whether a user ever chose notification channels (until then every
	// event shows in app)
	{name: "008-webhooks-and-notifications", sql: `CREATE TABLE webhooks (
		id         INTEGER PRIMARY KEY,
		url        TEXT NOT NULL,
		events     TEXT NOT NULL DEFAULT '[]',
		secret_enc TEXT NOT NULL,
		last4      TEXT NOT NULL DEFAULT '',
		enabled    INTEGER NOT NULL DEFAULT 1,
		created    TEXT NOT NULL,
		created_by TEXT NOT NULL DEFAULT ''
	);
	CREATE TABLE webhook_deliveries (
		id       INTEGER PRIMARY KEY,
		hook_id  INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
		event    TEXT NOT NULL,
		payload  TEXT NOT NULL,
		created  TEXT NOT NULL,
		state    TEXT NOT NULL DEFAULT 'pending',
		attempts INTEGER NOT NULL DEFAULT 0,
		next_at  TEXT NOT NULL,
		status   INTEGER NOT NULL DEFAULT 0,
		error    TEXT NOT NULL DEFAULT '',
		finished TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX webhook_deliveries_due ON webhook_deliveries(state, next_at);
	CREATE INDEX webhook_deliveries_hook ON webhook_deliveries(hook_id, id);
	CREATE TABLE notifications (
		id       INTEGER PRIMARY KEY,
		username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
		event    TEXT NOT NULL,
		eng      TEXT NOT NULL DEFAULT '',
		dir      TEXT NOT NULL DEFAULT '',
		fid      TEXT NOT NULL DEFAULT '',
		title    TEXT NOT NULL DEFAULT '',
		actor    TEXT NOT NULL DEFAULT '',
		text     TEXT NOT NULL DEFAULT '',
		ts       TEXT NOT NULL,
		read     INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX notifications_user ON notifications(username, read, id);
	ALTER TABLE users ADD COLUMN notify_set INTEGER NOT NULL DEFAULT 0;
	UPDATE users SET notify_set = 1 WHERE username IN (SELECT username FROM notify_prefs);`},
	// v9: the page or issue each finding became at a destination, so a
	// later send updates it instead of making another
	{name: "009-export-remote", sql: `CREATE TABLE export_remote (
		destination TEXT NOT NULL,
		eng         TEXT NOT NULL,
		finding     TEXT NOT NULL,
		target      TEXT NOT NULL DEFAULT '',
		remote_id   TEXT NOT NULL,
		version     INTEGER NOT NULL DEFAULT 0,
		url         TEXT NOT NULL DEFAULT '',
		updated     TEXT NOT NULL,
		PRIMARY KEY (destination, eng, finding)
	) WITHOUT ROWID;`},
	// v10: each rule of a check run with its state and timing, and why a
	// violation was dismissed
	{name: "010-check-steps-dismiss-reason", sql: `CREATE TABLE check_steps (
		run_id   INTEGER NOT NULL REFERENCES check_runs(id) ON DELETE CASCADE,
		pos      INTEGER NOT NULL,
		rule     TEXT NOT NULL,
		kind     TEXT NOT NULL DEFAULT '',
		state    TEXT NOT NULL,
		started  TEXT NOT NULL DEFAULT '',
		finished TEXT NOT NULL DEFAULT '',
		hits     INTEGER NOT NULL DEFAULT 0,
		message  TEXT NOT NULL DEFAULT '',
		fail     TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (run_id, rule)
	) WITHOUT ROWID;
	ALTER TABLE dismissals ADD COLUMN reason TEXT NOT NULL DEFAULT '';`},
	// v11: v5 put people only on engagements with a change counter row; the
	// server finishes the job once against the engagements on disk
	// (BackfillTeams)
	{name: "011-team-backfill-pending", sql: `INSERT OR REPLACE INTO server_settings(key, value) VALUES ('` + teamBackfillKey + `', 'pending');`},
	// v12: the team board: notes of an engagement, each with a timeline of
	// messages and events (kind), what each user last saw of a note (the
	// timeline's seq), and when a user joined a team (older board activity
	// is not new to them)
	{name: "012-team-board", sql: `CREATE TABLE board_notes (
		eng            TEXT NOT NULL,
		num            INTEGER NOT NULL,
		title          TEXT NOT NULL,
		host           TEXT NOT NULL DEFAULT '',
		author         TEXT NOT NULL,
		state          TEXT NOT NULL,
		severity       TEXT NOT NULL DEFAULT '',
		dup_of         TEXT NOT NULL DEFAULT '',
		finding        TEXT NOT NULL DEFAULT '',
		dismiss_reason TEXT NOT NULL DEFAULT '',
		created        TEXT NOT NULL,
		PRIMARY KEY (eng, num)
	) WITHOUT ROWID;
	CREATE TABLE board_messages (
		seq      INTEGER PRIMARY KEY AUTOINCREMENT,
		eng      TEXT NOT NULL,
		num      INTEGER NOT NULL,
		ts       TEXT NOT NULL,
		username TEXT NOT NULL,
		kind     TEXT NOT NULL,
		text     TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX board_messages_note ON board_messages(eng, num, seq);
	CREATE TABLE board_seen (
		username TEXT NOT NULL,
		eng      TEXT NOT NULL,
		num      INTEGER NOT NULL,
		seq      INTEGER NOT NULL,
		PRIMARY KEY (username, eng, num)
	) WITHOUT ROWID;
	ALTER TABLE engagement_members ADD COLUMN joined TEXT NOT NULL DEFAULT '';`},
	// v13: a check run that ended with its results stored (FinishRun), as
	// opposed to one cut off without them (FailRun: interrupted, crashed)
	{name: "013-check-runs-stored", sql: `ALTER TABLE check_runs ADD COLUMN stored INTEGER NOT NULL DEFAULT 0;
	UPDATE check_runs SET stored = 1 WHERE state != 'running' AND finished != '' AND done_count = total;`},
	// v14: dismissals per result row (perRowDismissals, in Go)
	{name: "014-dismissals-per-row", fn: perRowDismissals},
	// v15: an account with a temporary password sets a new one first
	{name: "015-must-change-password", sql: `ALTER TABLE users ADD COLUMN must_change INTEGER NOT NULL DEFAULT 0;`},
	// v16: login attempts per username (known or not) and lockouts
	{name: "016-login-attempts", sql: `CREATE TABLE login_attempts (
		username     TEXT PRIMARY KEY,
		count        INTEGER NOT NULL,
		last         TEXT NOT NULL,
		locked_until TEXT NOT NULL DEFAULT ''
	) WITHOUT ROWID;`},
	// v17: old quote-only dismissals end where they have per-row copies
	// (endCopiedLegacy, in Go)
	{name: "017-end-copied-legacy-dismissals", fn: endCopiedLegacy},
	// v18: v13 marked stored the runs FailRun cut off (before their first
	// rule, or after their last but before storing): such a run is failed
	// and has no results, where every failed run FinishRun stored has the
	// result of the rule that failed
	{name: "018-cut-off-runs-not-stored", sql: `UPDATE check_runs SET stored = 0 WHERE stored = 1 AND state != 'done'
		AND NOT EXISTS (SELECT 1 FROM check_results r WHERE r.run_id = check_runs.id);`},
	// v19: the version of the rules a run checked with (a rule change
	// makes the run out of date); older runs have none (addRulesVersion, in
	// Go: the column is added once, even when the step runs again)
	{name: "019-check-runs-rules-version", fn: addRulesVersion},
	// v20: every call to the AI provider, for Admin › System's AI usage
	// panel; IF NOT EXISTS, as the step may run again on a current database
	{name: "020-ai-usage", sql: `CREATE TABLE IF NOT EXISTS ai_usage (
		id         INTEGER PRIMARY KEY,
		ts         TEXT NOT NULL,
		username   TEXT NOT NULL DEFAULT '',
		purpose    TEXT NOT NULL,
		provider   TEXT NOT NULL,
		model      TEXT NOT NULL,
		eng        TEXT NOT NULL DEFAULT '',
		fid        TEXT NOT NULL DEFAULT '',
		rule       TEXT NOT NULL DEFAULT '',
		tokens_in  INTEGER NOT NULL DEFAULT 0,
		tokens_out INTEGER NOT NULL DEFAULT 0,
		ms         INTEGER NOT NULL DEFAULT 0,
		ok         INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS ai_usage_ts ON ai_usage(ts);`},
	// v21: files redacted after their original was committed, and the blob
	// ids a purge removed from an engagement's history; IF NOT EXISTS,
	// as the step may run again on a current database
	{name: "021-redactions", sql: `CREATE TABLE IF NOT EXISTS redactions (
		eng       TEXT NOT NULL,
		fid       TEXT NOT NULL,
		name      TEXT NOT NULL,
		at        TEXT NOT NULL,
		by_user   TEXT NOT NULL,
		purged_at TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (eng, fid, name)
	) WITHOUT ROWID;
	CREATE TABLE IF NOT EXISTS purged_blobs (
		eng  TEXT NOT NULL,
		blob TEXT NOT NULL,
		name TEXT NOT NULL,
		at   TEXT NOT NULL,
		PRIMARY KEY (eng, blob)
	) WITHOUT ROWID;`},
	// v22: the account switched the keyboard shortcuts off (K9; addKeysOff,
	// in Go: the column is added once, even when the step runs again)
	{name: "022-keys-off", fn: addKeysOff},
	// v23: when the token's owner was told it expires soon (addExpiryNoted,
	// in Go as v22)
	{name: "023-token-expiry-noted", fn: addExpiryNoted},
	// v24: the results of script and AI rules by key (PutRuleResult: a text
	// checked before is not sent to the AI provider again after a restart,
	// Q1, Q16); created is Unix seconds; IF NOT EXISTS, as v20
	{name: "024-rule-cache", sql: `CREATE TABLE IF NOT EXISTS rule_cache (
		key     TEXT PRIMARY KEY,
		kind    TEXT NOT NULL,
		result  TEXT NOT NULL,
		created INTEGER NOT NULL
	);`},
	// v25: no two usernames that differ only in the case of ASCII letters
	// (uniqueUsernames, in Go: a database that holds such a pair keeps both
	// accounts and gets no index; AddUser refuses new ones either way)
	{name: "025-usernames-unique-without-case", fn: uniqueUsernames},
	// the names of deleted accounts: none is given out again (AddUser), since
	// sign-offs, chat, dismissals and the author of a finding name an account
	// without a foreign key. Names deleted before this step left no row.
	{name: "026-deleted-usernames", sql: `CREATE TABLE IF NOT EXISTS deleted_users (
		username TEXT PRIMARY KEY,
		deleted  TEXT NOT NULL
	) WITHOUT ROWID;`},
	// the audit log is pruned and filtered by time
	{name: "027-audit-time-index", sql: `CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);`},
	// the chat thread a notification is about (its first message's id), so
	// the notice leads to the thread; '' for every other notice and for the
	// rows stored before (addNoteThread, in Go as v22)
	{name: "028-notification-thread", fn: addNoteThread},
	// how many of a webhook's deliveries were given up in a row (it is
	// switched off at webhook.DisableAfter), and what a notice is about when
	// that is no finding: a webhook's id, a lead's id (addHookFailures, in Go
	// as v22)
	{name: "029-webhook-failures-notice-ref", fn: addHookFailures},
	// notices that came after accounts could save their choices: an account
	// that saved before has no row for them, and no row reads as off (Wants).
	// Each such account gets the in-app row, the default of an account that
	// never chose (laterNoticeDefaults, in Go)
	{name: "030-later-notice-defaults", fn: laterNoticeDefaults},
	// how many matches a result row stands for (the same wording found again
	// in one place is one row), and how many a dismissal covered when it was
	// made: a row that grew past it is open again. 0 on a dismissal is "made
	// before counts were kept" (addMatchCounts, in Go as v22)
	{name: "031-match-counts", fn: addMatchCounts},
	// the content a reviewer last signed off (the full digest of finding.md),
	// kept when the sign-off itself is emptied by a step back, so the page
	// can show what changed since ('' = never; addSignedHash, in Go as v22)
	{name: "032-reviewer-signed-hash", fn: addSignedHash},
	// a chat message its writer edited or deleted: when, how often (rev: the
	// chat's stamp counts it, so open pages draw the list again), and the
	// texts an edit replaced (chat_edits; a delete removes them). addChatEdits,
	// in Go as v22
	{name: "033-chat-edit-delete", fn: addChatEdits},
	// the number of the API token a chat row was written through (an MCP
	// call; 0 = a person's own action). addChatToken, in Go as v22
	{name: "034-chat-token", fn: addChatToken},
	// submit, sign-off and approve became token actions of their own: a
	// token stored with status keeps them (splitStatusScope, in Go)
	{name: "035-token-scope-split", fn: splitStatusScope},
	// the idempotency keys of MCP calls, per token (KeyBegin): the tool, a
	// hash of the arguments (never their text) and the answer; a revoked
	// token's keys go with it. IF NOT EXISTS, as v21
	{name: "036-mcp-keys", sql: `CREATE TABLE IF NOT EXISTS mcp_keys (
		token   INTEGER NOT NULL REFERENCES tokens(id) ON DELETE CASCADE,
		key     TEXT NOT NULL,
		tool    TEXT NOT NULL,
		args    TEXT NOT NULL,
		answer  TEXT NOT NULL DEFAULT '',
		done    INTEGER NOT NULL DEFAULT 0,
		created TEXT NOT NULL,
		PRIMARY KEY (token, key)
	) WITHOUT ROWID;
	CREATE INDEX IF NOT EXISTS mcp_keys_created ON mcp_keys(created);`},
	// the number of the API token the write a notice tells of came through
	// (0 = a person's own action). addNoteToken, in Go as v22
	{name: "037-notification-token", fn: addNoteToken},
	// the engagements a webhook takes (every one, or a list) and whether it is
	// sent the full payload or the metadata only; a webhook stored before
	// keeps every engagement and the full payload, as its admin set it
	// (addHookScope, in Go as v22)
	{name: "038-webhook-scope", fn: addHookScope},
	// the issued versions of an engagement's report: who issued it, when and
	// with which findings, the commit its text is of, and the sum of the file
	// kept in .yars/issued. A higher id is a newer version. IF NOT EXISTS, as
	// v21
	{name: "039-report-issues", sql: `CREATE TABLE IF NOT EXISTS report_issues (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		eng       TEXT NOT NULL,
		version   TEXT NOT NULL,
		status    TEXT NOT NULL,
		ts        TEXT NOT NULL,
		by_user   TEXT NOT NULL,
		note      TEXT NOT NULL,
		findings  TEXT NOT NULL,
		commit_id TEXT NOT NULL,
		sha256    TEXT NOT NULL,
		size      INTEGER NOT NULL,
		filename  TEXT NOT NULL,
		UNIQUE (eng, version)
	);`},
	// finding numbers a person asked for and has not pushed yet: the website
	// and others skip them (Reserve). IF NOT EXISTS, as v21
	{name: "040-id-reservations", sql: `CREATE TABLE IF NOT EXISTS id_reservations (
		eng      TEXT NOT NULL,
		num      INTEGER NOT NULL,
		username TEXT NOT NULL,
		created  TEXT NOT NULL,
		PRIMARY KEY (eng, num)
	) WITHOUT ROWID;`},
	// why a finding was withdrawn in one word and, for a duplicate, the ID of
	// the other finding ('' = withdrawn before types); the sources of earlier
	// merges are marked as duplicates (addWithdrawType, in Go as v22)
	{name: "041-withdraw-type", fn: addWithdrawType},
	// a retest result is in the finding's file; the start moves the ones that
	// are here (StoredResults, which the index serves). The number matters too:
	// a program from before does not start on data whose results it would not
	// see. IF NOT EXISTS, as v21
	{name: "042-retest-results-in-files", sql: `CREATE INDEX IF NOT EXISTS finding_state_stored_result ON finding_state(eng)
		WHERE retest_result <> '' AND retest_source <> '';`},
	// the version of its template (the main repository's commit) that a
	// finding's team dismissed: its mark stays off until a later version
	// changes something. IF NOT EXISTS, as v21
	{name: "043-template-seen", sql: `CREATE TABLE IF NOT EXISTS template_seen (
		eng         TEXT NOT NULL,
		fid         TEXT NOT NULL,
		commit_hash TEXT NOT NULL,
		by_user     TEXT NOT NULL,
		at          TEXT NOT NULL,
		PRIMARY KEY (eng, fid)
	) WITHOUT ROWID;`},
	// the files of scanners that were imported, their issues (one row for each
	// ID a tool gives in an engagement) and the assets of those (057 drops them).
	// An issue's number does not come back after its import was removed: a list
	// drawn before would tick another issue. IF NOT EXISTS, as v21
	{name: "044-scans", sql: `CREATE TABLE IF NOT EXISTS scan_imports (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		eng        TEXT NOT NULL,
		ts         TEXT NOT NULL,
		by_user    TEXT NOT NULL,
		tool       TEXT NOT NULL,
		file       TEXT NOT NULL,
		size       INTEGER NOT NULL,
		issues     INTEGER NOT NULL,
		assets     INTEGER NOT NULL,
		new_issues INTEGER NOT NULL,
		new_assets INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS scan_imports_eng ON scan_imports(eng, id);
	CREATE TABLE IF NOT EXISTS scan_issues (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		eng         TEXT NOT NULL,
		tool        TEXT NOT NULL,
		key         TEXT NOT NULL,
		import      INTEGER NOT NULL, -- the one that brought it first
		title       TEXT NOT NULL,
		severity    TEXT NOT NULL,
		score       TEXT NOT NULL,
		description TEXT NOT NULL,
		solution    TEXT NOT NULL,
		refs        TEXT NOT NULL,
		evidence    TEXT NOT NULL,
		state       TEXT NOT NULL DEFAULT 'new', -- new, skipped, finding, lead
		ref         TEXT NOT NULL DEFAULT '',    -- the finding's folder (F-007-smb-signing), or L-012
		assets      INTEGER NOT NULL DEFAULT 0,
		fresh       INTEGER NOT NULL DEFAULT 0,  -- assets not in the finding or lead yet
		UNIQUE (eng, tool, key)
	);
	CREATE TABLE IF NOT EXISTS scan_assets (
		issue  INTEGER NOT NULL,
		host   TEXT NOT NULL COLLATE NOCASE,
		url    TEXT NOT NULL COLLATE NOCASE,
		port   TEXT NOT NULL,
		note   TEXT NOT NULL,
		import INTEGER NOT NULL,
		taken  INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (issue, host, url, port)
	) WITHOUT ROWID;`},
	// the second factor of an account: its encrypted key and the last step
	// whose code was used, and the hashes of the recovery codes (used '' = not
	// yet). IF NOT EXISTS, as v21
	{name: "045-two-factor", sql: `CREATE TABLE IF NOT EXISTS two_factor (
		username  TEXT PRIMARY KEY REFERENCES users(username) ON DELETE CASCADE,
		secret    TEXT NOT NULL,
		last_step INTEGER NOT NULL DEFAULT 0,
		created   TEXT NOT NULL
	) WITHOUT ROWID;
	CREATE TABLE IF NOT EXISTS recovery_codes (
		username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
		hash     TEXT NOT NULL,
		used     TEXT NOT NULL DEFAULT '',
		PRIMARY KEY (username, hash)
	) WITHOUT ROWID;`},
	// the client's people an engagement's team calls. They are personal data:
	// in no file of the repository, no report and no export. IF NOT EXISTS, as
	// v21
	{name: "046-engagement-contacts", sql: `CREATE TABLE IF NOT EXISTS engagement_contacts (
		eng   TEXT NOT NULL,
		pos   INTEGER NOT NULL,
		name  TEXT NOT NULL,
		role  TEXT NOT NULL,
		email TEXT NOT NULL,
		phone TEXT NOT NULL,
		hours TEXT NOT NULL,
		PRIMARY KEY (eng, pos)
	) WITHOUT ROWID;`},
	// the accounts the client gave for the test, with where the password of
	// each is kept, never the password: this file and its copies are not
	// encrypted. In no file of the repository, as the contacts. IF NOT EXISTS,
	// as v21
	{name: "047-engagement-accounts", sql: `CREATE TABLE IF NOT EXISTS engagement_accounts (
		eng     TEXT NOT NULL,
		pos     INTEGER NOT NULL,
		account TEXT NOT NULL,
		role    TEXT NOT NULL,
		kept    TEXT NOT NULL,
		PRIMARY KEY (eng, pos)
	) WITHOUT ROWID;`},
	// the engagements that were deleted: what each was in numbers, who deleted
	// it and when. No name and no client. The ID is not given out again.
	// finished is empty until the files are gone too. IF NOT EXISTS, as v21
	{name: "048-deleted-engagements", sql: `CREATE TABLE IF NOT EXISTS deleted_engagements (
		eng        TEXT PRIMARY KEY,
		type       TEXT NOT NULL,
		source     TEXT NOT NULL,
		starts     TEXT NOT NULL,
		ends       TEXT NOT NULL,
		findings   INTEGER NOT NULL,
		reported   INTEGER NOT NULL,
		deleted_at TEXT NOT NULL,
		deleted_by TEXT NOT NULL,
		finished   TEXT NOT NULL DEFAULT ''
	) WITHOUT ROWID;`},
	// the template a scanner's issue starts its draft from, for the whole
	// server. IF NOT EXISTS, as v21
	{name: "049-scan-templates", sql: `CREATE TABLE IF NOT EXISTS scan_templates (
		tool     TEXT NOT NULL,
		key      TEXT NOT NULL,
		template TEXT NOT NULL, -- its slug
		by_user  TEXT NOT NULL,
		ts       TEXT NOT NULL,
		PRIMARY KEY (tool, key)
	) WITHOUT ROWID;`},
	// where a finding went that was moved to another engagement: the old
	// address leads to the new one, neither number is given out again, and a
	// start finishes the rows that are not done. team: the accounts the move
	// adds to the new team, separated by blanks. IF NOT EXISTS, as v21
	{name: "050-moves", sql: `CREATE TABLE IF NOT EXISTS moves (
		from_eng TEXT NOT NULL,
		from_fid TEXT NOT NULL,
		from_dir TEXT NOT NULL,
		to_eng   TEXT NOT NULL,
		to_fid   TEXT NOT NULL,
		to_dir   TEXT NOT NULL,
		by_user  TEXT NOT NULL,
		at       TEXT NOT NULL,
		team     TEXT NOT NULL DEFAULT '',
		done     INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (from_eng, from_fid)
	) WITHOUT ROWID;
	CREATE INDEX IF NOT EXISTS moves_to ON moves(to_eng, to_fid);`},
	// the files YARS uploaded to the issue of a finding: the name and the sum
	// of each, and its id at the service, which means something at one target
	// only. Two can have one name: a replaced one stays listed until it is
	// deleted there. IF NOT EXISTS, as v21
	{name: "051-export-files", sql: `CREATE TABLE IF NOT EXISTS export_files (
		destination TEXT NOT NULL,
		target      TEXT NOT NULL,
		eng         TEXT NOT NULL,
		finding     TEXT NOT NULL,
		remote_id   TEXT NOT NULL,
		name        TEXT NOT NULL,
		sha256      TEXT NOT NULL,
		PRIMARY KEY (destination, target, eng, finding, remote_id)
	) WITHOUT ROWID;`},
	{name: "052-tracker-status", fn: addTrackerStatus},
	// the role a member has in this engagement: reviewer, lead, or '' for the
	// account's. A function, as SQL cannot add a column twice
	{name: "053-member-role", fn: addMemberRole},
	// the IDs of findings that a push deleted: no number is given out again,
	// also when nothing else in the database names it (Known). Findings deleted
	// before this step left no row. IF NOT EXISTS, as v21
	{name: "054-used-numbers", sql: `CREATE TABLE IF NOT EXISTS used_numbers (
		eng TEXT NOT NULL,
		fid TEXT NOT NULL,
		PRIMARY KEY (eng, fid)
	) WITHOUT ROWID;`},
	// who deleted a chat message: a director or a lead may too. '' for one
	// deleted before this step, by its writer
	{name: "055-chat-deleted-by", fn: addChatDeletedBy},
	// as 030, for the notices of a hand over and of a credit
	{name: "056-hand-over-notices", fn: func(tx *sql.Tx) error { return noticeDefaults(tx, HandOverNoticeKeys) }},
	// the tables of 044 and 049: findings are not made of scanners' files any
	// more, and no deletion of an engagement would clear them
	{name: "057-drop-scans", fn: dropScanTables, scrub: true},
}

// dropScanTables drops the tables of the scan imports. An issue that became a
// finding named it by its folder, and that can be the last row to know the
// number of one that was deleted: the number stays taken.
func dropScanTables(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'scan_issues'").Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO used_numbers(eng, fid) SELECT eng, substr(ref, 1, 1 + instr(substr(ref || '-', 3), '-'))
			FROM scan_issues WHERE state = 'finding' AND substr(ref, 1, 2) = 'F-'`); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`DROP TABLE IF EXISTS scan_assets;
	DROP TABLE IF EXISTS scan_issues;
	DROP TABLE IF EXISTS scan_imports;
	DROP TABLE IF EXISTS scan_templates;`)
	return err
}

// HandOverNoticeKeys are the notification events migration 056 switches on as
// 030 does LaterNoticeKeys (notify names them: HandedOver, Credited).
var HandOverNoticeKeys = []string{"handed_over", "credited"}

// addChatDeletedBy adds chat.deleted_by unless it is there.
func addChatDeletedBy(tx *sql.Tx) error {
	return addColumn(tx, "chat", "deleted_by", "TEXT NOT NULL DEFAULT ''")
}

// addTrackerStatus adds the status columns of export_remote unless they are
// there, and the index for a finding's rows.
func addTrackerStatus(tx *sql.Tx) error {
	for _, c := range []string{"status", "status_cat", "status_read", "status_tried"} {
		if err := addColumn(tx, "export_remote", c, "TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	_, err := tx.Exec("CREATE INDEX IF NOT EXISTS export_remote_finding ON export_remote(eng, finding)")
	return err
}

// addMemberRole adds engagement_members.role unless it is there.
func addMemberRole(tx *sql.Tx) error {
	return addColumn(tx, "engagement_members", "role", "TEXT NOT NULL DEFAULT ''")
}

// addWithdrawType adds finding_state.withdrawn_type and withdrawn_dup unless
// they are there, and marks the sources of earlier merges as duplicates. A
// merge left the reason "merged into <ID>" on its source and an event with
// the source's ID on the target: without the event the reason was typed by
// hand. An archived engagement stays as it is.
func addWithdrawType(tx *sql.Tx) error {
	for _, c := range []string{"withdrawn_type", "withdrawn_dup"} {
		if err := addColumn(tx, "finding_state", c, "TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`UPDATE finding_state SET withdrawn_type = 'duplicate', withdrawn_dup = substr(withdrawn_reason, 13)
		WHERE status = 'withdrawn' AND withdrawn_type = '' AND substr(withdrawn_reason, 1, 12) = 'merged into '
		AND substr(withdrawn_reason, 13) <> fid
		AND EXISTS (SELECT 1 FROM chat c WHERE c.eng = finding_state.eng AND c.fid = substr(finding_state.withdrawn_reason, 13)
			AND c.event = 'merge' AND c.text = finding_state.fid)
		AND NOT EXISTS (SELECT 1 FROM engagement_meta m WHERE m.eng = finding_state.eng AND m.archived_at <> '')`)
	return err
}

// addHookScope adds webhooks.all_engs, webhooks.engs and
// webhooks.full_payload unless they are there.
func addHookScope(tx *sql.Tx) error {
	for _, c := range [][2]string{{"all_engs", "INTEGER NOT NULL DEFAULT 1"}, {"engs", "TEXT NOT NULL DEFAULT '[]'"}, {"full_payload", "INTEGER NOT NULL DEFAULT 1"}} {
		if err := addColumn(tx, "webhooks", c[0], c[1]); err != nil {
			return err
		}
	}
	return nil
}

// addNoteToken adds notifications.token unless it is there.
func addNoteToken(tx *sql.Tx) error {
	return addColumn(tx, "notifications", "token", "INTEGER NOT NULL DEFAULT 0")
}

// splitStatusScope adds StatusSplit to every token's action list that holds
// "status" and lacks them; "all", "read" and other lists stay as they are,
// and a second run adds nothing.
func splitStatusScope(tx *sql.Tx) error {
	rows, err := tx.Query("SELECT id, scopes FROM tokens")
	if err != nil {
		return err
	}
	changed := map[int64]string{}
	for rows.Next() {
		var id int64
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		sc := parseScopes(raw)
		if !slices.Contains(sc, "status") {
			continue
		}
		grown := slices.Clone(sc)
		for _, a := range StatusSplit {
			if !slices.Contains(grown, a) {
				grown = append(grown, a)
			}
		}
		if len(grown) != len(sc) {
			changed[id] = scopesJSON(grown)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for id, sc := range changed {
		if _, err := tx.Exec("UPDATE tokens SET scopes = ? WHERE id = ?", sc, id); err != nil {
			return err
		}
	}
	return nil
}

// addChatToken adds chat.token unless it is there.
func addChatToken(tx *sql.Tx) error {
	return addColumn(tx, "chat", "token", "INTEGER NOT NULL DEFAULT 0")
}

// addChatEdits adds chat.edited, chat.deleted and chat.rev unless they are
// there, and the table of earlier texts.
func addChatEdits(tx *sql.Tx) error {
	for _, c := range [][2]string{{"edited", "TEXT NOT NULL DEFAULT ''"}, {"deleted", "TEXT NOT NULL DEFAULT ''"}, {"rev", "INTEGER NOT NULL DEFAULT 0"}} {
		if err := addColumn(tx, "chat", c[0], c[1]); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS chat_edits (
		id   INTEGER PRIMARY KEY,
		eng  TEXT NOT NULL,
		fid  TEXT NOT NULL,
		msg  TEXT NOT NULL,
		ts   TEXT NOT NULL,
		text TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS chat_edits_msg ON chat_edits(eng, fid, msg);`)
	return err
}

// addSignedHash adds reviewers.signed_hash unless it is there.
func addSignedHash(tx *sql.Tx) error {
	return addColumn(tx, "reviewers", "signed_hash", "TEXT NOT NULL DEFAULT ''")
}

// addMatchCounts adds check_results.matches and dismissals.covers unless
// they are there.
func addMatchCounts(tx *sql.Tx) error {
	if err := addColumn(tx, "check_results", "matches", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	return addColumn(tx, "dismissals", "covers", "INTEGER NOT NULL DEFAULT 0")
}

// LaterNoticeKeys are the notification events migration 030 switches on in
// app for the accounts that had saved their choices before (notify names
// them: Unassigned, Thread, SignedOff, Withdrawn, Reported, Retest). A key
// added after these needs a migration of its own.
var LaterNoticeKeys = []string{"unassigned", "thread", "signed_off", "withdrawn", "reported", "retest"}

// laterNoticeDefaults gives every account that saved notification choices
// the in-app row of each of LaterNoticeKeys.
func laterNoticeDefaults(tx *sql.Tx) error { return noticeDefaults(tx, LaterNoticeKeys) }

// noticeDefaults gives them the in-app row of each of keys.
func noticeDefaults(tx *sql.Tx, keys []string) error {
	for _, k := range keys {
		if _, err := tx.Exec("INSERT OR IGNORE INTO notify_prefs(username, event, channel) SELECT username, ?, 'app' FROM users WHERE notify_set = 1", k); err != nil {
			return err
		}
	}
	return nil
}

// addHookFailures adds webhooks.failures and notifications.ref unless they
// are there.
func addHookFailures(tx *sql.Tx) error {
	if err := addColumn(tx, "webhooks", "failures", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	return addColumn(tx, "notifications", "ref", "TEXT NOT NULL DEFAULT ''")
}

// addNoteThread adds notifications.thread unless it is there.
func addNoteThread(tx *sql.Tx) error {
	return addColumn(tx, "notifications", "thread", "TEXT NOT NULL DEFAULT ''")
}

// uniqueUsernames makes the usernames unique without the case of their
// ASCII letters, unless two accounts already share a name that way: refusing
// to open such a database would lock its operator out of the commands that
// could fix it, so both accounts stay (UsernameClashes lists them).
func uniqueUsernames(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM (SELECT 1 FROM users GROUP BY lower(username) HAVING count(*) > 1)").Scan(&n); err != nil || n > 0 {
		return err
	}
	_, err := tx.Exec("CREATE UNIQUE INDEX IF NOT EXISTS users_username_nocase ON users(lower(username))")
	return err
}

// addExpiryNoted adds tokens.expiry_noted unless it is there.
func addExpiryNoted(tx *sql.Tx) error {
	return addColumn(tx, "tokens", "expiry_noted", "TEXT NOT NULL DEFAULT ''")
}

// addRulesVersion adds check_runs.rules_version unless it is there.
func addRulesVersion(tx *sql.Tx) error {
	return addColumn(tx, "check_runs", "rules_version", "TEXT NOT NULL DEFAULT ''")
}

// addKeysOff adds users.keys_off unless it is there.
func addKeysOff(tx *sql.Tx) error {
	return addColumn(tx, "users", "keys_off", "INTEGER NOT NULL DEFAULT 0")
}

// addColumn adds the column to table unless it is there (the names are
// constants of this file).
func addColumn(tx *sql.Tx, table, col, decl string) error {
	var n int
	if err := tx.QueryRow("SELECT count(*) FROM pragma_table_info(?) WHERE name = ?", table, col).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	_, err := tx.Exec("ALTER TABLE " + table + " ADD COLUMN " + col + " " + decl)
	return err
}

// teamBackfillKey marks the one-time team backfill as still to do.
const teamBackfillKey = "migrate.team_backfill"

type DB struct {
	*sql.DB
	now func() time.Time
}

// Open opens (creating if needed) the database at path and brings the schema
// up to date. The file and its WAL companions are private (0600).
func Open(path string) (*DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600); err != nil {
		return nil, err
	} else {
		f.Close()
	}
	dsn := fileURI(path) + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)" +
		"&_pragma=synchronous(NORMAL)&_pragma=cache_size(-20000)&_pragma=mmap_size(134217728)&_txlock=immediate"
	sdb, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	sdb.SetMaxOpenConns(8)
	d := &DB{DB: sdb, now: time.Now}
	if err := d.migrate(path); err != nil {
		sdb.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if _, err := os.Stat(p); err == nil {
			os.Chmod(p, 0o600)
		}
	}
	return d, nil
}

// uriEscaper escapes what a file: URI gives a meaning to: % an escape, ? the
// query, # the fragment. SQLite decodes them back, so it opens path itself.
var uriEscaper = strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23")

// fileURI is the file: URI SQLite opens path by.
func fileURI(path string) string { return "file:" + uriEscaper.Replace(path) }

// SchemaOf reads the schema version of the database file at path without
// migrating it (or creating it: a missing file is an error).
func SchemaOf(path string) (int, error) {
	if _, err := os.Stat(path); err != nil {
		return 0, err
	}
	sdb, err := sql.Open("sqlite", fileURI(path)+"?mode=ro")
	if err != nil {
		return 0, err
	}
	defer sdb.Close()
	var v int
	if err := sdb.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

// migrate brings the schema of the database at path up to date. Before it
// changes an existing database it keeps a copy as it was, at
// <path>.before-v<stored> (0600); after the migrations it keeps the two
// newest such copies and deletes the others.
func (d *DB) migrate(path string) error { return d.migrateTo(path, migrations) }

// migrateTo is migrate for the migrations of list. What ran is what the
// database recorded by name (schema_migrations); the number in PRAGMA
// user_version stays the count of them. A database from a build that kept
// no names holds the number alone: its first N migrations are recorded as
// applied, and none of them runs. One process does this at a time
// (lockMigration): a second one would spoil the copy and run the same
// migrations again.
func (d *DB) migrateTo(path string, list []migration) error {
	st, err := d.schemaAgainst(list)
	if err != nil {
		return err
	}
	if st.current() {
		return nil // nothing is written
	}
	defer lockMigration(path)()
	// another process may have migrated it while this one waited
	if st, err = d.schemaAgainst(list); err != nil {
		return err
	}
	if st.current() {
		return nil
	}
	legacy, pending, n := st.legacy, st.pending, st.applied
	if len(pending) == 0 || n == 0 {
		// nothing to keep a copy for: the schema is current, or the database is new
		return d.runMigrations(legacy, pending, n)
	}
	snap := fmt.Sprintf("%s.before-v%d", path, n)
	if err := os.Remove(snap); err != nil && !os.IsNotExist(err) {
		return err
	}
	// created private and empty first: VACUUM INTO fills an empty file and
	// would create a missing one readable by everyone while it writes
	f, err := os.OpenFile(snap, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if err := d.Snapshot(snap); err != nil {
		os.Remove(snap)
		return fmt.Errorf("snapshot before migrating: %w", err)
	}
	if err := d.runMigrations(legacy, pending, n); err != nil {
		return err
	}
	pruneSnapshots(path, 2)
	return nil
}

// schemaState is where a database stands against a list of migrations: the
// number in PRAGMA user_version, the names it recorded, the names to record
// for a database that holds the number alone, the migrations still to run,
// and how many count as applied.
type schemaState struct {
	version int
	names   []string
	legacy  []string
	pending []migration
	applied int
}

// current reports whether there is nothing to write: every migration ran and
// is recorded by name, and the number is their count.
func (st schemaState) current() bool {
	return len(st.pending) == 0 && len(st.names) == st.applied && st.version == st.applied && st.applied > 0
}

// schemaAgainst reads where the database stands against list, writing
// nothing. Its error says why this yars cannot use the database: a schema
// newer than list, a recorded migration list does not know, a number past
// the legacy schema without names, a number the names do not match. Both
// migrateTo and SchemaCheck ask it.
func (d *DB) schemaAgainst(list []migration) (schemaState, error) {
	var st schemaState
	if err := d.QueryRow("PRAGMA user_version").Scan(&st.version); err != nil {
		return st, err
	}
	v := st.version
	if v > len(list) {
		return st, fmt.Errorf("database schema %d is newer than this yars (%d)", v, len(list))
	}
	names, err := d.appliedNames()
	if err != nil {
		return st, err
	}
	st.names = names
	known := map[string]bool{}
	for _, m := range list {
		known[m.name] = true
	}
	applied := map[string]bool{}
	for _, n := range names {
		if !known[n] {
			return st, fmt.Errorf("database has migration %q, which this yars does not know: a newer or another build wrote it", n)
		}
		applied[n] = true
	}
	switch {
	case len(names) == 0 && v > legacySchema:
		return st, fmt.Errorf("database schema %d has no record of its migrations", v)
	case len(names) == 0:
		for _, m := range list[:v] {
			st.legacy = append(st.legacy, m.name)
			applied[m.name] = true
		}
	case v > len(names):
		return st, fmt.Errorf("database schema %d, but it recorded %d migrations", v, len(names))
	}
	for _, m := range list {
		if !applied[m.name] {
			st.pending = append(st.pending, m)
		}
	}
	st.applied = len(applied)
	return st, nil
}

// SchemaCheck holds the database against this build without changing it:
// its schema number, how many migrations the next start runs, and why this
// yars would not open it (the checks a start makes before it migrates).
func (d *DB) SchemaCheck() (version, pending int, err error) {
	st, err := d.schemaAgainst(migrations)
	return st.version, len(st.pending), err
}

// OpenReadOnly opens the database at path for reading only, beside a server
// that writes it: it migrates nothing and refuses every write (the
// read-only open mode and query_only). In WAL mode a reader works on a
// snapshot and never blocks the writer; it only keeps the log from being
// checkpointed past that snapshot while it reads. When no process has the
// database open (no -wal file: the last connection to close removes it), it
// is read as an unchanging file, so no -wal or -shm file is made beside it;
// a process that opens it meanwhile can then show the reader a page half
// written (yars check reads the file's size and time before and after).
func OpenReadOnly(path string) (*DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	uri := fileURI(path) + "?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)"
	if _, err := os.Stat(path + "-wal"); errors.Is(err, fs.ErrNotExist) {
		uri += "&immutable=1"
	}
	sdb, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, err
	}
	sdb.SetMaxOpenConns(1)
	if err := sdb.Ping(); err != nil {
		sdb.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &DB{DB: sdb, now: time.Now}, nil
}

// appliedNames are the migrations the database recorded (none for a new
// database and for one that holds the number alone).
func (d *DB) appliedNames() ([]string, error) {
	if has, err := d.hasTable("schema_migrations"); err != nil || !has {
		return nil, err
	}
	return column(d, "SELECT name FROM schema_migrations")
}

func (d *DB) hasTable(name string) (bool, error) {
	var n int
	err := d.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?", name).Scan(&n)
	return n > 0, err
}

// pruneSnapshots deletes all but the keep newest <path>.before-v<N> files.
func pruneSnapshots(path string, keep int) {
	ents, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return
	}
	prefix := filepath.Base(path) + ".before-v"
	var vs []int
	for _, e := range ents {
		n, ok := strings.CutPrefix(e.Name(), prefix)
		if !ok || e.IsDir() {
			continue
		}
		if v, err := strconv.Atoi(n); err == nil && v >= 0 {
			vs = append(vs, v)
		}
	}
	slices.Sort(vs)
	for len(vs) > keep {
		os.Remove(fmt.Sprintf("%s%d", filepath.Join(filepath.Dir(path), prefix), vs[0]))
		vs = vs[1:]
	}
}

// runMigrations records the legacy names as applied (running nothing), then
// runs each pending migration in a transaction of its own with its record.
// n is the number of migrations applied before; the number the database
// stores follows it.
func (d *DB) runMigrations(legacy []string, pending []migration, n int) error {
	step := func(begin func() (*sql.Tx, error), fn func(tx *sql.Tx) error) error {
		tx, err := begin()
		if err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			tx.Rollback()
			return err
		}
		return tx.Commit()
	}
	record := func(tx *sql.Tx, name string) error {
		_, err := tx.Exec("INSERT INTO schema_migrations(name, applied) VALUES (?, ?)", name, d.stamp())
		return err
	}
	number := func(tx *sql.Tx, v int) error {
		_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", v))
		return err
	}
	err := step(d.Begin, func(tx *sql.Tx) error {
		if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied TEXT NOT NULL) WITHOUT ROWID"); err != nil {
			return err
		}
		for _, name := range legacy {
			if err := record(tx, name); err != nil {
				return err
			}
		}
		return number(tx, n)
	})
	if err != nil {
		return err
	}
	for _, m := range pending {
		n++
		run := func(tx *sql.Tx) error {
			if m.sql != "" {
				if _, err := tx.Exec(m.sql); err != nil {
					return err
				}
			}
			if m.fn != nil {
				if err := m.fn(tx); err != nil {
					return err
				}
			}
			if err := record(tx, m.name); err != nil {
				return err
			}
			return number(tx, n)
		}
		if m.scrub {
			err = d.scrubbing(func(begin func() (*sql.Tx, error)) error { return step(begin, run) })
		} else {
			err = step(d.Begin, run)
		}
		if err != nil {
			return fmt.Errorf("migration %s: %w", m.name, err)
		}
	}
	return nil
}

// Tx is a write transaction; every one bumps the global change counter, and
// the counter of each engagement whose state or chat it writes.
type Tx struct {
	*sql.Tx
	touched map[string]bool
	now     func() time.Time
}

// stamp is the transaction's time as stored (the database's clock).
func (tx *Tx) stamp() string {
	if tx.now == nil {
		return time.Now().UTC().Format(time.RFC3339)
	}
	return tx.now().UTC().Format(time.RFC3339)
}

// touch marks eng as changed by this transaction.
func (tx *Tx) touch(eng string) {
	if tx.touched == nil {
		tx.touched = map[string]bool{}
	}
	tx.touched[eng] = true
}

// Tx runs fn in one write transaction and bumps the change counters, so
// readers (the index, chat polling) can tell that something changed.
func (d *DB) Tx(fn func(*Tx) error) error {
	_, err := d.tx("", fn)
	return err
}

// TxFor is Tx for a change to engagement eng: its own counter is bumped
// even when fn writes nothing of it.
func (d *DB) TxFor(eng string, fn func(*Tx) error) error {
	_, err := d.TxForSeq(eng, fn)
	return err
}

// TxForSeq is TxFor that also returns the engagement's counter after the
// commit.
func (d *DB) TxForSeq(eng string, fn func(*Tx) error) (int64, error) {
	if eng == "" {
		return 0, errors.New("TxFor: no engagement")
	}
	return d.tx(eng, fn)
}

func (d *DB) tx(eng string, fn func(*Tx) error) (int64, error) { return d.txOn(d.Begin, eng, fn) }

// txOn is tx in the transaction that begin starts.
func (d *DB) txOn(begin func() (*sql.Tx, error), eng string, fn func(*Tx) error) (int64, error) {
	stx, err := begin()
	if err != nil {
		return 0, err
	}
	tx := &Tx{Tx: stx, now: d.now}
	if eng != "" {
		tx.touch(eng)
	}
	fail := func(err error) (int64, error) {
		stx.Rollback()
		return 0, err
	}
	if err := fn(tx); err != nil {
		return fail(err)
	}
	if _, err := stx.Exec("UPDATE changes SET seq = seq + 1 WHERE id = 1"); err != nil {
		return fail(err)
	}
	var seq int64
	for _, e := range slices.Sorted(maps.Keys(tx.touched)) {
		var s int64
		if err := stx.QueryRow(`INSERT INTO changes_eng(eng, seq) VALUES (?, 1)
			ON CONFLICT(eng) DO UPDATE SET seq = seq + 1 RETURNING seq`, e).Scan(&s); err != nil {
			return fail(err)
		}
		if e == eng {
			seq = s
		}
	}
	return seq, stx.Commit()
}

// Seq is the global change counter.
func (d *DB) Seq() (int64, error) {
	var s int64
	err := d.QueryRow("SELECT seq FROM changes WHERE id = 1").Scan(&s)
	return s, err
}

// SeqFor is an engagement's change counter (0 when it never changed).
func (d *DB) SeqFor(eng string) (int64, error) {
	var s int64
	err := d.QueryRow("SELECT seq FROM changes_eng WHERE eng = ?", eng).Scan(&s)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return s, err
}

// EngSeqs returns every engagement's change counter (one query).
func (d *DB) EngSeqs() (map[string]int64, error) {
	return pairs[string, int64](d, "SELECT eng, seq FROM changes_eng")
}

var ErrNotFound = errors.New("not found")

func (d *DB) stamp() string { return d.now().UTC().Format(time.RFC3339) }
