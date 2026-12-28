package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/abno525/yars/internal/config"
)

// SessionIdle is how long a session lives without being used when the
// retention setting is 0 (Retention.SessionDays sets it otherwise).
const SessionIdle = 14 * 24 * time.Hour

// SessionMax is how long a session lives from its login at most, however
// much it is used: a cookie someone took stops working then.
const SessionMax = 30 * 24 * time.Hour

// SessionLeft is how long the session stored by hash holds from now if it
// is used now and not again: the idle time, or what is left of SessionMax
// when that is less (the session cookie's lifetime). Without such a session
// it is the idle time.
func (d *DB) SessionLeft(hash string) time.Duration {
	idle := d.sessionIdle()
	var created string
	if err := d.QueryRow("SELECT created FROM sessions WHERE hash = ?", hash).Scan(&created); err != nil {
		return idle
	}
	made, err := time.Parse(time.RFC3339, created)
	if err != nil {
		return idle
	}
	return max(min(idle, SessionMax-d.now().Sub(made)), 0)
}

// Themes a user can choose ("" follows the system).
var Themes = []string{"", "light", "dark"}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ErrUserExists: AddUser found the username taken, as written or in another
// case of its ASCII letters.
var ErrUserExists = errors.New("user exists")

// userExists is an ErrUserExists with its own text for the reader.
type userExists string

func (e userExists) Error() string        { return string(e) }
func (e userExists) Is(target error) bool { return target == ErrUserExists }

// ErrMCPAccount refuses an MCP account (config.User.MCP) what it never has.
var ErrMCPAccount = errors.New("an MCP account has no password and no admin flag")

// ErrMCPFirst: AddUser found nobody who could sign in. With one account there
// is no first run any more (UserCount), and an MCP account opens no page.
var ErrMCPFirst = errors.New("an MCP account cannot be the first one: make that of an admin before it (yars useradd --admin)")

// notMCP returns ErrMCPAccount when name is an MCP account. It runs in the
// transaction of the write it guards.
func notMCP(tx *Tx, name string) error {
	var n int
	err := tx.QueryRow("SELECT count(*) FROM users WHERE username = ? AND mcp_account = 1", name).Scan(&n)
	if err == nil && n > 0 {
		return ErrMCPAccount
	}
	return err
}

// AddUser stores a new account, with its line in the audit log when it is given
// one, as the changes of an account below.
func (d *DB) AddUser(u config.User, line ...Line) error {
	if !config.ValidRole(u.Role) {
		return fmt.Errorf("invalid role %q (want %s)", u.Role, strings.Join(config.Roles, ", "))
	}
	if u.MCP && (u.PasswordHash != "" || u.MustChange || u.IsAdmin) {
		return ErrMCPAccount
	}
	if !slices.Contains(Themes, u.Theme) {
		return fmt.Errorf("invalid theme %q", u.Theme)
	}
	return d.Tx(func(tx *Tx) error {
		// in the transaction (write transactions are one at a time): no two
		// requests both find the name free. lower() folds ASCII letters only,
		// as the email comparison does; Ä and ä stay two names.
		var taken string
		err := tx.QueryRow("SELECT username FROM users WHERE lower(username) = lower(?) ORDER BY username = ? DESC, username LIMIT 1", u.Username, u.Username).Scan(&taken)
		switch {
		case err == nil && taken == u.Username:
			return userExists(fmt.Sprintf("user %s already exists", u.Username))
		case err == nil:
			return userExists(fmt.Sprintf("user %s already exists as %s (only the case of letters differs)", u.Username, taken))
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if err := neverDeleted(tx, u.Username); err != nil {
			return err
		}
		if err := emailFree(tx, u.Username, u.Email); err != nil {
			return err
		}
		if u.MCP {
			var people int
			if err := tx.QueryRow("SELECT count(*) FROM users WHERE mcp_account = 0").Scan(&people); err != nil {
				return err
			} else if people == 0 {
				return ErrMCPFirst
			}
		}
		_, err = tx.Exec("INSERT INTO users(username, email, role, password_hash, created, is_admin, disabled, theme, must_change, keys_off, mcp_account) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			u.Username, u.Email, u.Role, u.PasswordHash, d.stamp(), b2i(u.IsAdmin), b2i(u.Disabled), u.Theme, b2i(u.MustChange), b2i(u.KeysOff), b2i(u.MCP))
		if err != nil {
			return err
		}
		return tx.lines(line)
	})
}

// neverDeleted returns an ErrUserExists when an account of that name was
// deleted (DeleteUser), compared as AddUser compares names: the rows that
// name an account without a foreign key (sign-offs, chat, dismissals, the
// author of a finding) must not pass to another person.
func neverDeleted(tx *Tx, name string) error {
	var was string
	err := tx.QueryRow("SELECT username FROM deleted_users WHERE lower(username) = lower(?) ORDER BY username = ? DESC, username LIMIT 1", name, name).Scan(&was)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return userExists(fmt.Sprintf("user %s was deleted: the name stays taken", was))
}

// UsernameClashes lists the accounts whose usernames differ only in the
// case of ASCII letters, one entry per name ("Alice, alice"): accounts made
// before AddUser refused that.
func (d *DB) UsernameClashes() ([]string, error) {
	return column(d, `SELECT group_concat(username, ', ') FROM (SELECT username FROM users ORDER BY username)
		GROUP BY lower(username) HAVING count(*) > 1 ORDER BY lower(username)`)
}

const userCols = "username, email, role, password_hash, is_admin, disabled, theme, created, must_change, keys_off, mcp_account, " + hasFactor

// hasFactor is the SQL for whether a row of users has a second factor.
const hasFactor = "EXISTS (SELECT 1 FROM two_factor t WHERE t.username = users.username)"

func scanUser(sc interface{ Scan(...any) error }) (config.User, error) {
	var u config.User
	err := sc.Scan(&u.Username, &u.Email, &u.Role, &u.PasswordHash, &u.IsAdmin, &u.Disabled, &u.Theme, &u.Created, &u.MustChange, &u.KeysOff, &u.MCP, &u.TwoFactor)
	return u, err
}

// ErrNotFirst: AddFirstUser found accounts already.
var ErrNotFirst = errors.New("an account exists already")

// AddFirstUser adds u only while there is no account at all (first run);
// otherwise it returns ErrNotFirst. The check and the insert are one
// statement, so two first runs can't both succeed.
func (d *DB) AddFirstUser(u config.User, line ...Line) error {
	if !config.ValidRole(u.Role) {
		return fmt.Errorf("invalid role %q (want %s)", u.Role, strings.Join(config.Roles, ", "))
	}
	return d.Tx(func(tx *Tx) error {
		if err := neverDeleted(tx, u.Username); err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO users(username, email, role, password_hash, created, is_admin, disabled, theme)
			SELECT ?, ?, ?, ?, ?, ?, 0, '' WHERE NOT EXISTS (SELECT 1 FROM users)`,
			u.Username, u.Email, u.Role, u.PasswordHash, d.stamp(), b2i(u.IsAdmin))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFirst
		}
		return tx.lines(line)
	})
}

// UserCount is the number of accounts (disabled ones included).
func (d *DB) UserCount() (int, error) {
	var n int
	err := d.QueryRow("SELECT count(*) FROM users").Scan(&n)
	return n, err
}

// ErrEmailTaken: another account has that email already. An account commits
// with its email, so two with one could not be told apart in the history.
var ErrEmailTaken = errors.New("email used by another account")

// commitEmail is the SQL for the email an account commits as (its own, or
// <username>@yars.local without one; see config.User.GitAuthor).
const commitEmail = "lower(CASE WHEN email = '' THEN username || '@yars.local' ELSE email END)"

// emailFree returns ErrEmailTaken when an account other than name commits
// as the email that name would commit as with email.
func emailFree(tx *Tx, name, email string) error {
	own := config.User{Username: name, Email: email}.GitAuthor().Email
	var other string
	err := tx.QueryRow("SELECT username FROM users WHERE username != ? AND "+commitEmail+" = lower(?) ORDER BY username LIMIT 1", name, own).Scan(&other)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: %s is the email of account %s", ErrEmailTaken, own, other)
}

// SetEmail changes the account's email (used for its git commits); one
// another account commits as is refused (ErrEmailTaken).
func (d *DB) SetEmail(name, email string, line ...Line) error {
	return d.Tx(func(tx *Tx) error {
		if err := emailFree(tx, name, email); err != nil {
			return err
		}
		return tx.updateUser(name, line, "UPDATE users SET email = ? WHERE username = ?", email, name)
	})
}

// User is the account of that name; false when there is none.
func (d *DB) User(name string) (config.User, bool, error) { return user(d, name) }

// User is DB.User inside a transaction: the account as the write finds it.
func (tx *Tx) User(name string) (config.User, bool, error) { return user(tx, name) }

func user(q querier, name string) (config.User, bool, error) {
	u, err := scanUser(q.QueryRow("SELECT "+userCols+" FROM users WHERE username = ?", name))
	if errors.Is(err, sql.ErrNoRows) {
		return config.User{}, false, nil
	}
	return u, err == nil, err
}

// WasUser reports whether an account of exactly that name was deleted
// (DeleteUser).
func (d *DB) WasUser(name string) (bool, error) { return wasUser(d, name) }

// WasUser is DB.WasUser inside a transaction.
func (tx *Tx) WasUser(name string) (bool, error) { return wasUser(tx, name) }

func wasUser(q querier, name string) (bool, error) {
	var n int
	err := q.QueryRow("SELECT count(*) FROM deleted_users WHERE username = ?", name).Scan(&n)
	return n > 0, err
}

// Users returns all accounts sorted by username (disabled ones included).
func (d *DB) Users() ([]config.User, error) {
	return list(d, scanUser, "SELECT "+userCols+" FROM users ORDER BY username")
}

// ErrLastAdmin: the write would leave no admin who can sign in. An enabled
// account with the admin flag must remain, or nobody opens the admin pages.
var ErrLastAdmin = errors.New("the last admin")

// keepAnAdmin returns ErrLastAdmin when name is an enabled admin and no
// other account is: taking its flag, disabling it or deleting it would
// leave none. It runs in the transaction of that write (write transactions
// are one at a time), so two writers cannot each count the other's admin:
// the website and the command line beside it share the rule. An account
// that is no admin or is disabled already, and an unknown name, pass.
func keepAnAdmin(tx *Tx, name string) error {
	var is, others int
	err := tx.QueryRow(`SELECT count(*) FILTER (WHERE username = ?), count(*) FILTER (WHERE username != ?)
		FROM users WHERE is_admin = 1 AND disabled = 0`, name, name).Scan(&is, &others)
	if err != nil {
		return err
	}
	if is == 1 && others == 0 {
		return ErrLastAdmin
	}
	return nil
}

// updateUser runs one statement that must change the row of account name and no
// other, and writes the lines of the change.
func (tx *Tx) updateUser(name string, line []Line, q string, args ...any) error {
	res, err := tx.Exec(q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("no user %s", name)
	}
	return tx.lines(line)
}

// Deleted is what DeleteUserReport took off the findings with an account.
type Deleted struct {
	// Assignments counts the reviewer rows removed: those without a sign-off
	// on drafts and on findings in verification.
	Assignments int
	// Unreviewed names, as <engagement>/<finding ID>, the findings in
	// verification that are left with no reviewer at all.
	Unreviewed []string
	// SignedOnly names, the same way, the findings in verification on which
	// the account's row stays (it has a sign-off) and no reviewer is an
	// account any more. The database cannot tell whether the sign-off still
	// counts for the file (State.Cleared): after an edit it does not, and the
	// finding then waits for a reviewer nobody can be.
	SignedOnly []string
}

// Detail is what the audit log says of it.
func (d Deleted) Detail() string {
	if d.Assignments == 0 {
		return ""
	}
	return fmt.Sprintf("review assignments removed: %d", d.Assignments)
}

// DeleteUser is DeleteUserReport without the report.
func (d *DB) DeleteUser(name string) error {
	_, err := d.DeleteUserReport(name)
	return err
}

// DeleteUserReport removes an account with its sessions, tokens, keys,
// notification choices, team places and board read state. Its name is
// remembered and never given out again (AddUser, AddFirstUser). The last
// enabled admin is not deleted (ErrLastAdmin).
//
// What the account was still to do goes with it: its reviewer rows without
// a sign-off on drafts and on findings in verification (it can no longer
// review them), and the threads it hid. What it did stays under its name,
// which no account gets again: its sign-offs, its place on the reviewer
// list of a complete, reported or withdrawn finding, chat, dismissals,
// board messages, check runs and the audit log. Every engagement that lost
// a row is marked changed. A finding in verification left with no reviewer
// is not moved: it is named in the report, and its author or a director
// assigns another. So is one whose reviewers left are all deleted accounts
// (Deleted.SignedOnly). The detail of its line is the report's.
func (d *DB) DeleteUserReport(name string, line ...Line) (Deleted, error) {
	var out Deleted
	err := d.Tx(func(tx *Tx) error {
		out = Deleted{}
		if err := keepAnAdmin(tx, name); err != nil {
			return err
		}
		res, err := tx.Exec("DELETE FROM users WHERE username = ?", name)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("no user %s", name)
		}
		if _, err := tx.Exec("INSERT OR REPLACE INTO deleted_users(username, deleted) VALUES (?, ?)", name, tx.stamp()); err != nil {
			return err
		}
		// no foreign key: a new account of the same name must not follow
		// the notes this one opened
		if _, err := tx.Exec("DELETE FROM board_seen WHERE username = ?", name); err != nil {
			return err
		}
		engs, err := column(tx, "DELETE FROM engagement_members WHERE username = ? RETURNING eng", name)
		if err != nil {
			return err
		}
		// a view setting of the account alone: no counter moves for it
		if _, err := tx.Exec("DELETE FROM chat_hidden WHERE username = ?", name); err != nil {
			return err
		}
		// the reviews it was still to do. A finding without a state row is a
		// draft (stateOf).
		scanKey := func(r scanner) (k [2]string, err error) {
			err = r.Scan(&k[0], &k[1])
			return k, err
		}
		taken, err := list(tx, scanKey, `DELETE FROM reviewers WHERE username = ? AND COALESCE(cleared_hash, '') = ''
			AND COALESCE((SELECT s.status FROM finding_state s WHERE s.eng = reviewers.eng AND s.fid = reviewers.fid), 'draft') IN ('draft', 'verification')
			RETURNING eng, fid`, name)
		if err != nil {
			return err
		}
		out.Assignments = len(taken)
		for _, t := range taken {
			engs = append(engs, t[0])
			var status string
			var left int
			err := tx.QueryRow(`SELECT s.status, (SELECT count(*) FROM reviewers r WHERE r.eng = s.eng AND r.fid = s.fid)
				FROM finding_state s WHERE s.eng = ? AND s.fid = ?`, t[0], t[1]).Scan(&status, &left)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if status == "verification" && left == 0 {
				out.Unreviewed = append(out.Unreviewed, t[0]+"/"+t[1])
			}
		}
		slices.Sort(out.Unreviewed)
		// the rows that stayed: where every reviewer left is a deleted account
		signed, err := list(tx, scanKey, `SELECT s.eng, s.fid FROM finding_state s WHERE s.status = 'verification'
			AND EXISTS (SELECT 1 FROM reviewers r WHERE r.eng = s.eng AND r.fid = s.fid AND r.username = ?)
			AND NOT EXISTS (SELECT 1 FROM reviewers r JOIN users u ON u.username = r.username WHERE r.eng = s.eng AND r.fid = s.fid)
			ORDER BY s.eng, s.fid`, name)
		if err != nil {
			return err
		}
		for _, k := range signed {
			out.SignedOnly = append(out.SignedOnly, k[0]+"/"+k[1])
		}
		slices.Sort(out.SignedOnly)
		for _, e := range engs {
			tx.touch(e)
		}
		for i := range line {
			line[i].Detail = out.Detail()
		}
		return tx.lines(line)
	})
	if err != nil {
		return Deleted{}, err
	}
	return out, nil
}

// SetPassword changes the password and ends every session of the account
// (a reset after a compromise must lock the old cookies out). API tokens
// are kept; revoke them separately. An MCP account gets none, here and in the
// two below (ErrMCPAccount).
func (d *DB) SetPassword(name, hash string, line ...Line) error {
	return d.Tx(func(tx *Tx) error { return tx.setPassword(name, hash, "", line) })
}

// ResetPassword is SetPassword with a temporary password an admin gave: the
// user must set a new one before anything else.
func (d *DB) ResetPassword(name, hash string, line ...Line) error {
	return d.Tx(func(tx *Tx) error { return tx.setPassword(name, hash, ", must_change = 1", line) })
}

// ChangePassword is u's own new password: SetPassword that also ends the need
// to set one. A password that was set since u was read, an admin's reset among
// them, stands (ErrAccountChanged).
func (d *DB) ChangePassword(u config.User, hash string, line ...Line) error {
	return d.Tx(func(tx *Tx) error {
		if err := samePassword(tx, u); err != nil {
			return err
		}
		return tx.setPassword(u.Username, hash, ", must_change = 0", line)
	})
}

// samePassword returns ErrAccountChanged when u was deleted or has another
// password than u says. An account's own change of its login asks this in its
// transaction: the password it was allowed with is still the account's.
func samePassword(tx *Tx, u config.User) error {
	var n int
	err := tx.QueryRow("SELECT count(*) FROM users WHERE username = ? AND password_hash = ?", u.Username, u.PasswordHash).Scan(&n)
	if err == nil && n != 1 {
		return ErrAccountChanged
	}
	return err
}

func (tx *Tx) setPassword(name, hash, also string, line []Line) error {
	if err := notMCP(tx, name); err != nil {
		return err
	}
	if err := tx.updateUser(name, line, "UPDATE users SET password_hash = ?"+also+" WHERE username = ?", hash, name); err != nil {
		return err
	}
	_, err := tx.Exec("DELETE FROM sessions WHERE username = ?", name)
	return err
}

func (d *DB) SetRole(name, role string, line ...Line) error {
	if !config.ValidRole(role) {
		return fmt.Errorf("invalid role %q (want %s)", role, strings.Join(config.Roles, ", "))
	}
	return d.Tx(func(tx *Tx) error {
		return tx.updateUser(name, line, "UPDATE users SET role = ? WHERE username = ?", role, name)
	})
}

// SetAdmin turns the admin flag on or off (the role is unchanged). The
// last enabled admin keeps the flag (ErrLastAdmin), and an MCP account gets
// none (ErrMCPAccount): nobody signs in to it to use the admin pages.
func (d *DB) SetAdmin(name string, on bool, line ...Line) error {
	return d.Tx(func(tx *Tx) error {
		guard := keepAnAdmin
		if on {
			guard = notMCP
		}
		if err := guard(tx, name); err != nil {
			return err
		}
		return tx.updateUser(name, line, "UPDATE users SET is_admin = ? WHERE username = ?", b2i(on), name)
	})
}

// SetDisabled disables (on) or re-enables an account. Disabling ends its
// sessions; its tokens stay stored but are refused while it is disabled.
// The last enabled admin is not disabled (ErrLastAdmin). The engagements the
// account has a role in count as changed: what waits for a director there
// depends on whether a lead can take it (MembersWithRole).
func (d *DB) SetDisabled(name string, on bool, line ...Line) error {
	return d.Tx(func(tx *Tx) error {
		if on {
			if err := keepAnAdmin(tx, name); err != nil {
				return err
			}
		}
		if err := tx.updateUser(name, line, "UPDATE users SET disabled = ? WHERE username = ?", b2i(on), name); err != nil {
			return err
		}
		roles, err := memberRoles(tx, name)
		if err != nil {
			return err
		}
		for eng := range roles {
			tx.touch(eng)
		}
		if on {
			_, err = tx.Exec("DELETE FROM sessions WHERE username = ?", name)
		}
		return err
	})
}

// SetTheme stores the account's theme ("light", "dark" or "" for the system).
func (d *DB) SetTheme(name, theme string) error {
	if !slices.Contains(Themes, theme) {
		return fmt.Errorf("invalid theme %q", theme)
	}
	_, ok, err := d.User(name)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("no user %s", name)
	}
	// a preference, not content: no change counter
	_, err = d.Exec("UPDATE users SET theme = ? WHERE username = ?", theme, name)
	return err
}

// SetKeysOff stores whether the account's keyboard shortcuts are off.
func (d *DB) SetKeysOff(name string, off bool) error {
	// a preference, not content: no change counter
	res, err := d.Exec("UPDATE users SET keys_off = ? WHERE username = ?", b2i(off), name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("no user %s", name)
	}
	return nil
}

// Token kinds: where a token is accepted.
const (
	TokenMCP = "mcp" // the /mcp endpoint (Bearer)
	TokenGit = "git" // git over HTTP (Basic, as the password)
)

// Token scopes. ScopeAll (CLI and older tokens) allows everything the
// account may do; ScopeRead only reading; otherwise the listed actions
// (reading is always included).
const (
	ScopeAll  = "all"
	ScopeRead = "read"
)

// Actions a scoped token can be given. submit, sign_off and approve are
// those workflow steps (approve: complete in the simple workflow); status is
// every other step (return, reopen, unreport, withdraw, revise, take back);
// marking reported is export. engagements creates engagements and retests;
// create creates findings only, as it did before engagements came.
var TokenActions = []string{"create", "edit", "comment", "submit", "sign_off", "approve", "status", "reviewers", "checks", "export", "engagements"}

// ReviewActions are the token actions the simple workflow has no use for: it
// has no reviewers, no submit and no sign-off.
var ReviewActions = []string{"reviewers", "submit", "sign_off"}

// StatusSplit are the actions a token stored with "status" before they were
// actions of their own could take with it (migration 035 adds them).
var StatusSplit = []string{"submit", "sign_off", "approve"}

// MaxTokenName is how many characters the name of a new token has at most.
const MaxTokenName = 64

// TokenSpec is what a new token may do.
type TokenSpec struct {
	Name        string
	Kind        string   // TokenMCP or TokenGit
	Scopes      []string // [ScopeAll], [ScopeRead] or TokenActions
	Engagements []string // empty = every engagement, archived ones included
	Expires     string   // RFC 3339; "" = never
}

// TokenInfo is a stored API token (only its hash is kept).
type TokenInfo struct {
	ID                                int64
	User, Hash, Name, Kind            string
	Scopes, Engagements               []string
	Expires, LastUsed, Last4, Created string
}

// Allows reports whether the token may perform action ("read" or one of
// TokenActions).
func (t TokenInfo) Allows(action string) bool {
	if action == ScopeRead || slices.Contains(t.Scopes, ScopeAll) {
		return true
	}
	return slices.Contains(t.Scopes, action)
}

// Full reports whether the token may perform every action: made with all, or
// with each action there is to tick (simple: in the simple workflow, which
// has no ReviewActions).
func (t TokenInfo) Full(simple bool) bool {
	return !slices.ContainsFunc(TokenActions, func(a string) bool {
		return !t.Allows(a) && !(simple && slices.Contains(ReviewActions, a))
	})
}

// ReadOnly reports whether the token may only read.
func (t TokenInfo) ReadOnly() bool {
	return !slices.ContainsFunc(t.Scopes, func(s string) bool { return s != ScopeRead })
}

// AllowsEng reports whether the token is valid for engagement eng.
func (t TokenInfo) AllowsEng(eng string) bool {
	return len(t.Engagements) == 0 || slices.Contains(t.Engagements, eng)
}

// Restricted reports whether the token is limited to some engagements.
func (t TokenInfo) Restricted() bool { return len(t.Engagements) > 0 }

// Valid reports whether the token has not expired at now.
func (t TokenInfo) Valid(now time.Time) bool {
	if t.Expires == "" {
		return true
	}
	exp, err := time.Parse(time.RFC3339, t.Expires)
	return err == nil && now.Before(exp)
}

func validSpec(s TokenSpec) error {
	if s.Kind != TokenMCP && s.Kind != TokenGit {
		return fmt.Errorf("invalid token kind %q (want mcp or git)", s.Kind)
	}
	if utf8.RuneCountInString(s.Name) > MaxTokenName {
		return fmt.Errorf("token name: at most %d characters", MaxTokenName)
	}
	if len(s.Scopes) == 0 {
		return errors.New("a token needs a scope")
	}
	for _, sc := range s.Scopes {
		if (sc == ScopeAll || sc == ScopeRead) && len(s.Scopes) != 1 {
			return fmt.Errorf("scope %s stands alone", sc)
		}
		if sc != ScopeAll && sc != ScopeRead && !slices.Contains(TokenActions, sc) {
			return fmt.Errorf("invalid token scope %q", sc)
		}
	}
	if s.Expires != "" {
		if _, err := time.Parse(time.RFC3339, s.Expires); err != nil {
			return fmt.Errorf("invalid expiry %q", s.Expires)
		}
	}
	return nil
}

// scopesJSON stores ScopeAll and ScopeRead as a JSON string, actions as a
// JSON list.
func scopesJSON(sc []string) string {
	var b []byte
	if len(sc) == 1 && (sc[0] == ScopeAll || sc[0] == ScopeRead) {
		b, _ = json.Marshal(sc[0])
	} else {
		b, _ = json.Marshal(sc)
	}
	return string(b)
}

func parseScopes(s string) []string {
	var one string
	if json.Unmarshal([]byte(s), &one) == nil {
		return []string{one}
	}
	var list []string
	json.Unmarshal([]byte(s), &list)
	return list
}

// CreateToken stores a new token by its hash and key ending and returns its id.
func (d *DB) CreateToken(user, hash, last4 string, s TokenSpec) (int64, error) {
	if err := validSpec(s); err != nil {
		return 0, err
	}
	engs := s.Engagements
	if engs == nil {
		engs = []string{}
	}
	eb, _ := json.Marshal(engs)
	var id int64
	err := d.Tx(func(tx *Tx) error {
		err := tx.QueryRow(`INSERT INTO tokens(hash, username, name, kind, scopes, engagements, expires, last4, created)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
			hash, user, s.Name, s.Kind, scopesJSON(s.Scopes), string(eb), s.Expires, last4, d.stamp()).Scan(&id)
		if err != nil && strings.Contains(err.Error(), "FOREIGN KEY") {
			return fmt.Errorf("no user %s", user)
		}
		return err
	})
	return id, err
}

// AddToken stores a token with every right for the MCP endpoint (yars token
// add, tokens.yaml from before the database).
func (d *DB) AddToken(user, hash string) error {
	last4 := ""
	if len(hash) >= 4 {
		last4 = hash[len(hash)-4:]
	}
	_, err := d.CreateToken(user, hash, last4, TokenSpec{Kind: TokenMCP, Scopes: []string{ScopeAll}})
	return err
}

const tokenCols = "id, username, hash, name, kind, scopes, engagements, expires, last_used, last4, created"

func scanToken(sc interface{ Scan(...any) error }) (TokenInfo, error) {
	var t TokenInfo
	var scopes, engs string
	err := sc.Scan(&t.ID, &t.User, &t.Hash, &t.Name, &t.Kind, &scopes, &engs, &t.Expires, &t.LastUsed, &t.Last4, &t.Created)
	t.Scopes = parseScopes(scopes)
	json.Unmarshal([]byte(engs), &t.Engagements)
	if len(t.Engagements) == 0 {
		t.Engagements = nil
	}
	return t, err
}

// TokenByHash looks a token up by its hash.
func (d *DB) TokenByHash(hash string) (TokenInfo, bool, error) {
	t, err := scanToken(d.QueryRow("SELECT "+tokenCols+" FROM tokens WHERE hash = ?", hash))
	if errors.Is(err, sql.ErrNoRows) {
		return TokenInfo{}, false, nil
	}
	return t, err == nil, err
}

func (d *DB) TokenUser(hash string) (string, bool, error) {
	t, ok, err := d.TokenByHash(hash)
	return t.User, ok, err
}

// TokenUsed records that token id was used now; within a minute of the
// last record nothing is written.
func (d *DB) TokenUsed(id int64) error {
	cutoff := d.now().Add(-time.Minute).UTC().Format(time.RFC3339)
	_, err := d.Exec("UPDATE tokens SET last_used = ? WHERE id = ? AND last_used <= ?", d.stamp(), id, cutoff)
	return err
}

// RevokeToken deletes token id and returns whose it was; owner "" revokes
// anyone's (an admin), else only owner's own. last4 is the ending of the token
// that is meant: a number can be another token's by now ("" does not ask).
// ErrNoToken when there is none.
func (d *DB) RevokeToken(id int64, owner, last4 string) (user string, err error) {
	err = d.Tx(func(tx *Tx) error {
		err := tx.QueryRow(`DELETE FROM tokens WHERE id = ? AND (? = '' OR username = ?) AND (? = '' OR last4 = ?) RETURNING username`,
			id, owner, owner, last4, last4).Scan(&user)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w %d", ErrNoToken, id)
		}
		return err
	})
	return user, err
}

func (d *DB) RevokeTokens(user string) error {
	return d.Tx(func(tx *Tx) error {
		_, err := tx.Exec("DELETE FROM tokens WHERE username = ?", user)
		return err
	})
}

func (d *DB) tokens(where string, args ...any) ([]TokenInfo, error) {
	return list(d, scanToken, "SELECT "+tokenCols+" FROM tokens "+where+" ORDER BY username, created, id", args...)
}

// Tokens lists every token.
func (d *DB) Tokens() ([]TokenInfo, error) { return d.tokens("") }

// TokensExpiring lists the tokens that expire after now and less than within
// after it, whose owner was not told yet (TokenNoted).
func (d *DB) TokensExpiring(now time.Time, within time.Duration) ([]TokenInfo, error) {
	l, err := d.tokens("WHERE expires != '' AND expiry_noted = ''")
	return slices.DeleteFunc(l, func(t TokenInfo) bool {
		exp, err := time.Parse(time.RFC3339, t.Expires)
		return err != nil || !exp.After(now) || exp.Sub(now) >= within
	}), err
}

// TokenNoted records that token id's owner was told it expires soon and
// stores note (nil: none, the owner wants it by email only) in the same
// transaction; false when that was already recorded or there is no such
// token, so one notice goes out per token, and none is lost. Like
// AddNotification it leaves the change counters alone: no content changed.
func (d *DB) TokenNoted(id int64, note *Notification) (bool, error) {
	tx, err := d.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() // a no-op after the commit
	res, err := tx.Exec("UPDATE tokens SET expiry_noted = ? WHERE id = ? AND expiry_noted = ''", d.stamp(), id)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return false, err
	}
	if note != nil {
		if _, err := tx.Exec("INSERT INTO notifications(username, event, eng, dir, fid, title, actor, text, ts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
			note.User, note.Event, note.Eng, note.Dir, note.Fid, note.Title, note.Actor, note.Text, d.stamp()); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// UserTokens lists one account's tokens.
func (d *DB) UserTokens(user string) ([]TokenInfo, error) {
	return d.tokens("WHERE username = ?", user)
}

// Sessions are stored by the hash of their cookie token. They don't bump the
// change counter: logins are not content or workflow changes.

func (d *DB) CreateSession(hash, user string) error {
	_, err := d.Exec("INSERT INTO sessions(hash, username, created, last_seen) VALUES (?, ?, ?, ?)", hash, user, d.stamp(), d.stamp())
	return err
}

// SessionUser returns the session's user and refreshes its last use; a
// session idle for longer than the retention's session days (SessionIdle
// when that is 0), or older than SessionMax, is deleted and rejected.
func (d *DB) SessionUser(hash string) (string, bool, error) {
	user, seen, found, good, err := d.session(hash)
	if err != nil || !found {
		return "", false, err
	}
	if !good {
		d.DeleteSession(hash)
		return "", false, nil
	}
	if d.now().Sub(seen) > time.Minute {
		d.Exec("UPDATE sessions SET last_seen = ? WHERE hash = ?", d.stamp(), hash)
	}
	return user, true, nil
}

// SessionAlive is SessionUser that writes nothing: it is no use of the
// session, so a caller that asks again and again (an open event stream)
// does not keep the session from going idle.
func (d *DB) SessionAlive(hash string) (string, bool, error) {
	user, _, found, good, err := d.session(hash)
	if err != nil || !found || !good {
		return "", false, err
	}
	return user, true, nil
}

// session reads the session stored by hash: its user, its last use, whether
// there is one (found) and whether it still holds now (good): used within
// the idle time, and made no longer than SessionMax ago.
func (d *DB) session(hash string) (user string, seen time.Time, found, good bool, err error) {
	var last, created string
	err = d.QueryRow("SELECT username, last_seen, created FROM sessions WHERE hash = ?", hash).Scan(&user, &last, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return "", seen, false, false, nil
	}
	if err != nil {
		return "", seen, false, false, err
	}
	seen, perr := time.Parse(time.RFC3339, last)
	made, cerr := time.Parse(time.RFC3339, created)
	good = perr == nil && cerr == nil && d.now().Sub(seen) <= d.sessionIdle() && d.now().Sub(made) <= SessionMax
	return user, seen, true, good, nil
}

func (d *DB) DeleteSession(hash string) error {
	_, err := d.Exec("DELETE FROM sessions WHERE hash = ?", hash)
	return err
}
