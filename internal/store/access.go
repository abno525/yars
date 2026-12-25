package store

import (
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// ErrArchived: the engagement is archived, so it can be read but not changed.
var ErrArchived = db.ErrArchived

// CanSee reports whether u may see engagement eng: who sees every engagement
// (SeesAll) always, others when they are on its team. Without a database (a local
// clone) everything is visible. A team read that fails is false.
func (s *Store) CanSee(u config.User, eng string) bool {
	ok, err := s.Sees(u, eng)
	return err == nil && ok
}

// Sees is CanSee with the team read's error.
func (s *Store) Sees(u config.User, eng string) (bool, error) {
	if s.db == nil || s.SeesAll(u) {
		return true, nil
	}
	return s.db.IsMember(eng, u.Username)
}

// mayRead refuses u what the database has of eng, its board and its chat to
// write in too: ErrNotFound for who may not see the engagement and where there
// is none, ErrNoDB on a clone.
func (s *Store) mayRead(eng string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	if ok, err := s.Sees(u, eng); err != nil || !ok {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}

// onTeam refuses a write to eng by an account that does not see it: for them
// there is no such engagement (ErrNotFound). A git author is asked nothing
// (Actor).
func (s *Store) onTeam(who Actor, eng string) error {
	u, ok := who.(config.User)
	if !ok {
		return nil
	}
	if sees, err := s.Sees(u, eng); err != nil || !sees {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}

// Team are those of users who can open engagement eng, as Sees says, without the
// disabled ones and each with the role it has there, as In gives it. It is for a
// list of accounts: the team is read once. Who of them may be a reviewer of a
// finding, workflow.ReviewerCandidate says.
func (s *Store) Team(eng string, users []config.User) ([]config.User, error) {
	var members []string
	var roles map[string]string
	if s.db != nil {
		var err error
		if members, err = s.db.Members(eng); err != nil {
			return nil, err
		}
		if !s.Flow().Simple {
			if roles, err = s.db.TeamRoles(eng); err != nil {
				return nil, err
			}
		}
	}
	var team []config.User
	for _, u := range users {
		if u.Disabled || s.db != nil && !s.SeesAll(u) && !slices.Contains(members, u.Username) {
			continue
		}
		u.EngRole = EngRole(roles[u.Username])
		team = append(team, u)
	}
	return team, nil
}

// away are the reviewers of the draft m in engagement eng when none of them can
// open it: the account is disabled, or not on the team any more. nil while one
// can, whatever its role is now. A name without an account counts as one who
// can: a deleted account leaves the list by itself.
func (s *Store) away(eng string, m finding.Meta) ([]string, error) {
	if s.db == nil || m.Status != "draft" {
		return nil, nil
	}
	for _, n := range m.Reviewers {
		u, ok, err := s.db.User(n)
		if err != nil || !ok {
			return nil, err
		}
		if u.Disabled {
			continue
		}
		if sees, err := s.Sees(u, eng); err != nil || sees {
			return nil, err
		}
	}
	return m.Reviewers, nil
}

// Visible returns the engagements u may see.
func (s *Store) Visible(u config.User) (Sight, error) {
	if s.db == nil || s.SeesAll(u) {
		return Everywhere(), nil
	}
	engs, err := s.db.MemberOf(u.Username)
	if err != nil {
		return Sight{}, err
	}
	return Sight{engs: engs}, nil
}

// Notifications lists u's newest notifications (unread: only unread ones),
// leaving out those of engagements u can't see.
func (s *Store) Notifications(u config.User, unread bool, limit int) ([]db.Notification, error) {
	if s.db == nil {
		return nil, ErrNoDB
	}
	return s.db.NotificationsFor(u.Username, s.SeesAll(u), unread, limit)
}

// NotificationPage is a page of u's notifications newest first, as
// Notifications filters them, of the engagements engs when given, older
// than the id before (0: from the newest).
func (s *Store) NotificationPage(u config.User, unread bool, engs []string, before int64, limit int) ([]db.Notification, error) {
	if s.db == nil {
		return nil, ErrNoDB
	}
	return s.db.NotificationPage(u.Username, s.SeesAll(u), unread, engs, before, limit)
}

// UnreadNotes lists u's newest unread notifications, as Notifications
// filters them, without the events in skip and the engagements in skipEngs,
// at most limit, and how many there are in all.
func (s *Store) UnreadNotes(u config.User, skip, skipEngs []string, limit int) ([]db.Notification, int, error) {
	if s.db == nil {
		return nil, 0, nil
	}
	return s.db.UnreadNotes(u.Username, s.SeesAll(u), skip, skipEngs, limit)
}

// MarkNotesRead marks read what UnreadNotes lists for the same filters.
func (s *Store) MarkNotesRead(u config.User, skip, skipEngs []string) error {
	if s.db == nil {
		return ErrNoDB
	}
	return s.db.MarkNotesRead(u.Username, s.SeesAll(u), skip, skipEngs)
}

// UnreadCount is how many of u's notifications of engagements u can see
// are unread (the notifications page).
func (s *Store) UnreadCount(u config.User) (int, error) {
	if s.db == nil {
		return 0, nil
	}
	return s.db.UnreadCountFor(u.Username, s.SeesAll(u))
}

// teamManager refuses, inside its transaction, a change of eng's team by who
// may not make it (canManageTeam as the transaction finds it).
func (s *Store) teamManager(tx *db.Tx, actor config.User, eng string) error {
	u, err := s.inTx(tx, actor, eng)
	if err != nil {
		return err
	}
	if !workflow.AtLeast(u, "director") {
		if !u.IsAdmin {
			return errTeam
		}
		if ok, err := seesIn(tx, u, eng); err != nil || !ok {
			return cmpErr(err, errTeam)
		}
	}
	return archivedIn(tx, eng)
}

var errTeam = &workflow.Denied{Reason: "only a director, a lead or an admin can change the team"}

// AddMembers puts users on eng's team as actor (canManageTeam). An
// archived engagement keeps its team (ErrArchived): a new member would read
// every finding of it. The archive is checked in the write's own
// transaction, so the change can't slip in next to an Archive. (The
// database's own AddMembers does not check: the team backfill at start goes
// through it.)
func (s *Store) AddMembers(eng string, users []string, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !s.canManageTeam(actor, eng) {
		return errTeam
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	return s.addMembers(eng, users, actor, func(tx *db.Tx) error { return s.teamManager(tx, actor, eng) })
}

// addMembers is AddMembers with what is asked first in the transaction. The
// first team of a new engagement goes through it too: nobody is on it yet, so
// an admin who sees only their own could not be asked for it.
func (s *Store) addMembers(eng string, users []string, actor config.User, ask func(*db.Tx) error) error {
	var added []string // the names that were not on the team
	err := s.db.TxFor(eng, func(tx *db.Tx) error {
		added = nil
		if err := ask(tx); err != nil {
			return err
		}
		team, err := tx.Members(eng)
		if err != nil {
			return err
		}
		for _, u := range users {
			if u != "" && !slices.Contains(team, u) && !slices.Contains(added, u) {
				added = append(added, u)
			}
		}
		if err := tx.AddMembers(eng, users...); err != nil {
			return err
		}
		return tx.Audit(actor.Username, "eng.member.add", eng, strings.Join(users, ", "))
	})
	if err != nil {
		return err
	}
	if len(added) > 0 {
		s.Emit(Event{Kind: EventTeam, Actor: actor.Username, Token: actor.Token, Eng: eng, Added: added})
	}
	return nil
}

// RemoveMember takes user off eng's team as actor (canManageTeam); not on an
// archived engagement (ErrArchived), as AddMembers. The role there goes with
// it. A lead is taken off by a director or an admin only.
func (s *Store) RemoveMember(eng, user string, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	was := false // the user was on the team
	err := s.db.TxFor(eng, func(tx *db.Tx) error {
		if err := s.teamManager(tx, actor, eng); err != nil {
			return err
		}
		if role, err := tx.MemberRole(eng, user); err != nil || role == MemberLead && !MayCreate(actor) {
			return cmpErr(err, errLead)
		}
		team, err := tx.Members(eng)
		if err != nil {
			return err
		}
		was = slices.Contains(team, user)
		if err := tx.RemoveMember(eng, user); err != nil {
			return err
		}
		return tx.Audit(actor.Username, "eng.member.remove", eng, user)
	})
	if err != nil {
		return err
	}
	if was {
		s.Emit(Event{Kind: EventTeam, Actor: actor.Username, Token: actor.Token, Eng: eng, Removed: []string{user}})
	}
	return nil
}

// Members lists eng's team.
func (s *Store) Members(eng string) ([]string, error) {
	if s.db == nil {
		return nil, ErrNoDB
	}
	return s.db.Members(eng)
}

// Archived reports whether eng is archived (read only), for a page or an early
// refusal: a write asks writable, which refuses when the state cannot be read.
func (s *Store) Archived(eng string) bool {
	if s.db == nil {
		return false
	}
	m, err := s.db.EngMeta(eng)
	if err != nil {
		s.Log().Error("whether an engagement is archived is not read", "eng", shownEng(eng), "err", err)
	}
	return err == nil && m.Archived
}

// EngMeta returns eng's archive state.
func (s *Store) EngMeta(eng string) (db.EngMeta, error) {
	if s.db == nil {
		return db.EngMeta{}, nil
	}
	return s.db.EngMeta(eng)
}

// cmpErr returns err when set, else fallback.
func cmpErr(err, fallback error) error {
	if err != nil {
		return err
	}
	return fallback
}

// archivedIn refuses, inside a write transaction, a change to an archived
// engagement, so the write can't slip in next to an archive.
func archivedIn(tx *db.Tx, eng string) error {
	if a, err := tx.Archived(eng); err != nil || a {
		return cmpErr(err, ErrArchived)
	}
	return nil
}

// openIn is archivedIn for a write about one finding: it also refuses one
// that was moved away, or is being moved, so the write can't slip in next to
// the move and stay behind.
func openIn(tx *db.Tx, eng, fid string) error {
	if err := archivedIn(tx, eng); err != nil {
		return err
	}
	if moved, err := tx.Moved(eng, fid); err != nil || moved {
		return cmpErr(err, movedAway())
	}
	return nil
}

// movedAway names no engagement: not everybody who reads it may know it.
func movedAway() error {
	return &workflow.Denied{Reason: "the finding was moved; reload the page", Err: ErrConflict}
}

// notMoving refuses a commit to a finding whose move is not finished: the end
// of the move deletes this copy, and the change with it.
func (s *Store) notMoving(eng, fid string) error {
	if s.db == nil {
		return nil
	}
	if moving, err := s.db.Moving(eng, fid); err != nil || moving {
		return cmpErr(err, movedAway())
	}
	return nil
}

// noOpenMove refuses to close an engagement that a move is not finished with:
// its end writes there. sees is asked for the engagement whose number the
// refusal names, ends for both: who does not lead them cannot press Move again.
func (s *Store) noOpenMove(eng string, sees, ends func(eng string) bool) error {
	open, err := s.db.OpenMoves()
	if err != nil {
		return err
	}
	for _, m := range open {
		if m.FromEng == eng || m.ToEng == eng {
			if !sees(m.FromEng) {
				return &workflow.Denied{Reason: "the move of a finding into this engagement is not finished; ask a director"}
			}
			if !ends(m.FromEng) || !ends(m.ToEng) {
				return NotTheirs(m.FromFid)
			}
			return &workflow.Denied{Reason: "the move of " + m.FromFid + " is not finished; press Move again first"}
		}
	}
	return nil
}

// writable refuses changes to an archived engagement. Git writes call it
// under the engagement lock (Archive takes it too); database writes check
// inside their transaction (archivedIn).
func (s *Store) writable(eng string) error {
	if s.db == nil {
		return nil
	}
	m, err := s.db.EngMeta(eng)
	if err != nil {
		return err
	}
	if m.Archived {
		return ErrArchived
	}
	return nil
}

// Archive makes eng read only (canManageTeam) and commits its workflow
// state (StateFile). When that fails, the engagement stays open. One that is
// archived already keeps its row: its file has the same name and time.
func (s *Store) Archive(eng string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !s.canManageTeam(u, eng) {
		return &workflow.Denied{Reason: "only a director, a lead or an admin can archive an engagement"}
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	was, err := s.archive(eng, u)
	if err != nil {
		return err
	}
	if !was {
		s.Emit(Event{Kind: EventEngArchived, Actor: u.Username, Token: u.Token, Eng: eng, Action: "archive"})
	}
	return nil
}

// archive is Archive under the engagement's lock; was: it was archived
// before. The row comes first: workflow steps, dismissals and chat take no
// lock and look at the row only, so one made after the state was read would
// stand and be missing in the file for good. A row that is taken back leaves
// two lines in the audit log: for that moment the engagement was closed.
func (s *Store) archive(eng string, u config.User) (was bool, err error) {
	// a git write in progress finishes first; later ones see the archive
	// (they check it under this lock)
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.notDeleted(eng); err != nil {
		return false, err
	}
	line := db.Line{Actor: u.Username, Action: "eng.archive", Target: eng}
	// not Archived, which says no when the database fails
	if m, err := s.db.EngMeta(eng); err != nil {
		return false, err
	} else if m.Archived {
		return true, s.db.Audit(line.Actor, line.Action, line.Target, line.Detail)
	}
	sees := func(e string) bool { return s.CanSee(u, e) }
	ends := func(e string) bool { return workflow.AtLeast(s.In(u, e), "director") }
	if err := s.noOpenMove(eng, sees, ends); err != nil {
		return false, err
	}
	if err := s.db.Archive(eng, u.Username, line); err != nil {
		return false, err
	}
	if err := s.commitState(eng, u); err != nil {
		back := db.Line{Actor: u.Username, Action: "eng.unarchive", Target: eng, Detail: StateFileName + " not committed"}
		if uerr := s.db.Unarchive(eng, back); uerr != nil {
			s.Log().Error("the engagement is archived, but its workflow.yaml is not committed", "eng", eng, "err", uerr)
		}
		return false, err
	}
	return false, nil
}

// notDeleted refuses an engagement that was deleted while the caller waited
// for its lock, or whose folder a hand put back (ErrNotFound): EngMeta says
// archived for both, which archive and reopen would take for an open door.
func (s *Store) notDeleted(eng string) error {
	if gone, err := s.IDDeleted(eng); err != nil || gone {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}

// Unarchive reopens eng for changes (a director there) and takes the file of
// Archive away. Retest results still in the database go into the files, and
// leads whose finding was deleted are leads again.
func (s *Store) Unarchive(eng string, u config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !workflow.AtLeast(s.In(u, eng), "director") {
		return &workflow.Denied{Reason: "only a director or a lead can reopen an archived engagement"}
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	was, err := s.reopen(eng, u)
	if err != nil {
		return err
	}
	if was {
		// the start left it alone while it was archived (MoveResults); after
		// reopen, which holds the lock and makes a commit of its own
		if _, err := s.moveResults(eng); err != nil {
			s.Log().Error("the engagement is reopened, but its retest results are not written into its files", "eng", eng, "err", pathless(err))
		}
		// so did freeLeads
		if freed, err := s.freeLeadsOf(eng); err != nil {
			s.Log().Error("the engagement is reopened, but the leads of its deleted findings are not given back", "eng", eng, "err", pathless(err))
		} else if freed > 0 {
			s.notify(Change{Eng: eng, Kind: ChangeBoard})
		}
		s.Emit(Event{Kind: EventEngArchived, Actor: u.Username, Token: u.Token, Eng: eng, Action: "unarchive"})
	}
	return nil
}

// reopen is Unarchive under the engagement's lock; was: it was archived. The
// row comes first here too: an archived engagement takes no commit. A file
// that cannot be taken away is left to the next Archive and does not keep
// the engagement closed.
func (s *Store) reopen(eng string, u config.User) (was bool, err error) {
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.notDeleted(eng); err != nil {
		return false, err
	}
	line := db.Line{Actor: u.Username, Action: "eng.unarchive", Target: eng}
	if m, err := s.db.EngMeta(eng); err != nil {
		return false, err
	} else if !m.Archived {
		return false, s.db.Audit(line.Actor, line.Action, line.Target, line.Detail)
	}
	if err := s.db.Unarchive(eng, line); err != nil {
		return false, err
	}
	if err := s.dropState(eng, u); err != nil {
		s.Log().Error("the engagement is reopened, but its workflow.yaml is not removed", "eng", eng, "err", err)
	}
	return true, nil
}
