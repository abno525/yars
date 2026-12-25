package store

import (
	"slices"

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

// notDeleted refuses an engagement that was deleted while the caller waited
// for its lock, or whose folder a hand put back (ErrNotFound): EngMeta says
// archived for both, which archive and reopen would take for an open door.
func (s *Store) notDeleted(eng string) error {
	if gone, err := s.IDDeleted(eng); err != nil || gone {
		return cmpErr(err, ErrNotFound)
	}
	return nil
}
