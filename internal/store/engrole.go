package store

import (
	"fmt"
	"slices"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// A member of a team can have a role in that engagement, stored as one of
// these words; "" is the account's own. It only adds: who has a stronger one
// already keeps it.
const (
	MemberReviewer = "reviewer"
	MemberLead     = "lead"
)

// EngRole is what a stored role gives in its engagement, as
// config.User.EngRole: a lead has a director's rights there. A word this
// version does not know gives nothing.
func EngRole(stored string) string {
	switch stored {
	case MemberReviewer:
		return "reviewer"
	case MemberLead:
		return "director"
	}
	return ""
}

// In is u with the role it has on eng's team. Every write that asks for a role
// asks it of In(u, eng). A role u brought along from another engagement is
// forgotten, and a read that fails gives none.
func (s *Store) In(u config.User, eng string) config.User {
	u.EngRole = ""
	if s.db == nil || s.Flow().Simple || eng == "" {
		return u
	}
	role, err := s.db.MemberRole(eng, u.Username)
	if err != nil {
		s.Log().Error("a role on a team is not read; the account's counts", "eng", eng, "user", u.Username, "err", err)
		return u
	}
	u.EngRole = EngRole(role)
	return u
}

// InEach is In for a list over many engagements: it reads u's roles once.
func (s *Store) InEach(u config.User) (func(eng string) config.User, error) {
	u.EngRole = ""
	if s.db == nil || s.Flow().Simple {
		return func(string) config.User { return u }, nil
	}
	roles, err := s.db.MemberRoles(u.Username)
	if err != nil {
		return nil, err
	}
	return func(eng string) config.User {
		in := u
		in.EngRole = EngRole(roles[eng])
		return in
	}, nil
}

// Led are the leads of each engagement that has any, as In gives them there.
// Only enabled accounts of people: what waits for a lead who cannot sign in
// waits for every director.
func (s *Store) Led() (map[string][]config.User, error) {
	if s.db == nil || s.Flow().Simple {
		return nil, nil
	}
	led, err := s.db.MembersWithRole(MemberLead)
	if err != nil {
		return nil, err
	}
	for eng, leads := range led {
		leads = slices.DeleteFunc(leads, func(u config.User) bool { return u.MCP })
		if len(leads) == 0 {
			delete(led, eng)
			continue
		}
		for i := range leads {
			leads[i].EngRole = EngRole(MemberLead)
		}
		led[eng] = leads
	}
	return led, nil
}

// rights is where an account and its role on a team are read: the database, or
// a write transaction.
type rights interface {
	User(name string) (config.User, bool, error)
	WasUser(name string) (bool, error)
	MemberRole(eng, user string) (string, error)
}

// ErrAccount refuses a change by an account that is disabled or deleted.
var ErrAccount = &workflow.Denied{Reason: "the account is disabled or deleted"}

// nowIn is u as an account of eng now: with the role and the admin flag the
// account has, and the role on eng's team. A write that waited, for a lock or
// for a check, asks it again, since u is as the request found it. An account
// that is disabled or deleted writes nothing (ErrAccount). A name that never was
// an account is a command's on the server, and stays as it is.
func (s *Store) nowIn(r rights, u config.User, eng string) (config.User, error) {
	u.EngRole = ""
	now, ok, err := r.User(u.Username)
	if err != nil {
		return u, err
	}
	if !ok {
		now = u
		if now.Disabled, err = r.WasUser(u.Username); err != nil {
			return u, err
		}
	}
	if now.Disabled {
		return u, ErrAccount
	}
	u.Role, u.IsAdmin = now.Role, now.IsAdmin
	if s.Flow().Simple || eng == "" {
		return u, nil
	}
	role, err := r.MemberRole(eng, u.Username)
	u.EngRole = EngRole(role)
	return u, err
}

// inTx is nowIn inside a write transaction.
func (s *Store) inTx(tx *db.Tx, u config.User, eng string) (config.User, error) {
	return s.nowIn(tx, u, eng)
}

// inNow is nowIn for a write that has the lock it waited for. Without a database
// (a local clone) there is nothing to ask.
func (s *Store) inNow(u config.User, eng string) (config.User, error) {
	if s.db == nil {
		u.EngRole = ""
		return u, nil
	}
	return s.nowIn(s.db, u, eng)
}

// teamTx is inTx for a write that only the team makes: who does not see eng is
// told that there is no such engagement (ErrNotFound).
func (s *Store) teamTx(tx *db.Tx, u config.User, eng string) (config.User, error) {
	u, err := s.inTx(tx, u, eng)
	if err != nil {
		return u, err
	}
	if sees, err := seesIn(tx, u, eng); err != nil || !sees {
		return u, cmpErr(err, ErrNotFound)
	}
	return u, nil
}

// teamNow is teamTx for a write that has the lock it waited for.
func (s *Store) teamNow(u config.User, eng string) (config.User, error) {
	u, err := s.inNow(u, eng)
	if err != nil {
		return u, err
	}
	return u, s.onTeam(u, eng)
}

// actorNow is teamNow of who; ok is false for a git author, whose rights nobody
// asks for.
func (s *Store) actorNow(who Actor, eng string) (u config.User, ok bool, err error) {
	if u, ok = who.(config.User); !ok {
		return u, false, nil
	}
	u, err = s.teamNow(u, eng)
	return u, true, err
}

// leadsNow refuses u with refusal unless a director's rights in eng are theirs
// now: the question before the lock, asked again under it.
func (s *Store) leadsNow(u config.User, eng string, refusal *workflow.Denied) error {
	u, err := s.inNow(u, eng)
	if err != nil {
		return err
	}
	if !workflow.AtLeast(u, "director") {
		return refusal
	}
	return nil
}

var errLead = &workflow.Denied{Reason: "only a director or an admin can make, change or remove a lead"}

// SetMemberRole gives user a role on eng's team as actor: MemberReviewer,
// MemberLead or "", the account's own. Directors, and admins where they see
// the engagement, set every role; a lead makes and unmakes reviewers, and touches no lead, themselves included.
// Not on an archived engagement (ErrArchived). What was signed off or approved
// with a role stays when it is taken away.
func (s *Store) SetMemberRole(eng, user, role string, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if s.Flow().Simple {
		return &workflow.Denied{Reason: "the simple workflow has no roles"}
	}
	if role != "" && role != MemberReviewer && role != MemberLead {
		return fmt.Errorf("%w: a role on a team is reviewer or lead", ErrInvalidValue)
	}
	if !s.canManageTeam(actor, eng) {
		return errTeam
	}
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	return s.db.TxFor(eng, func(tx *db.Tx) error {
		actor, err := s.teamManager(tx, actor, eng)
		if err != nil {
			return err
		}
		was, err := tx.MemberRole(eng, user)
		if err != nil {
			return err
		}
		if (role == MemberLead || was == MemberLead) && !MayCreate(actor) {
			return errLead
		}
		on, err := tx.SetMemberRole(eng, user, role)
		if err != nil || !on {
			return cmpErr(err, ErrNotFound)
		}
		if was == role {
			return nil
		}
		word := role
		if word == "" {
			word = "as account"
		}
		return tx.Audit(actor.Username, "eng.member.role", eng, user+": "+word)
	})
}
