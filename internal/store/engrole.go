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

// inTx is In inside a write transaction: a role that was taken away since the
// write began does not carry it through.
func (s *Store) inTx(tx *db.Tx, u config.User, eng string) (config.User, error) {
	u.EngRole = ""
	if s.Flow().Simple {
		return u, nil
	}
	role, err := tx.MemberRole(eng, u.Username)
	u.EngRole = EngRole(role)
	return u, err
}

// teamTx is inTx for a write that only the team makes: who does not see eng is
// told that there is no such engagement (ErrNotFound).
func (s *Store) teamTx(tx *db.Tx, u config.User, eng string) (config.User, error) {
	if sees, err := seesIn(tx, u, eng); err != nil || !sees {
		return u, cmpErr(err, ErrNotFound)
	}
	return s.inTx(tx, u, eng)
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
		if err := s.teamManager(tx, actor, eng); err != nil {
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

// actorIn is who as an account in eng; false for a git author, whose rights
// nobody asks for.
func (s *Store) actorIn(who Actor, eng string) (config.User, bool) {
	u, ok := who.(config.User)
	if !ok {
		return config.User{}, false
	}
	return s.In(u, eng), true
}
