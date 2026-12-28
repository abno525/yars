package store

import (
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// teamManager refuses, inside its transaction, a change of eng's team by who
// may not make it (canManageTeam as the transaction finds it). u is actor as it
// is now.
func (s *Store) teamManager(tx *db.Tx, actor config.User, eng string) (u config.User, err error) {
	if u, err = s.inTx(tx, actor, eng); err != nil {
		return u, err
	}
	if !workflow.AtLeast(u, "director") {
		if !u.IsAdmin {
			return u, errTeam
		}
		if ok, err := seesIn(tx, u, eng); err != nil || !ok {
			return u, cmpErr(err, errTeam)
		}
	}
	return u, archivedIn(tx, eng)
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
	return s.addMembers(eng, users, actor, func(tx *db.Tx) error {
		_, err := s.teamManager(tx, actor, eng)
		return err
	})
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
		actor, err := s.teamManager(tx, actor, eng)
		if err != nil {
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
