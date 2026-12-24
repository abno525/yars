package store

import (
	"slices"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// seesAll reports whether u sees every engagement regardless of teams:
// directors, and admins unless the setting is off. It asks the account's role
// and never EngRole: a lead has a director's rights in one engagement and must
// not open the others by them. A setting that is not read counts as off.
func seesAll(u config.User, setting func(key string) (string, error)) (bool, error) {
	if u.Role == "director" || !u.IsAdmin {
		return u.Role == "director", nil
	}
	v, err := setting(db.AdminsSeeAllKey)
	return err == nil && (v == "" || v == "on"), err
}

// SeesAllIn is seesAll with the setting of d. Without a database (a local
// clone) an admin sees all.
func SeesAllIn(d *db.DB, u config.User) (bool, error) {
	if d == nil {
		return u.IsAdmin || u.Role == "director", nil
	}
	return seesAll(u, d.Setting)
}

// SeesAll reports whether u sees every engagement: directors, and admins
// unless the setting is off.
func (s *Store) SeesAll(u config.User) bool {
	all, err := SeesAllIn(s.db, u)
	if err != nil {
		s.Log().Error("whether admins see every engagement is not read; the admin's teams count", "user", u.Username, "err", err)
	}
	return all
}

// SeenBy is CanSee for a list over many engagements: it reads u's teams once.
func (s *Store) SeenBy(u config.User) (func(eng string) bool, error) {
	vis, err := s.Visible(u)
	if err != nil {
		return nil, err
	}
	return func(eng string) bool { return vis == nil || vis[eng] }, nil
}

// AdminsSeeAll reports whether an admin who is no director sees every
// engagement, not only those whose team they are on.
func (s *Store) AdminsSeeAll() (bool, error) {
	return SeesAllIn(s.db, config.User{IsAdmin: true})
}

// SetAdminsSeeAll switches it as actor (admins only), audited when it changes.
func (s *Store) SetAdminsSeeAll(on bool, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !actor.IsAdmin {
		return &workflow.Denied{Reason: "only an admin can change what admins see"}
	}
	was, err := s.AdminsSeeAll()
	if err != nil || was == on {
		return err
	}
	v, word := "", "on"
	if !on {
		v, word = "off", "off"
	}
	if err := s.db.SetSetting(db.AdminsSeeAllKey, v); err != nil {
		return err
	}
	return s.db.Audit(actor.Username, "setting.admin_sight", "", word)
}

// MayCreate reports whether u may create an engagement: directors and admins,
// whatever an admin sees. It asks the account's role and never EngRole.
func MayCreate(u config.User) bool { return u.IsAdmin || u.Role == "director" }

// canManageTeam reports whether u may change eng's team and archive it: a
// director, a lead of it, and an admin who sees it.
func (s *Store) canManageTeam(u config.User, eng string) bool {
	return workflow.AtLeast(s.In(u, eng), "director") || u.IsAdmin && s.CanSee(u, eng)
}

// seesIn is Sees inside a write transaction: who was taken off the team since
// the write began does not carry it through.
func seesIn(tx *db.Tx, u config.User, eng string) (bool, error) {
	if all, err := seesAll(u, tx.Setting); err != nil || all {
		return all, err
	}
	team, err := tx.Members(eng)
	return slices.Contains(team, u.Username), err
}
