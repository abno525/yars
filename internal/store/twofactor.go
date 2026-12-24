package store

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// Who has to have two-factor login (TwoFactorRule).
const (
	FactorOff    = "off"
	FactorAdmins = "admins" // admins, directors and leads; in the simple workflow admins
	FactorAll    = "all"
)

// ErrOwnFactorFirst refuses an admin who requires two-factor login without
// having it.
var ErrOwnFactorFirst = errors.New("set up your own two-factor login first")

// TwoFactorRule is who has to have two-factor login. Without the setting, and
// so after an upgrade, nobody. A word this version does not know is all.
func (s *Store) TwoFactorRule() (string, error) {
	if s.db == nil {
		return FactorOff, nil
	}
	v, err := s.db.Setting(db.RequireTwoFactorKey)
	switch {
	case err != nil:
		return "", err
	case v == "":
		return FactorOff, nil
	case v == FactorOff, v == FactorAdmins:
		return v, nil
	}
	return FactorAll, nil
}

// SetTwoFactorRule changes it as actor (admins only), audited when it
// changes. Who requires it has it on themselves: the account that switches it
// on is never the one it shuts out.
func (s *Store) SetTwoFactorRule(v string, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !actor.IsAdmin {
		return &workflow.Denied{Reason: "only an admin can require two-factor login"}
	}
	if v != FactorOff && v != FactorAdmins && v != FactorAll {
		return fmt.Errorf("%w: two-factor login is required of off, admins or all", ErrInvalidValue)
	}
	was, err := s.TwoFactorRule()
	if err != nil || was == v {
		return err
	}
	if v != FactorOff {
		now, ok, err := s.db.User(actor.Username) // as it is now, not as the request began
		if err != nil {
			return err
		}
		if !ok || !now.TwoFactor {
			return ErrOwnFactorFirst
		}
	}
	stored := v
	if v == FactorOff {
		stored = ""
	}
	if err := s.db.SetSetting(db.RequireTwoFactorKey, stored); err != nil {
		return err
	}
	return s.db.Audit(actor.Username, "setting.2fa", "", v)
}

// RequiresTwoFactor reports whether u has to have two-factor login. In the
// simple workflow everyone is a director, so admins means the admin flag. In
// the standard one it also means who leads an engagement: a lead has a
// director's rights there.
func (s *Store) RequiresTwoFactor(u config.User) (bool, error) {
	v, err := s.TwoFactorRule()
	switch {
	case err != nil:
		return false, err
	case v == FactorAll:
		return true, nil
	case v == FactorAdmins:
		// the account's roles, not what it sees: an admin has the admin pages
		// whatever engagements are theirs
		if s.Flow().Simple || u.IsAdmin || u.Role == "director" {
			return u.IsAdmin || !s.Flow().Simple, nil
		}
		roles, err := s.db.MemberRoles(u.Username)
		return slices.Contains(slices.Collect(maps.Values(roles)), MemberLead), err
	}
	return false, nil
}

// NeedsTwoFactor reports whether u has to set two-factor login up before
// anything else.
func (s *Store) NeedsTwoFactor(u config.User) (bool, error) {
	if u.TwoFactor {
		return false, nil
	}
	return s.RequiresTwoFactor(u)
}
