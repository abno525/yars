package store

import (
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// The changes of an account. Each is stored together with its line in the
// audit log or not at all (db.Line). The commands make the same writes as
// "cli": whoever runs them has the data folder and no account.

// mayAccounts asks whether actor may change the accounts of others.
func (s *Store) mayAccounts(actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !actor.IsAdmin {
		return &workflow.Denied{Reason: "only an admin can change accounts"}
	}
	return nil
}

// AddAccount adds u. The audit log names its role, the admin flag and an MCP
// account; the simple workflow has no roles to name.
func (s *Store) AddAccount(u, actor config.User) error {
	if err := s.mayAccounts(actor); err != nil {
		return err
	}
	var detail []string
	if !s.Flow().Simple {
		detail = append(detail, u.Role)
	}
	if u.IsAdmin {
		detail = append(detail, "admin")
	}
	if u.MCP {
		detail = append(detail, "MCP account")
	}
	return s.db.AddUser(u, db.Line{Actor: actor.Username, Action: "user.add", Target: u.Username, Detail: strings.Join(detail, ", ")})
}

// SetAccountRole gives the account name a role.
func (s *Store) SetAccountRole(name, role string, actor config.User) error {
	if err := s.mayAccounts(actor); err != nil {
		return err
	}
	return s.db.SetRole(name, role, db.Line{Actor: actor.Username, Action: "user.role", Target: name, Detail: role})
}

// SetAccountAdmin turns the admin flag of name on or off; the last admin keeps
// it (db.ErrLastAdmin).
func (s *Store) SetAccountAdmin(name string, on bool, actor config.User) error {
	if err := s.mayAccounts(actor); err != nil {
		return err
	}
	detail := "off"
	if on {
		detail = "on"
	}
	return s.db.SetAdmin(name, on, db.Line{Actor: actor.Username, Action: "user.admin", Target: name, Detail: detail})
}

// SetAccountDisabled disables name or enables it again; the last admin is not
// disabled (db.ErrLastAdmin).
func (s *Store) SetAccountDisabled(name string, on bool, actor config.User) error {
	if err := s.mayAccounts(actor); err != nil {
		return err
	}
	action := "user.enable"
	if on {
		action = "user.disable"
	}
	return s.db.SetDisabled(name, on, db.Line{Actor: actor.Username, Action: action, Target: name})
}

// ResetAccountPassword gives name a temporary password (its hash).
func (s *Store) ResetAccountPassword(name, hash string, actor config.User) error {
	if err := s.mayAccounts(actor); err != nil {
		return err
	}
	return s.db.ResetPassword(name, hash, db.Line{Actor: actor.Username, Action: "user.password", Target: name, Detail: "reset"})
}

// ResetAccountTwoFactor turns the second factor of name off and ends its
// sessions, whatever password it has.
func (s *Store) ResetAccountTwoFactor(name string, actor config.User) error {
	if err := s.mayAccounts(actor); err != nil {
		return err
	}
	_, err := s.db.DropTwoFactor(name, "", db.Line{Actor: actor.Username, Action: "user.2fa", Target: name, Detail: "reset"})
	return err
}

// UnlockAccount ends the login lockout of name.
func (s *Store) UnlockAccount(name string, actor config.User) error {
	if err := s.mayAccounts(actor); err != nil {
		return err
	}
	return s.db.ClearLockout(name, db.Line{Actor: actor.Username, Action: "login.unlock", Target: name})
}

// SetOwnEmail changes the email of actor; one another account commits as is
// refused (db.ErrEmailTaken).
func (s *Store) SetOwnEmail(email string, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	return s.db.SetEmail(actor.Username, email, db.Line{Actor: actor.Username, Action: "user.email", Target: actor.Username, Detail: email})
}

// SetOwnPassword stores the password actor chose (its hash) and ends every
// session of the account. The caller has checked the old one; actor is the
// account as it was before that, and one that got another password since keeps
// it (db.ErrAccountChanged).
func (s *Store) SetOwnPassword(hash string, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	detail := ""
	if actor.MustChange {
		detail = "first login"
	}
	return s.db.ChangePassword(actor, hash, db.Line{Actor: actor.Username, Action: "user.password", Target: actor.Username, Detail: detail})
}
