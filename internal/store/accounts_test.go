package store

import (
	"slices"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// Only an admin changes the accounts of others: a director is refused, and
// nothing changes and nothing is in the audit log.
func TestAccountsAdminOnly(t *testing.T) {
	s, _ := withEngagement(t)
	was, err := s.db.Users()
	if err != nil {
		t.Fatal(err)
	}
	log, err := s.db.AuditLog(100)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func() error{
		"add":        func() error { return s.AddAccount(config.User{Username: "new", Role: "pentester"}, uDora) },
		"role":       func() error { return s.SetAccountRole("bob", "director", uDora) },
		"admin":      func() error { return s.SetAccountAdmin("bob", true, uDora) },
		"disable":    func() error { return s.SetAccountDisabled("bob", true, uDora) },
		"password":   func() error { return s.ResetAccountPassword("bob", "hash", uDora) },
		"two-factor": func() error { return s.ResetAccountTwoFactor("bob", uDora) },
		"unlock":     func() error { return s.UnlockAccount("bob", uDora) },
	} {
		if err := change(); !denied(err) {
			t.Errorf("%s by a director: %v", name, err)
		}
	}
	if now, err := s.db.Users(); err != nil || !slices.Equal(now, was) {
		t.Errorf("accounts %+v, were %+v (%v)", now, was, err)
	}
	if now, err := s.db.AuditLog(100); err != nil || len(now) != len(log) {
		t.Errorf("audit log: %d lines, were %d (%v)", len(now), len(log), err)
	}
}
