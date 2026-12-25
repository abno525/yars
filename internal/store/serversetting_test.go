package store

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// A server setting and its line in the audit log are stored together or not
// at all: a change nobody finds in the log would stand otherwise, and the page
// says that it failed.
func TestServerSettingAuditFails(t *testing.T) {
	s, _ := withEngagement(t)
	for _, c := range []struct {
		key, was string
		change   func() error
	}{
		{db.AdminsSeeAllKey, "off", func() error { return s.SetAdminsSeeAll(true, uAdmin) }},
		{db.HideEngagementsKey, "on", func() error { return s.SetHidesEngagements(false, uAdmin) }},
		{db.RequireTwoFactorKey, FactorAdmins, func() error { return s.SetTwoFactorRule(FactorOff, uAdmin) }},
		{db.BackupKeysKey, "a key", func() error { return s.SetBackupKeys(nil, uAdmin) }},
		{RequireCheckKey, "off", func() error { return s.SetRequireCheck(true, uAdmin) }},
	} {
		if err := s.db.SetSetting(c.key, c.was); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
			t.Fatal(err)
		}
		if err := c.change(); err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Errorf("%s: %v", c.key, err)
		}
		if got, err := s.db.Setting(c.key); err != nil || got != c.was {
			t.Errorf("%s is %q without its line, was %q (%v)", c.key, got, c.was, err)
		}
		if _, err := s.db.Exec("DROP TRIGGER boom"); err != nil {
			t.Fatal(err)
		}
	}
}

// Only an admin switches Require Check, and only a change is a line in the
// audit log.
func TestSetRequireCheck(t *testing.T) {
	s, _ := withEngagement(t)
	if err := s.SetRequireCheck(false, uDora); !denied(err) || !s.RequireCheck() {
		t.Fatalf("a director: %v, on %v", err, s.RequireCheck())
	}
	for _, on := range []bool{true, false, false, true} { // on is the default
		if err := s.SetRequireCheck(on, uAdmin); err != nil || s.RequireCheck() != on {
			t.Fatalf("%v: %v, on %v", on, err, s.RequireCheck())
		}
	}
	rows, err := s.db.AuditLog(10)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, r := range rows {
		if r.Action == "setting.require_check" {
			said = append(said, r.Actor+" "+r.Detail)
		}
	}
	if got, want := strings.Join(said, ", "), uAdmin.Username+" on, "+uAdmin.Username+" off"; got != want {
		t.Errorf("audit: %s, want %s", got, want)
	}
}
