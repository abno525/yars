package store

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/seal"
	"github.com/abno525/yars/internal/workflow"
)

// backupKeys makes n keys.
func backupKeys(t *testing.T, n int) (ids []seal.Identity, public []string) {
	t.Helper()
	for range n {
		k, err := seal.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		ids, public = append(ids, k), append(public, k.Recipient().String())
	}
	return ids, public
}

// keyAudit is every audit row of the backup keys, newest first.
func keyAudit(t *testing.T, s *Store) []db.AuditEntry {
	t.Helper()
	l, _, err := s.DB().AuditQuery(db.AuditFilter{Action: "setting.backup_keys", Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestSetBackupKeys(t *testing.T) {
	s, _ := newStore(t)
	if got, err := s.BackupKeys(); len(got) != 0 || err != nil {
		t.Fatalf("unset: %d keys, %v", len(got), err)
	}
	ids, k := backupKeys(t, 3)
	short := func(i int) string { return ids[i].Recipient().Short() }
	rows := 0
	for _, c := range []struct {
		name    string
		in      []string
		want    []string
		detail  string
		changed bool
	}{
		{"none", []string{"", " ", ""}, nil, "", false},
		{"one, in the last field", []string{"", "", " " + k[0] + "\r\n"}, k[:1], short(0), true},
		{"the same", []string{k[0]}, k[:1], "", false},
		{"three", k, k, short(0) + " · " + short(1) + " · " + short(2), true},
		{"another order", []string{k[2], k[1], k[0]}, []string{k[2], k[1], k[0]}, short(2) + " · " + short(1) + " · " + short(0), true},
		{"a blank between", []string{k[2], "", k[0]}, []string{k[2], k[0]}, short(2) + " · " + short(0), true},
		{"taken out", []string{"", "", ""}, nil, "none", true},
	} {
		if err := s.SetBackupKeys(c.in, uAdmin); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got, err := s.BackupKeys(); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %d keys, want %d (%v)", c.name, len(got), len(c.want), err)
		}
		if c.changed {
			rows++
		}
		l := keyAudit(t, s)
		if len(l) != rows {
			t.Fatalf("%s: %d audit rows, want %d", c.name, len(l), rows)
		}
		if c.changed && (l[0].Actor != "ann" || l[0].Target != "" || l[0].Detail != c.detail) {
			t.Errorf("%s: audit %+v, want %s", c.name, l[0], c.detail)
		}
	}
	if err := New(s.repo, config.Default(), nil).SetBackupKeys(k, uAdmin); !errors.Is(err, ErrNoDB) {
		t.Errorf("without a database: %v", err)
	}
}

// A row that does not read is given as it is, and a save repairs it.
func TestBackupKeysBrokenRow(t *testing.T) {
	s, _ := newStore(t)
	_, k := backupKeys(t, 1)
	for _, c := range []struct {
		row  string
		want []string
	}{
		{k[0] + "\nnonsense", []string{k[0], "nonsense"}},
		{"\n", []string{"", ""}},
	} {
		if err := s.DB().SetSetting(db.BackupKeysKey, c.row); err != nil {
			t.Fatal(err)
		}
		if got, err := s.BackupKeys(); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%.80q read as %.80q (%v)", c.row, got, err)
		}
		if err := s.SetBackupKeys(nil, uAdmin); err != nil {
			t.Fatal(err)
		}
		if v, err := s.DB().Setting(db.BackupKeysKey); v != "" || err != nil {
			t.Errorf("after the repair: %.80q %v", v, err)
		}
	}
	if n := len(keyAudit(t, s)); n != 2 {
		t.Errorf("%d audit rows for two repairs", n)
	}
}

// One key that cannot be used and nothing is stored. A secret key given by
// mistake is in no error and nowhere in the database.
func TestSetBackupKeysRefused(t *testing.T) {
	s, _ := newStore(t)
	ids, k := backupKeys(t, 4)
	if err := s.SetBackupKeys(k[:1], uAdmin); err != nil {
		t.Fatal(err)
	}
	const old = "age1lvyvwawkr0mcnnnncaghunadrqkmuf9e6507x9y920xxpp866cnql7dp2z"
	secret := ids[1].Secret()
	for name, c := range map[string]struct {
		in   []string
		slot int
		want string
	}{
		"a word":                    {[]string{k[1], "marker-of-the-input"}, 2, "Recipient 2: not an age public key"},
		"after a blank field":       {[]string{"", "", "marker-of-the-input"}, 3, "Recipient 3: not an age public key"},
		"the first one is named":    {[]string{"x", "y", "z"}, 1, "Recipient 1: not an age public key"},
		"the older kind":            {[]string{old}, 1, "Recipient 1: an age key of the older kind, not post-quantum"},
		"a secret key":              {[]string{k[1], secret}, 2, "Recipient 2: a secret key"},
		"a secret key, lower case":  {[]string{strings.ToLower(secret)}, 1, "Recipient 1: a secret key"},
		"twice":                     {[]string{k[1], "", " " + k[1]}, 3, "Recipient 3: the same as recipient 1"},
		"twice, after a blank":      {[]string{"", k[1], k[1]}, 3, "Recipient 3: the same as recipient 2"},
		"four":                      {k, 4, "Recipient 4: more than 3 keys"},
		"two keys in one, new line": {[]string{k[1] + "\n" + k[2]}, 1, "Recipient 1: not an age public key"},
	} {
		err := s.SetBackupKeys(c.in, uAdmin)
		var bad *BackupKeyError
		if !errors.As(err, &bad) || bad.Slot != c.slot || err.Error() != c.want {
			t.Errorf("%s: %.200v", name, err)
		}
	}
	if got, err := s.BackupKeys(); err != nil || !slices.Equal(got, k[:1]) {
		t.Errorf("the stored key is another one (%v)", err)
	}
	if n := len(keyAudit(t, s)); n != 1 {
		t.Errorf("%d audit rows, want the first save's", n)
	}
	for _, q := range []string{"SELECT count(*) FROM audit WHERE upper(actor || action || target || detail) LIKE '%SECRET-KEY%'", "SELECT count(*) FROM server_settings WHERE upper(value) LIKE '%SECRET-KEY%'"} {
		var n int
		if err := s.DB().QueryRow(q).Scan(&n); err != nil || n != 0 {
			t.Errorf("%d rows hold the secret key (%v)", n, err)
		}
	}
}

// Only the admin flag counts, not the role: in the simple workflow everyone
// is a director.
func TestSetBackupKeysAdminOnly(t *testing.T) {
	s, _ := newStore(t)
	_, k := backupKeys(t, 1)
	for _, u := range []config.User{uAlice, uBob, uDora} {
		var denied *workflow.Denied
		if err := s.SetBackupKeys(k, u); !errors.As(err, &denied) {
			t.Errorf("%s: %v", u.Role, err)
		}
		// refused before the keys are looked at
		if err := s.SetBackupKeys([]string{"x"}, u); !errors.As(err, &denied) {
			t.Errorf("%s, a bad key: %v", u.Role, err)
		}
	}
	if got, err := s.BackupKeys(); len(got) != 0 || err != nil || len(keyAudit(t, s)) != 0 {
		t.Errorf("stored: %d keys, %v", len(got), err)
	}
}
