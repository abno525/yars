package db

import (
	"slices"
	"testing"
)

func setTestAccounts(t *testing.T, d *DB, eng string, rows ...TestAccount) {
	t.Helper()
	if err := d.TxFor(eng, func(tx *Tx) error { return tx.SetTestAccounts(eng, rows) }); err != nil {
		t.Fatal(err)
	}
}

func wantTestAccounts(t *testing.T, d *DB, eng string, want ...TestAccount) {
	t.Helper()
	if got, err := d.TestAccounts(eng); err != nil || !slices.Equal(got, want) {
		t.Fatalf("%s has %+v %v, want %+v", eng, got, err, want)
	}
	if err := d.Tx(func(tx *Tx) error {
		if got, err := tx.TestAccounts(eng); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s has %+v %v in a transaction, want %+v", eng, got, err, want)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// An engagement's test accounts keep their order, a list replaces the one
// before, and each engagement has its own.
func TestStoredAccounts(t *testing.T) {
	d, _ := open(t)
	wantTestAccounts(t, d, "acme")
	admin := TestAccount{Account: "test-admin", Role: "administrator", Kept: "ACME / admin"}
	user, guest := TestAccount{Account: "test-user"}, TestAccount{Account: "guest", Kept: "ACME / guest"}
	setTestAccounts(t, d, "acme", user, admin, guest, user)
	setTestAccounts(t, d, "other", guest)
	wantTestAccounts(t, d, "acme", user, admin, guest, user)
	setTestAccounts(t, d, "acme", guest, admin)
	wantTestAccounts(t, d, "acme", guest, admin)
	setTestAccounts(t, d, "acme")
	wantTestAccounts(t, d, "acme")
	wantTestAccounts(t, d, "other", guest)

	for range 2 {
		rerun(t, d, "047-engagement-accounts")
	}
	wantTestAccounts(t, d, "other", guest)
}

// An engagement or a retest made again under an old name never has the test
// accounts of the one before.
func TestPurgeDropsTestAccounts(t *testing.T) {
	d, _ := open(t)
	for _, eng := range []string{"acme", "other"} {
		setTestAccounts(t, d, eng, TestAccount{Account: "test-user"})
	}
	if err := d.Tx(func(tx *Tx) error { return tx.Purge("acme") }); err != nil {
		t.Fatal(err)
	}
	wantTestAccounts(t, d, "acme")
	wantTestAccounts(t, d, "other", TestAccount{Account: "test-user"})
}
