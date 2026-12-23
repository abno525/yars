package db

import (
	"errors"
	"slices"
	"testing"
)

func setContacts(t *testing.T, d *DB, eng string, rows ...Contact) {
	t.Helper()
	if err := d.TxFor(eng, func(tx *Tx) error { return tx.SetContacts(eng, rows) }); err != nil {
		t.Fatal(err)
	}
}

func wantContacts(t *testing.T, d *DB, eng string, want ...Contact) {
	t.Helper()
	if got, err := d.Contacts(eng); err != nil || !slices.Equal(got, want) {
		t.Fatalf("%s has %+v %v, want %+v", eng, got, err, want)
	}
	if err := d.Tx(func(tx *Tx) error {
		if got, err := tx.Contacts(eng); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s has %+v %v in a transaction, want %+v", eng, got, err, want)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// An engagement's contacts keep their order, a list replaces the one before,
// and each engagement has its own.
func TestContacts(t *testing.T) {
	d, _ := open(t)
	wantContacts(t, d, "acme")
	zoe := Contact{Name: "Zoe", Role: "CISO", Email: "zoe@client.example", Phone: "+1 555 0100", Hours: "9 to 17"}
	adam, mia := Contact{Name: "Adam"}, Contact{Name: "Mia", Hours: "always"}
	setContacts(t, d, "acme", zoe, adam, mia, adam)
	setContacts(t, d, "other", mia)
	wantContacts(t, d, "acme", zoe, adam, mia, adam)
	setContacts(t, d, "acme", mia, zoe)
	wantContacts(t, d, "acme", mia, zoe)
	setContacts(t, d, "acme")
	wantContacts(t, d, "acme")
	wantContacts(t, d, "other", mia)

	for range 2 {
		rerun(t, d, "046-engagement-contacts")
	}
	wantContacts(t, d, "other", mia)
}

// An engagement or a retest made again under an old name never has the
// contacts of the one before.
func TestPurgeDropsContacts(t *testing.T) {
	d, _ := open(t)
	for _, eng := range []string{"acme", "other"} {
		setContacts(t, d, eng, Contact{Name: "Zoe"})
	}
	if err := d.Tx(func(tx *Tx) error { return tx.Purge("acme") }); err != nil {
		t.Fatal(err)
	}
	wantContacts(t, d, "acme")
	wantContacts(t, d, "other", Contact{Name: "Zoe"})
}

// An audit line written in a transaction is there when the transaction is.
func TestTxAudit(t *testing.T) {
	d, _ := open(t)
	boom := errors.New("boom")
	write := func(fail error) error {
		return d.Tx(func(tx *Tx) error {
			if err := tx.Audit("alice", "eng.contacts", "acme", "contacts 0 → 1"); err != nil {
				return err
			}
			return fail
		})
	}
	if err := write(boom); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if l, err := d.AuditLog(9); err != nil || len(l) != 0 {
		t.Fatalf("a transaction that failed left %+v %v", l, err)
	}
	if err := write(nil); err != nil {
		t.Fatal(err)
	}
	l, err := d.AuditLog(9)
	if err != nil || len(l) != 1 || l[0].TS == "" {
		t.Fatalf("%+v %v", l, err)
	}
	if l[0].ID, l[0].TS = 0, ""; l[0] != (AuditEntry{Actor: "alice", Action: "eng.contacts", Target: "acme", Detail: "contacts 0 → 1"}) {
		t.Fatalf("%+v", l[0])
	}
}
