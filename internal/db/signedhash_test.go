package db

import "testing"

// What a reviewer last signed off is kept beside the sign-off and survives
// its emptying: the state is written whole, and the kept digest is one of
// its fields. A database from before the column reads it as "never", and the
// step can run again on a database that has the column.
func TestSignedHashKept(t *testing.T) {
	d, _ := open(t)
	put := func(rs ...Reviewer) {
		t.Helper()
		if err := d.Tx(func(tx *Tx) error {
			return tx.PutState("acme", "F-001", State{Status: "verification", Reviewers: rs})
		}); err != nil {
			t.Fatal(err)
		}
	}
	get := func() []Reviewer {
		t.Helper()
		st, err := d.State("acme", "F-001")
		if err != nil {
			t.Fatal(err)
		}
		return st.Reviewers
	}
	put(Reviewer{Name: "bob", ClearedHash: "aa", SignedHash: "aa"}, Reviewer{Name: "carol"})
	if rs := get(); len(rs) != 2 || rs[0] != (Reviewer{Name: "bob", ClearedHash: "aa", SignedHash: "aa"}) || rs[1] != (Reviewer{Name: "carol"}) {
		t.Fatalf("read back: %+v", rs)
	}
	// the sign-off is emptied (a return): the kept digest stays
	put(Reviewer{Name: "bob", SignedHash: "aa"}, Reviewer{Name: "carol"})
	if rs := get(); rs[0].ClearedHash != "" || rs[0].SignedHash != "aa" {
		t.Fatalf("after the sign-off was emptied: %+v", rs)
	}
	// a rename that changed nothing a reviewer read moves both
	put(Reviewer{Name: "bob", ClearedHash: "aa", SignedHash: "aa"}, Reviewer{Name: "carol", SignedHash: "old"})
	if err := d.Tx(func(tx *Tx) error { return tx.MoveHash("acme", "F-001", "aa", "bb") }); err != nil {
		t.Fatal(err)
	}
	if rs := get(); rs[0] != (Reviewer{Name: "bob", ClearedHash: "bb", SignedHash: "bb"}) || rs[1].SignedHash != "old" {
		t.Fatalf("after the rename: %+v", rs)
	}
	// as the schema before had the table
	if _, err := d.Exec("ALTER TABLE reviewers DROP COLUMN signed_hash"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		rerun(t, d, "032-reviewer-signed-hash")
		if rs := get(); len(rs) != 2 || rs[0] != (Reviewer{Name: "bob", ClearedHash: "bb"}) {
			t.Fatalf("after the upgrade: %+v", rs)
		}
	}
}
