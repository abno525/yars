package db

import (
	"slices"
	"testing"
)

// The upgrade takes the table of reserved finding numbers away. An account and
// an engagement that had some are deleted as any other.
func TestDropReservations(t *testing.T) {
	before := slices.IndexFunc(migrations, func(m migration) bool { return m.name == "058-drop-id-reservations" })
	if before < 0 {
		t.Fatal("no such migration")
	}
	p := openAtVersion(t, legacySchema)
	old := rawDB(t, p)
	if err := old.migrateTo(p, migrations[:before]); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec("INSERT INTO id_reservations(eng, num, username, created) VALUES ('acme', 7, 'alice', '')"); err != nil {
		t.Fatal(err)
	}
	old.Close()

	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if left, err := column(d, "SELECT name FROM sqlite_master WHERE name = 'id_reservations'"); err != nil || len(left) != 0 {
		t.Errorf("left: %v %v", left, err)
	}
	// a number nobody used is free again
	if ids, err := d.KnownIDs("acme"); err != nil || len(ids) != 0 {
		t.Errorf("KnownIDs %v %v", ids, err)
	}
	rerun(t, d, "058-drop-id-reservations")
}
