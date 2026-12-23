package db

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
)

func reserved(t *testing.T, d *DB, eng string) map[int]string {
	t.Helper()
	got, err := d.Reserved(eng)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func reserve(t *testing.T, d *DB, eng, user string, nums ...int) {
	t.Helper()
	if err := d.Reserve(eng, user, nums); err != nil {
		t.Fatal(err)
	}
}

// A number is its holder's for 30 days, in its engagement only.
func TestReserved(t *testing.T) {
	d, _ := open(t)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	reserve(t, d, "acme", "alice", 12, 13)
	reserve(t, d, "beta", "bob", 12)
	now = now.Add(29 * 24 * time.Hour)
	if got := reserved(t, d, "acme"); !maps.Equal(got, map[int]string{12: "alice", 13: "alice"}) {
		t.Fatalf("after 29 days: %v", got)
	}
	reserve(t, d, "acme", "bob", 14)
	now = now.Add(2 * 24 * time.Hour)
	if got := reserved(t, d, "acme"); !maps.Equal(got, map[int]string{14: "bob"}) {
		t.Fatalf("after 31 days: %v", got)
	}
	if got := reserved(t, d, "beta"); len(got) != 0 {
		t.Fatalf("another engagement after 31 days: %v", got)
	}
	reserve(t, d, "acme", "bob", 15)
	if n := count(t, d, "id_reservations"); n != 3 { // 14, 15 and beta's
		t.Fatalf("%d rows: the ended ones of acme are not removed", n)
	}
	if err := d.DropReservations("acme", []int{14, 99}); err != nil {
		t.Fatal(err)
	}
	if got := reserved(t, d, "acme"); !maps.Equal(got, map[int]string{15: "bob"}) {
		t.Fatalf("after the drop: %v", got)
	}
}

// A number somebody has is not given to another, and nothing of that batch
// is written; an ended one is free again.
func TestReserveTaken(t *testing.T) {
	d, _ := open(t)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	reserve(t, d, "acme", "alice", 12)
	if err := d.Reserve("acme", "bob", []int{11, 12}); err == nil {
		t.Fatal("a number was reserved twice")
	}
	if got := reserved(t, d, "acme"); !maps.Equal(got, map[int]string{12: "alice"}) {
		t.Fatalf("after the refusal: %v", got)
	}
	now = now.Add(31 * 24 * time.Hour)
	reserve(t, d, "acme", "bob", 12)
	if got := reserved(t, d, "acme"); !maps.Equal(got, map[int]string{12: "bob"}) {
		t.Fatalf("an ended number: %v", got)
	}
}

// A reservation is no change of the engagement: no page reads anew for it.
func TestReserveMovesNoCounter(t *testing.T) {
	d, _ := open(t)
	if err := d.TxFor("acme", func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	seqs := func() [2]int64 {
		t.Helper()
		all, err := d.Seq()
		if err != nil {
			t.Fatal(err)
		}
		one, err := d.SeqFor("acme")
		if err != nil {
			t.Fatal(err)
		}
		return [2]int64{all, one}
	}
	was := seqs()
	reserve(t, d, "acme", "alice", 12)
	if err := d.DropReservations("acme", []int{12}); err != nil {
		t.Fatal(err)
	}
	if now := seqs(); now != was {
		t.Fatalf("counters %v, were %v", now, was)
	}
}

// An engagement made again under an old name has no reserved numbers.
func TestPurgeDropsReservations(t *testing.T) {
	d, _ := open(t)
	reserve(t, d, "acme", "alice", 12)
	reserve(t, d, "beta", "alice", 12)
	if err := d.Tx(func(tx *Tx) error { return tx.Purge("acme") }); err != nil {
		t.Fatal(err)
	}
	if a, b := reserved(t, d, "acme"), reserved(t, d, "beta"); len(a) != 0 || len(b) != 1 {
		t.Fatalf("acme %v, beta %v", a, b)
	}
}

// The numbers of a deleted account are free again.
func TestDeleteUserDropsReservations(t *testing.T) {
	d, _ := open(t)
	for _, u := range []config.User{{Username: "ann", Role: "director", IsAdmin: true}, {Username: "bob", Role: "pentester"}} {
		if err := d.AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	reserve(t, d, "acme", "bob", 12)
	reserve(t, d, "acme", "ann", 13)
	if err := d.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	if got := reserved(t, d, "acme"); !maps.Equal(got, map[int]string{13: "ann"}) {
		t.Fatalf("after the delete: %v", got)
	}
}

// A database of the schema before gets the table, and a step that runs twice
// keeps what the table holds.
func TestReservationsMigration(t *testing.T) {
	const name = "040-id-reservations"
	p := openAtVersion(t, legacySchema)
	before := slices.IndexFunc(migrations, func(m migration) bool { return m.name == name })
	if before < 0 {
		t.Fatalf("no migration %s", name)
	}
	if err := rawDB(t, p).migrateTo(p, migrations[:before]); err != nil {
		t.Fatal(err)
	}
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	reserve(t, d, "acme", "alice", 12)
	for range 2 {
		rerun(t, d, name)
	}
	if got := reserved(t, d, "acme"); len(got) != 1 {
		t.Fatalf("after the step ran again: %v", got)
	}
}
