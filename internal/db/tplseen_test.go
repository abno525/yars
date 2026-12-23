package db

import (
	"slices"
	"testing"
	"time"
)

func seenOf(t *testing.T, d *DB, eng, fid string) TemplateSeen {
	t.Helper()
	got, err := d.TemplateSeen(eng, fid)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func setSeen(t *testing.T, d *DB, eng, fid, commit, by string) {
	t.Helper()
	if err := d.TxFor(eng, func(tx *Tx) error { return tx.SetTemplateSeen(eng, fid, commit, by) }); err != nil {
		t.Fatal(err)
	}
}

// A finding has one dismissed version of its template: the last one set, with
// who and when.
func TestTemplateSeen(t *testing.T) {
	d, _ := open(t)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	if got := seenOf(t, d, "acme", "F-001"); got != (TemplateSeen{}) {
		t.Fatalf("none set: %+v", got)
	}
	was, err := d.SeqFor("acme")
	if err != nil {
		t.Fatal(err)
	}
	// the counter moves by the write itself, also in a transaction of no engagement
	if err := d.Tx(func(tx *Tx) error { return tx.SetTemplateSeen("acme", "F-001", "c1", "alice") }); err != nil {
		t.Fatal(err)
	}
	if seq, err := d.SeqFor("acme"); err != nil || seq != was+1 {
		t.Errorf("counter %d %v, was %d", seq, err, was)
	}
	if got := seenOf(t, d, "acme", "F-001"); got != (TemplateSeen{Commit: "c1", By: "alice", At: "2026-12-01T09:00:00Z"}) {
		t.Fatalf("set: %+v", got)
	}
	now = now.Add(time.Hour)
	setSeen(t, d, "acme", "F-001", "c2", "dora")
	want := TemplateSeen{Commit: "c2", By: "dora", At: "2026-12-01T10:00:00Z"}
	if got := seenOf(t, d, "acme", "F-001"); got != want {
		t.Fatalf("set again: %+v", got)
	}
	if err := d.Tx(func(tx *Tx) error {
		got, err := tx.TemplateSeen("acme", "F-001")
		if got != want {
			t.Errorf("in a transaction: %+v", got)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, k := range [][2]string{{"beta", "F-001"}, {"acme", "F-002"}} {
		if got := seenOf(t, d, k[0], k[1]); got != (TemplateSeen{}) {
			t.Errorf("%s/%s: %+v", k[0], k[1], got)
		}
	}
}

// An engagement made again under an old name has nothing dismissed.
func TestPurgeDropsTemplateSeen(t *testing.T) {
	d, _ := open(t)
	setSeen(t, d, "acme", "F-001", "c1", "alice")
	setSeen(t, d, "beta", "F-001", "c1", "alice")
	if err := d.Tx(func(tx *Tx) error { return tx.Purge("acme") }); err != nil {
		t.Fatal(err)
	}
	if a, b := seenOf(t, d, "acme", "F-001"), seenOf(t, d, "beta", "F-001"); a.Commit != "" || b.Commit != "c1" {
		t.Fatalf("acme %+v, beta %+v", a, b)
	}
}

// A database of the schema before gets the table, empty, and a step that runs
// twice keeps what the table holds.
func TestTemplateSeenMigration(t *testing.T) {
	const name = "043-template-seen"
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
	if n := count(t, d, "template_seen"); n != 0 {
		t.Fatalf("%d rows after the upgrade", n)
	}
	setSeen(t, d, "acme", "F-001", "c1", "alice")
	for range 2 {
		rerun(t, d, name)
	}
	if got := seenOf(t, d, "acme", "F-001"); got.Commit != "c1" {
		t.Fatalf("after the step ran again: %+v", got)
	}
}
