package db

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

// record is what the tests delete an engagement with.
func record(eng string) DeletedEngagement {
	return DeletedEngagement{Eng: eng, Type: "retest", Source: "acme-0", Starts: "2026-11-02", Ends: "2026-11-13", Findings: 3, Reported: 2, DeletedBy: "dora"}
}

func deleted(t *testing.T, d *DB, eng string) DeletedEngagement {
	t.Helper()
	r, ok, err := d.DeletedEngagement(eng)
	if err != nil || !ok {
		t.Fatalf("no record of %s: %v", eng, err)
	}
	return r
}

// A deletion leaves the record and one audit line, and takes every row of the
// engagement and none of another. Its second part marks the record once.
func TestDeleteEngagementRecord(t *testing.T) {
	d, _, hook := purgeDB(t)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	d.now = func() time.Time { return now }
	fillEng(t, d, hook, "acme", "text")
	fillEng(t, d, hook, "other", "text")
	whole := rowsOf(t, d, "other")
	if err := d.DeleteEngagement(record("acme"), "3 findings"); err != nil {
		t.Fatal(err)
	}
	want := record("acme")
	want.DeletedAt = "2026-12-23T10:00:00Z"
	if got := deleted(t, d, "acme"); got != want {
		t.Errorf("record %+v, want %+v", got, want)
	}
	if left := rowsOf(t, d, "acme"); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
	if left := rowsOf(t, d, "other"); fmt.Sprint(left) != fmt.Sprint(whole) {
		t.Errorf("the other engagement has %v of %v", left, whole)
	}
	if l, err := d.AuditLog(10); err != nil || len(l) != 1 || l[0].Actor != "dora" || l[0].Action != "eng.delete" || l[0].Target != "acme" || l[0].Detail != "3 findings" {
		t.Errorf("audit %+v %v", l, err)
	}
	// rows that came late go with the second part, whose time stays
	if _, err := d.AddExport(ExportRecord{By: "bob", Eng: "acme", Destination: "pdf"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	want.Finished = "2026-12-23T10:01:00Z"
	for range 2 {
		if err := d.FinishDeleted("acme"); err != nil {
			t.Fatal(err)
		}
		if got := deleted(t, d, "acme"); got != want {
			t.Errorf("finished %+v, want %+v", got, want)
		}
		now = now.Add(time.Hour)
	}
	if left := rowsOf(t, d, "acme"); len(left) != 0 {
		t.Errorf("left at the end: %v", left)
	}
	// without a record nothing is deleted
	if err := d.FinishDeleted("other"); !errors.Is(err, ErrNotFound) {
		t.Errorf("finished one that is not deleted: %v", err)
	}
	if left := rowsOf(t, d, "other"); fmt.Sprint(left) != fmt.Sprint(whole) {
		t.Errorf("the other engagement has %v of %v", left, whole)
	}
	if err := d.DeleteEngagement(DeletedEngagement{}, ""); err == nil {
		t.Error("deleted an engagement without an ID")
	}

	// the same ID again, after its folder was put back by hand
	again := record("acme")
	again.Findings, again.DeletedBy = 1, "dan"
	if err := d.DeleteEngagement(again, "1 finding"); err != nil {
		t.Fatal(err)
	}
	if got := deleted(t, d, "acme"); got.Findings != 1 || got.DeletedBy != "dan" || got.Finished != "" || got.DeletedAt == want.DeletedAt {
		t.Errorf("record of the second deletion %+v", got)
	}
	now = now.Add(time.Hour)
	if err := d.DeleteEngagement(record("beta"), ""); err != nil {
		t.Fatal(err)
	}
	all, err := d.DeletedEngagements()
	if err != nil || len(all) != 2 || all[0].Eng != "beta" || all[1].Eng != "acme" {
		t.Errorf("records %+v %v", all, err)
	}
	if ids, err := d.DeletedIDs(); err != nil || len(ids) != 2 || !ids["acme"] || !ids["beta"] {
		t.Errorf("IDs %v %v", ids, err)
	}
}

// failAudit makes every new audit line fail until the test takes it away.
func failAudit(t *testing.T, d *DB) {
	t.Helper()
	if _, err := d.Exec("CREATE TRIGGER t_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'no audit'); END"); err != nil {
		t.Fatal(err)
	}
}

// The record, the rows and the audit line stand or fall together.
func TestDeleteEngagementAllOrNothing(t *testing.T) {
	d, _, hook := purgeDB(t)
	fillEng(t, d, hook, "acme", "text")
	whole := rowsOf(t, d, "acme")
	failAudit(t, d)
	if err := d.DeleteEngagement(record("acme"), ""); err == nil {
		t.Fatal("deleted without an audit line")
	}
	if _, ok, err := d.DeletedEngagement("acme"); ok || err != nil {
		t.Errorf("a record: %v %v", ok, err)
	}
	if left := rowsOf(t, d, "acme"); fmt.Sprint(left) != fmt.Sprint(whole) {
		t.Errorf("rows %v of %v", left, whole)
	}
}

// A deleted ID reads as archived for good, outside and inside a transaction.
func TestDeletedReadsArchived(t *testing.T) {
	d, _ := open(t)
	read := func(eng string) (EngMeta, bool) {
		t.Helper()
		m, err := d.EngMeta(eng)
		if err != nil {
			t.Fatal(err)
		}
		var in bool
		if err := d.Tx(func(tx *Tx) (err error) { in, err = tx.Archived(eng); return err }); err != nil {
			t.Fatal(err)
		}
		return m, in
	}
	if m, in := read("acme"); m.Archived || in {
		t.Fatalf("archived before: %+v %v", m, in)
	}
	if err := d.DeleteEngagement(record("acme"), ""); err != nil {
		t.Fatal(err)
	}
	want := EngMeta{Archived: true, ArchivedAt: deleted(t, d, "acme").DeletedAt, ArchivedBy: "dora"}
	if m, in := read("acme"); m != want || !in {
		t.Errorf("after it: %+v %v, want %+v", m, in, want)
	}
	// a row of an open engagement does not outweigh the record
	if _, err := d.Exec("INSERT INTO engagement_meta(eng) VALUES ('acme')"); err != nil {
		t.Fatal(err)
	}
	if m, in := read("acme"); m != want || !in {
		t.Errorf("with a row: %+v %v, want %+v", m, in, want)
	}
	if m, in := read("other"); m.Archived || in {
		t.Errorf("another ID: %+v %v", m, in)
	}
	// a check that read its finding before the deletion asks in one statement
	if id, err := d.StartRun("acme", "F-001", "h", "alice", ""); !errors.Is(err, ErrArchived) {
		t.Errorf("a check run %d of a deleted engagement: %v", id, err)
	}
	if _, err := d.StartRun("other", "F-001", "h", "alice", ""); err != nil {
		t.Errorf("a check run of another ID: %v", err)
	}
}

// The deletion's connection syncs each commit and overwrites what it deletes,
// and none of the pool's has its settings after it.
func TestScrubSettings(t *testing.T) {
	d, _ := open(t)
	pragma := func(q interface{ QueryRow(string, ...any) *sql.Row }, name string) (n int) {
		t.Helper()
		if err := q.QueryRow("PRAGMA " + name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := d.scrub("acme", func(tx *Tx) error {
		if s, sd := pragma(tx, "synchronous"), pragma(tx, "secure_delete"); s != 2 || sd != 1 {
			t.Errorf("synchronous %d, secure_delete %d", s, sd)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var held []*sql.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range 8 {
		c, err := d.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		var s int
		if err := c.QueryRowContext(t.Context(), "PRAGMA synchronous").Scan(&s); err != nil || s != 1 {
			t.Errorf("a connection of the pool has synchronous %d %v", s, err)
		}
	}
}

// The text of a deleted engagement is in no page of the database file and not
// in its log.
func TestDeletedTextIsOverwritten(t *testing.T) {
	d, p, hook := purgeDB(t)
	const marker = "marker7qx"
	fillEng(t, d, hook, "other", "text")
	fillEng(t, d, hook, "acme", marker)
	holds := func() (n int) {
		t.Helper()
		for _, f := range []string{p, p + "-wal"} {
			b, err := os.ReadFile(f) // no log: the last connection was closed
			if err != nil && (f == p || !os.IsNotExist(err)) {
				t.Fatal(err)
			}
			n += bytes.Count(b, []byte(marker))
		}
		return n
	}
	if holds() == 0 {
		t.Fatal("the marker is nowhere before the deletion")
	}
	if err := d.DeleteEngagement(record("acme"), ""); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishDeleted("acme"); err != nil {
		t.Fatal(err)
	}
	if n := holds(); n != 0 {
		t.Errorf("the text is still there %d times", n)
	}
}

// A database from before the table, opened as a check or a start opens it,
// has no deleted engagement.
func TestDeletedIDsBeforeTheTable(t *testing.T) {
	d, p := open(t)
	if _, err := d.Exec("DROP TABLE deleted_engagements"); err != nil {
		t.Fatal(err)
	}
	ro, err := OpenReadOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if ids, err := ro.DeletedIDs(); err != nil || len(ids) != 0 {
		t.Fatalf("%v %v", ids, err)
	}
}

// Rows that name a deleted engagement and came after its deletion go with the
// daily run; those of a live one stay, and no page is told of a change.
func TestSweepDeleted(t *testing.T) {
	d, _, hook := purgeDB(t)
	if err := d.DeleteEngagement(record("acme"), ""); err != nil {
		t.Fatal(err)
	}
	fillEng(t, d, hook, "acme", "late")
	fillEng(t, d, hook, "acme-2", "text")
	whole := rowsOf(t, d, "acme-2")
	gone := deliver(t, d, hook, deletedEvent, `{"engagement": "acme"}`)
	ping := deliver(t, d, hook, "ping", `{"event":"ping"}`)
	seq, _ := d.Seq()
	if err := d.SweepDeleted(); err != nil {
		t.Fatal(err)
	}
	if left := rowsOf(t, d, "acme"); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
	if left := rowsOf(t, d, "acme-2"); fmt.Sprint(left) != fmt.Sprint(whole) {
		t.Errorf("the live one has %v of %v", left, whole)
	}
	for _, id := range []int64{gone, ping} {
		if _, err := d.Delivery(id); err != nil {
			t.Errorf("delivery %d: %v", id, err)
		}
	}
	if now, _ := d.Seq(); now != seq {
		t.Errorf("the change counter moved from %d to %d", seq, now)
	}
}
