package db

import (
	"errors"
	"slices"
	"testing"
)

func addIssue(d *DB, r ReportIssue) (ReportIssue, error) {
	var out ReportIssue
	err := d.TxFor(r.Eng, func(tx *Tx) (err error) {
		out, err = tx.AddIssue(r)
		return err
	})
	return out, err
}

func lastIssue(t *testing.T, d *DB, eng string) string {
	t.Helper()
	var v string
	if err := d.Tx(func(tx *Tx) (err error) {
		v, err = tx.LastIssue(eng)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return v
}

// The issued versions of an engagement's report: each number once, the
// newest is the one added last, and only that one can be removed.
func TestReportIssues(t *testing.T) {
	d, _ := open(t)
	if v := lastIssue(t, d, "acme"); v != "" {
		t.Fatalf("the newest of none: %q", v)
	}
	draft := ReportIssue{Eng: "acme", Version: "0.1", Status: "draft", TS: "2026-12-14T10:00:00Z", By: "dora", Note: "First draft",
		Findings: `["F-001"]`, Commit: "c1", SHA256: "s1", Size: 12, Filename: "acme-0.1-draft.pdf"}
	a, err := addIssue(d, draft)
	if err != nil || a.ID == 0 {
		t.Fatalf("add: %+v %v", a, err)
	}
	draft.ID = a.ID
	if a != draft {
		t.Fatalf("returned %+v, want %+v", a, draft)
	}
	if got, ok, err := d.Issue("acme", "0.1"); err != nil || !ok || got != draft {
		t.Fatalf("stored %+v %v %v, want %+v", got, ok, err, draft)
	}
	if _, ok, err := d.Issue("acme", "0.2"); err != nil || ok {
		t.Fatalf("a version that was never issued: %v %v", ok, err)
	}
	if _, err := addIssue(d, draft); !errors.Is(err, ErrIssueTaken) {
		t.Fatalf("the same version twice: %v", err)
	}
	for _, r := range []ReportIssue{
		{Eng: "other", Version: "0.1", Status: "draft", TS: draft.TS},
		{Eng: "acme", Version: "0.10", Status: "draft", TS: draft.TS},
		// the one added last is the newest, whatever its number
		{Eng: "acme", Version: "0.9", Status: "draft", TS: draft.TS},
	} {
		if _, err := addIssue(d, r); err != nil {
			t.Fatalf("%s %s: %v", r.Eng, r.Version, err)
		}
	}
	is, err := d.Issues("acme")
	if err != nil || len(is) != 3 || is[0].Version != "0.9" || is[1].Version != "0.10" || is[2] != draft {
		t.Fatalf("list %+v %v", is, err)
	}
	if v := lastIssue(t, d, "acme"); v != "0.9" {
		t.Fatalf("newest %q", v)
	}

	drop := func(version string) error {
		return d.TxFor("acme", func(tx *Tx) error { return tx.DropIssue("acme", version) })
	}
	if err := drop("0.1"); !errors.Is(err, ErrIssueNotNewest) {
		t.Fatalf("an older one removed: %v", err)
	}
	if err := drop("0.2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a version that was never issued removed: %v", err)
	}
	if err := drop("0.9"); err != nil {
		t.Fatal(err)
	}
	if is, _ := d.Issues("acme"); len(is) != 2 || is[0].Version != "0.10" {
		t.Fatalf("after the removal %+v", is)
	}
	if is, _ := d.Issues("other"); len(is) != 1 {
		t.Fatalf("another engagement's %+v", is)
	}
	again, err := addIssue(d, ReportIssue{Eng: "acme", Version: "0.9", Status: "draft", TS: draft.TS})
	if err != nil {
		t.Fatalf("a removed version is not free again: %v", err)
	}
	if is[0].ID == again.ID {
		t.Fatalf("id %d was given out twice", again.ID)
	}
}

// An engagement made again under an old name has no issued reports, and
// another engagement keeps its own.
func TestPurgeDropsIssues(t *testing.T) {
	d, _ := open(t)
	for _, eng := range []string{"acme", "other"} {
		if _, err := addIssue(d, ReportIssue{Eng: eng, Version: "1.0", Status: "final", TS: "2026-12-14T10:00:00Z"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Tx(func(tx *Tx) error { return tx.Purge("acme") }); err != nil {
		t.Fatal(err)
	}
	if is, err := d.Issues("acme"); err != nil || len(is) != 0 {
		t.Fatalf("issued reports survive the engagement: %+v %v", is, err)
	}
	if is, _ := d.Issues("other"); len(is) != 1 {
		t.Fatalf("another engagement lost its own: %+v", is)
	}
}

// A database of the schema before gets the table, and a step that runs twice
// keeps what the table holds.
func TestReportIssuesMigration(t *testing.T) {
	const name = "039-report-issues"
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
	if is, err := d.Issues("acme"); err != nil || len(is) != 0 {
		t.Fatalf("an old database: %+v %v", is, err)
	}
	if _, err := addIssue(d, ReportIssue{Eng: "acme", Version: "0.1", Status: "draft", TS: "2026-12-14T10:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		rerun(t, d, name)
	}
	if is, err := d.Issues("acme"); err != nil || len(is) != 1 {
		t.Fatalf("after the step ran again: %+v %v", is, err)
	}
}
