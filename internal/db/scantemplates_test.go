package db

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func scanTemplate(t *testing.T, d *DB, tool, key string) string {
	t.Helper()
	slug, err := d.ScanTemplate(tool, key)
	if err != nil {
		t.Fatal(err)
	}
	return slug
}

func linkTemplate(t *testing.T, d *DB, eng string, id int64, slug string) {
	t.Helper()
	if err := d.LinkScanTemplate(eng, id, slug, "alice"); err != nil {
		t.Fatal(err)
	}
}

// A template is linked to a tool's issue, not to the row of one engagement.
func TestScanTemplate(t *testing.T) {
	d, _ := open(t)
	d.now = func() time.Time { return time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC) }
	addScan(t, d, "acme", scanOf("1", "2"))
	addScan(t, d, "beta", scanOf("1"))
	burp := scanOf("1")
	burp.Tool = "burp"
	addScan(t, d, "acme", burp)
	id := scanIssues(t, d, "acme")[0].ID
	if got := scanTemplate(t, d, "nessus", "1"); got != "" {
		t.Fatalf("none set: %q", got)
	}
	linkTemplate(t, d, "acme", id, "smb")
	if got := scanTemplate(t, d, "nessus", "1"); got != "smb" {
		t.Errorf("set: %q", got)
	}
	for _, k := range [][2]string{{"nessus", "2"}, {"burp", "1"}} {
		if got := scanTemplate(t, d, k[0], k[1]); got != "" {
			t.Errorf("%s: %q", k, got)
		}
	}
	// the last one counts, also by another engagement's row
	if err := d.LinkScanTemplate("beta", scanIssues(t, d, "beta")[0].ID, "smb-2", "bob"); err != nil {
		t.Fatal(err)
	}
	var slug, by, ts string
	if err := d.QueryRow("SELECT template, by_user, ts FROM scan_templates").Scan(&slug, &by, &ts); err != nil || slug != "smb-2" || by != "bob" || ts != "2026-12-01T09:00:00Z" {
		t.Errorf("the row: %q %q %q %v", slug, by, ts, err)
	}
	linkTemplate(t, d, "acme", id, "")
	if n := count(t, d, "scan_templates"); n != 0 {
		t.Errorf("%d rows after none was picked", n)
	}
}

// An issue is known in its own engagement only, and an archived one changes
// nothing.
func TestScanTemplateRefused(t *testing.T) {
	d, _ := open(t)
	addScan(t, d, "acme", scanOf("1"))
	id := scanIssues(t, d, "acme")[0].ID
	for _, err := range []error{d.LinkScanTemplate("beta", id, "smb", "bob"), d.LinkScanTemplate("acme", id+1, "smb", "bob")} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("another issue: %v", err)
		}
	}
	if _, err := d.Exec("INSERT INTO engagement_meta(eng, archived_at, archived_by) VALUES ('acme', 'x', 'dora')"); err != nil {
		t.Fatal(err)
	}
	if err := d.LinkScanTemplate("acme", id, "smb", "bob"); !errors.Is(err, ErrArchived) {
		t.Errorf("archived: %v", err)
	}
	if n := count(t, d, "scan_templates"); n != 0 {
		t.Errorf("%d rows", n)
	}
}

// The key of a CSV issue can be a title in the client's words, and that of
// YARS's own SARIF names an engagement: such a link goes with the last issue
// that has the key. One of a scanner's own number stays.
func TestScanTemplateGoesWithText(t *testing.T) {
	fill := func(t *testing.T) (*DB, ScanImport) {
		d, _ := open(t)
		var last ScanImport
		for _, tool := range []string{"nessus", "csv", "sarif:YARS", "sarif:Other"} {
			for _, eng := range []string{"acme", "beta"} {
				res := scanOf("both")
				if eng == "acme" {
					res = scanOf("both", "own")
				}
				res.Tool = tool
				im := addScan(t, d, eng, res)
				if eng == "acme" && tool == "csv" {
					last = im
				}
			}
		}
		for _, is := range scanIssues(t, d, "acme") {
			linkTemplate(t, d, "acme", is.ID, "t")
		}
		return d, last
	}
	left := func(t *testing.T, d *DB) []string {
		t.Helper()
		got, err := column(d, "SELECT tool || ' ' || key FROM scan_templates ORDER BY 1")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	all := []string{"csv both", "csv own", "nessus both", "nessus own", "sarif:Other both", "sarif:Other own", "sarif:YARS both", "sarif:YARS own"}
	t.Run("purge", func(t *testing.T) {
		d, _ := fill(t)
		if got := left(t, d); !slices.Equal(got, all) {
			t.Fatalf("before: %q", got)
		}
		if err := d.Tx(func(tx *Tx) error { return tx.Purge("acme") }); err != nil {
			t.Fatal(err)
		}
		if got, want := left(t, d), []string{"csv both", "nessus both", "nessus own", "sarif:Other both", "sarif:Other own", "sarif:YARS both"}; !slices.Equal(got, want) {
			t.Errorf("left %q", got)
		}
	})
	t.Run("remove", func(t *testing.T) {
		d, im := fill(t)
		if _, err := d.Exec("DELETE FROM scan_imports WHERE eng = 'acme' AND id > ?", im.ID); err != nil {
			t.Fatal(err)
		}
		if err := d.DropScan("acme", im.ID, nil); err != nil {
			t.Fatal(err)
		}
		if got, want := left(t, d), slices.Delete(slices.Clone(all), 1, 2); !slices.Equal(got, want) {
			t.Errorf("left %q", got)
		}
	})
}

// A database of the schema before gets the table, empty, and a step that runs
// twice keeps what the table holds.
func TestScanTemplatesMigration(t *testing.T) {
	const name = "049-scan-templates"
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
	addScan(t, d, "acme", scanOf("1"))
	linkTemplate(t, d, "acme", scanIssues(t, d, "acme")[0].ID, "smb")
	rerun(t, d, name)
	if got := scanTemplate(t, d, "nessus", "1"); got != "smb" {
		t.Fatalf("after the step ran again: %q", got)
	}
}
