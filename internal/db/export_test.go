package db

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestExportHistory(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "y.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if schemaVersion < 7 {
		t.Fatalf("schema %d", schemaVersion)
	}
	id1, err := d.AddExport(ExportRecord{By: "pen1", Eng: "acme", Destination: "jira", Findings: `[{"id":"F-001"}]`, OK: true, URL: "https://j/browse/P-1", SentAs: "pen1"})
	if err != nil || id1 == 0 {
		t.Fatal(id1, err)
	}
	id2, _ := d.AddExport(ExportRecord{By: "dir1", Eng: "acme", Destination: "pdf", Findings: `[]`, Error: "pandoc failed"})
	d.AddExport(ExportRecord{By: "dir1", Eng: "other", Destination: "pdf", Findings: `[]`, OK: true})
	l, err := d.Exports("acme", 10)
	if err != nil || len(l) != 2 || l[0].ID != id2 || l[1].ID != id1 {
		t.Fatalf("%+v %v", l, err)
	}
	r := l[1]
	if r.TS == "" || r.By != "pen1" || !r.OK || r.URL != "https://j/browse/P-1" || r.SentAs != "pen1" || r.Findings != `[{"id":"F-001"}]` || r.Destination != "jira" {
		t.Fatalf("%+v", r)
	}
	if l[0].OK || l[0].Error != "pandoc failed" {
		t.Fatalf("%+v", l[0])
	}
	got, ok, err := d.Export(id1)
	if err != nil || !ok || got.Eng != "acme" {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	if _, ok, _ := d.Export(9999); ok {
		t.Fatal("found missing")
	}
	if l, _ := d.Exports("acme", 1); len(l) != 1 {
		t.Fatal("limit")
	}
}

// A finding's page or issue is remembered per destination and engagement;
// a later send replaces it.
func TestExportRemote(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "y.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if schemaVersion < 9 {
		t.Fatalf("schema %d", schemaVersion)
	}
	if _, ok, err := d.ExportRemote("jira", "acme", "F-001"); ok || err != nil {
		t.Fatalf("found before send: %v", err)
	}
	r := ExportRemote{Destination: "jira", Eng: "acme", Finding: "F-001", Target: "https://j/PEN", RemoteID: "PEN-1", URL: "https://j/browse/PEN-1"}
	if err := d.SetExportRemote(r); err != nil {
		t.Fatal(err)
	}
	d.SetExportRemote(ExportRemote{Destination: "jira", Eng: "other", Finding: "F-001", RemoteID: "PEN-9"})
	r.RemoteID, r.Version = "PEN-2", 3
	if err := d.SetExportRemote(r); err != nil {
		t.Fatal(err)
	}
	got, ok, err := d.ExportRemote("jira", "acme", "F-001")
	if err != nil || !ok || got.RemoteID != "PEN-2" || got.Version != 3 || got.Target != "https://j/PEN" || got.URL != "https://j/browse/PEN-1" || got.Updated == "" {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	if _, ok, _ := d.ExportRemote("confluence", "acme", "F-001"); ok {
		t.Fatal("other destination")
	}
	// how many findings each destination has of an engagement, by its name
	for _, f := range []string{"F-001", "F-002"} {
		if err := d.SetExportRemote(ExportRemote{Destination: "confluence", Eng: "acme", Finding: f}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := d.SentCounts("acme"); err != nil || !slices.Equal(n, []SentCount{{"confluence", 2}, {"jira", 1}}) {
		t.Fatalf("sent %+v %v", n, err)
	}
	if n, err := d.SentCounts("none"); err != nil || len(n) != 0 {
		t.Fatalf("sent of none: %+v %v", n, err)
	}
}

// The step adds a table and leaves its rows alone when it runs again.
func TestMigrateExportFiles(t *testing.T) {
	const name = "051-export-files"
	d, _ := open(t)
	if _, err := d.Exec("DROP TABLE export_files"); err != nil {
		t.Fatal(err)
	}
	rerun(t, d, name)
	files := d.ExportFiles("jira", "T", "acme")
	if l, err := files.List("F-001"); err != nil || len(l) != 0 {
		t.Fatalf("a new table: %+v %v", l, err)
	}
	f := SentFile{Name: "F-001-a.png", SHA256: "aa", RemoteID: "1"}
	if err := files.Add("F-001", f); err != nil {
		t.Fatal(err)
	}
	rerun(t, d, name)
	if l, err := files.List("F-001"); err != nil || !slices.Equal(l, []SentFile{f}) {
		t.Fatalf("after the step ran again: %+v %v", l, err)
	}
}

// The files uploaded to a finding's issue are kept by their id there: two may
// have one name. Those of another destination, target, engagement or finding
// are others.
func TestExportFiles(t *testing.T) {
	d, _ := open(t)
	files := d.ExportFiles("jira", "T", "acme")
	add := func(e *ExportFiles, finding string, f SentFile) {
		t.Helper()
		if err := e.Add(finding, f); err != nil {
			t.Fatal(err)
		}
	}
	list := func(e *ExportFiles, finding string, want ...SentFile) {
		t.Helper()
		if l, err := e.List(finding); err != nil || !slices.Equal(l, want) {
			t.Fatalf("%+v %v, want %+v", l, err, want)
		}
	}
	log, old, now := SentFile{"F-001-log.txt", "cc", "30"}, SentFile{"F-001-shot.png", "aa", "10"}, SentFile{"F-001-shot.png", "bb", "20"}
	add(files, "F-001", now)
	add(files, "F-001", old)
	add(files, "F-001", log)
	others := map[*ExportFiles]string{files: "F-002", d.ExportFiles("jira2", "T", "acme"): "F-001",
		d.ExportFiles("jira", "T2", "acme"): "F-001", d.ExportFiles("jira", "T", "other"): "F-001"}
	for e, finding := range others {
		add(e, finding, old)
	}
	list(files, "F-001", log, old, now)
	old.SHA256 = "dd" // the same id again: replaced
	add(files, "F-001", old)
	list(files, "F-001", log, old, now)
	for range 2 { // one that is not there is no error
		if err := files.Drop("F-001", "10"); err != nil {
			t.Fatal(err)
		}
		list(files, "F-001", log, now)
	}
	old.SHA256 = "aa"
	for e, finding := range others {
		list(e, finding, old)
	}
}

// Every page and issue a finding became, by the name of the destination.
func TestExportRemotes(t *testing.T) {
	d, _ := open(t)
	put := func(dest, eng, finding, id string) {
		t.Helper()
		if err := d.SetExportRemote(ExportRemote{Destination: dest, Eng: eng, Finding: finding, Target: "T", RemoteID: id, Version: 2, URL: "https://x/" + id}); err != nil {
			t.Fatal(err)
		}
	}
	put("wiki", "acme", "F-001", "42")
	put("jira", "acme", "F-001", "PEN-1")
	put("jira", "acme", "F-002", "PEN-2")
	put("jira", "other", "F-001", "PEN-3")
	l, err := d.ExportRemotes("acme", "F-001")
	if err != nil || len(l) != 2 {
		t.Fatalf("%+v %v", l, err)
	}
	for i, want := range []ExportRemote{{Destination: "jira", RemoteID: "PEN-1"}, {Destination: "wiki", RemoteID: "42"}} {
		want.Eng, want.Finding, want.Target, want.Version, want.URL, want.Updated = "acme", "F-001", "T", 2, "https://x/"+want.RemoteID, l[i].Updated
		if l[i] != want || l[i].Updated == "" {
			t.Errorf("%+v, want %+v", l[i], want)
		}
	}
	if l, err := d.ExportRemotes("acme", "F-009"); err != nil || len(l) != 0 {
		t.Errorf("one never sent: %+v %v", l, err)
	}
}
