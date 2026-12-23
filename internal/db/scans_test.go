package db

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/scan"
)

// scanOf is a file with one issue per key, each on the hosts a and b.
func scanOf(keys ...string) scan.Result {
	res := scan.Result{Tool: "nessus"}
	for _, k := range keys {
		res.Issues = append(res.Issues, scan.Issue{Key: k, Title: "Issue " + k, Severity: "medium", Score: "5.3",
			Description: "D" + k, Solution: "S" + k, Refs: "- R" + k, Evidence: "E" + k,
			Assets: []finding.Asset{{Host: "b.example.test", Port: "443"}, {Host: "a.example.test", Port: "443", Note: "192.0.2.1"}}})
		res.Assets += 2
	}
	return res
}

func addScan(t *testing.T, d *DB, eng string, res scan.Result) ScanImport {
	t.Helper()
	im, err := d.AddScan(eng, "alice", "x.nessus", 1234, res)
	if err != nil {
		t.Fatal(err)
	}
	return im
}

func scanIssues(t *testing.T, d *DB, eng string) []ScanIssue {
	t.Helper()
	l, err := d.ScanIssues(eng)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestAddScan(t *testing.T) {
	d, _ := open(t)
	im := addScan(t, d, "acme", scanOf("1", "2"))
	want := ScanImport{ID: im.ID, Eng: "acme", TS: im.TS, By: "alice", Tool: "nessus", File: "x.nessus", Size: 1234, Issues: 2, Assets: 4, NewIssues: 2, NewAssets: 4}
	if im != want || im.ID == 0 || im.TS == "" {
		t.Errorf("the import %+v", im)
	}
	if l, err := d.ScanImports("acme"); err != nil || len(l) != 1 || l[0] != want {
		t.Errorf("the list %+v, %v", l, err)
	}
	l := scanIssues(t, d, "acme")
	if len(l) != 2 || l[0] != (ScanIssue{ID: l[0].ID, Tool: "nessus", Key: "1", Title: "Issue 1", Severity: "medium", Score: "5.3", State: "new", Assets: 2}) {
		t.Fatalf("the issues %+v", l)
	}
	is, err := d.ScanIssue("acme", l[1].ID)
	if err != nil || is.Description != "D2" || is.Solution != "S2" || is.Refs != "- R2" || is.Evidence != "E2" || is.Assets != 2 {
		t.Errorf("one issue %+v, %v", is, err)
	}
	as, err := d.ScanAssets("acme", l[0].ID, 0)
	if err != nil || !slices.Equal(as, []finding.Asset{{Host: "a.example.test", Port: "443", Note: "192.0.2.1"}, {Host: "b.example.test", Port: "443"}}) {
		t.Errorf("the assets %+v, %v", as, err)
	}
	if as, err := d.ScanAssets("acme", l[0].ID, 1); err != nil || len(as) != 1 {
		t.Errorf("one asset: %+v, %v", as, err)
	}
}

// A second file adds what is new and changes nothing that is there.
func TestAddScanAgain(t *testing.T) {
	d, _ := open(t)
	addScan(t, d, "acme", scanOf("1", "2"))
	first := scanIssues(t, d, "acme")
	if err := d.TakeScanIssue("acme", first[0].ID, "finding", "F-001-issue-1"); err != nil {
		t.Fatal(err)
	}
	im := addScan(t, d, "acme", scanOf("1", "2"))
	if im.NewIssues != 0 || im.NewAssets != 0 || im.Issues != 2 || im.Assets != 4 {
		t.Errorf("the same file again: %+v", im)
	}
	l := scanIssues(t, d, "acme")
	if len(l) != 2 || l[0].State != "finding" || l[0].Ref != "F-001-issue-1" || l[0].Fresh != 0 || l[1] != first[1] {
		t.Errorf("after it: %+v", l)
	}

	more := scanOf("1", "2", "3")
	for i := range more.Issues {
		is := &more.Issues[i]
		is.Title, is.Severity, is.Description = "Other", "high", "Other"
		is.Assets = append(is.Assets, finding.Asset{Host: "c.example.test"}, finding.Asset{Host: "A.EXAMPLE.test", Port: "80"}, finding.Asset{Host: "A.example.TEST", Port: "443", Note: "other"})
	}
	im = addScan(t, d, "acme", more)
	if im.NewIssues != 1 || im.NewAssets != 8 {
		t.Errorf("two more hosts: %+v", im)
	}
	l = scanIssues(t, d, "acme")
	if len(l) != 3 || l[0].State != "finding" || l[0].Fresh != 2 || l[0].Assets != 4 || l[1].State != "new" || l[1].Fresh != 0 || l[1].Assets != 4 {
		t.Errorf("after it: %+v", l)
	}
	if is, _ := d.ScanIssue("acme", l[0].ID); is.Title != "Issue 1" || is.Severity != "medium" || is.Description != "D1" {
		t.Errorf("the first texts are gone: %+v", is)
	}
	if err := d.TakeScanIssue("acme", l[0].ID, "finding", "F-001-issue-1"); err != nil {
		t.Fatal(err)
	}
	if l := scanIssues(t, d, "acme"); l[0].Fresh != 0 {
		t.Errorf("taken again: %+v", l[0])
	}
	if l, _ := d.ScanImports("acme"); len(l) != 3 || l[0].ID != im.ID {
		t.Errorf("the imports are not newest first: %+v", l)
	}
}

func TestScanPerEngagement(t *testing.T) {
	d, _ := open(t)
	addScan(t, d, "acme", scanOf("1"))
	addScan(t, d, "beta", scanOf("1"))
	a, b := scanIssues(t, d, "acme"), scanIssues(t, d, "beta")
	if len(a) != 1 || len(b) != 1 || a[0].ID == b[0].ID {
		t.Fatalf("acme %+v, beta %+v", a, b)
	}
	id := b[0].ID
	_, ierr := d.ScanIssue("acme", id)
	_, aerr := d.ScanAssets("acme", id, 0)
	for name, err := range map[string]error{"issue": ierr, "assets": aerr, "take": d.TakeScanIssue("acme", id, "finding", "F-001-x")} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s of another engagement: %v", name, err)
		}
	}
	if now := scanIssues(t, d, "beta"); now[0] != b[0] {
		t.Errorf("beta's issue changed: %+v", now[0])
	}
	var taken int
	if err := d.QueryRow("SELECT count(*) FROM scan_assets WHERE taken <> 0").Scan(&taken); err != nil || taken != 0 {
		t.Errorf("%d assets taken, %v", taken, err)
	}
}

func TestScanArchived(t *testing.T) {
	d, _ := open(t)
	addScan(t, d, "acme", scanOf("1"))
	if _, err := d.Exec("INSERT INTO engagement_meta(eng, archived_at) VALUES ('acme', ?)", d.stamp()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddScan("acme", "alice", "x", 1, scanOf("2")); !errors.Is(err, ErrArchived) {
		t.Errorf("import: %v", err)
	}
	if err := d.TakeScanIssue("acme", scanIssues(t, d, "acme")[0].ID, "finding", "F-001-x"); !errors.Is(err, ErrArchived) {
		t.Errorf("take: %v", err)
	}
	if l := scanIssues(t, d, "acme"); len(l) != 1 || l[0].State != "new" || count(t, d, "scan_imports") != 1 {
		t.Errorf("something was written: %+v", l)
	}
}

// An engagement made again under an old name has no scan issues.
func TestScanPurged(t *testing.T) {
	d, _ := open(t)
	addScan(t, d, "acme", scanOf("1", "2"))
	addScan(t, d, "beta", scanOf("1"))
	if err := d.Tx(func(tx *Tx) error { return tx.Purge("acme") }); err != nil {
		t.Fatal(err)
	}
	if i, s, a := count(t, d, "scan_imports"), count(t, d, "scan_issues"), count(t, d, "scan_assets"); i != 1 || s != 1 || a != 2 {
		t.Errorf("%d imports, %d issues, %d assets are left", i, s, a)
	}
	if len(scanIssues(t, d, "beta")) != 1 {
		t.Error("beta's issue is gone")
	}
}

// No finding changes with a scan: no page reads anew.
func TestScanMovesNoCounter(t *testing.T) {
	d, _ := open(t)
	if err := d.TxFor("acme", func(*Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	was, err := d.SeqFor("acme")
	if err != nil {
		t.Fatal(err)
	}
	addScan(t, d, "acme", scanOf("1"))
	if err := d.TakeScanIssue("acme", scanIssues(t, d, "acme")[0].ID, "finding", "F-001-x"); err != nil {
		t.Fatal(err)
	}
	if now, err := d.SeqFor("acme"); err != nil || now != was {
		t.Errorf("counter %d, was %d, %v", now, was, err)
	}
}

// The write holds the database's one write lock, and everybody else's save
// waits 5 seconds for it at most: a fifth of the most assets a file may have
// takes well under a fifth of that.
func TestAddScanLarge(t *testing.T) {
	d, _ := open(t)
	var res scan.Result
	res.Tool, res.Assets = "nessus", 50000
	for i := range 100 {
		is := scan.Issue{Key: fmt.Sprint(i), Title: "t", Severity: "low"}
		for j := range 500 {
			is.Assets = append(is.Assets, finding.Asset{Host: fmt.Sprintf("host-%d.internal.example.test", j*7919%500), Port: "443", Note: "192.0.2.1"})
		}
		res.Issues = append(res.Issues, is)
	}
	best := time.Hour
	for i := range 3 {
		start := time.Now()
		if im := addScan(t, d, fmt.Sprint("eng", i), res); im.NewAssets != 50000 {
			t.Fatalf("%+v", im)
		}
		best = min(best, time.Since(start))
	}
	t.Logf("50,000 assets in %v", best)
	if best > raceScale*500*time.Millisecond {
		t.Errorf("50,000 assets took %v", best)
	}
}
