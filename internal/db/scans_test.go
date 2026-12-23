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

// Several issues are linked to one finding, all or none.
func TestTakeScanIssues(t *testing.T) {
	d, _ := open(t)
	addScan(t, d, "acme", scanOf("1", "2", "3"))
	addScan(t, d, "beta", scanOf("1"))
	l := scanIssues(t, d, "acme")
	for name, other := range map[string]int64{"unknown": 999, "another engagement's": scanIssues(t, d, "beta")[0].ID} {
		if err := d.TakeScanIssues("acme", []int64{l[0].ID, other}, "finding", "F-001-x"); !errors.Is(err, ErrNotFound) {
			t.Errorf("with an %s one: %v", name, err)
		}
	}
	if !slices.Equal(scanIssues(t, d, "acme"), l) || count(t, d, "scan_assets WHERE taken <> 0") != 0 {
		t.Fatalf("something is linked: %+v", scanIssues(t, d, "acme"))
	}
	if err := d.TakeScanIssues("acme", []int64{l[0].ID, l[2].ID}, "finding", "F-001-x"); err != nil {
		t.Fatal(err)
	}
	l = scanIssues(t, d, "acme")
	if l[0].Ref != "F-001-x" || l[1].State != "new" || l[2].Ref != "F-001-x" || l[2].State != "finding" || count(t, d, "scan_assets WHERE taken <> 0") != 4 {
		t.Errorf("%+v", l)
	}
}

// A lead and the link of its issue are one write; the link goes on to the
// finding made of the lead.
func TestLeadScanIssue(t *testing.T) {
	d, _ := open(t)
	addScan(t, d, "acme", scanOf("1", "2"))
	addScan(t, d, "beta", scanOf("1"))
	id := scanIssues(t, d, "acme")[0].ID
	lead := Note{Eng: "acme", Title: "Issue 1", Host: "a.example.test", Author: "alice", State: "open", Severity: "medium"}
	ref := func(num int) string { return fmt.Sprintf("L-%03d", num) }
	for name, other := range map[string]int64{"unknown": 999, "another engagement's": scanIssues(t, d, "beta")[0].ID} {
		if _, err := d.LeadScanIssue(other, lead, []string{"x"}, ref); !errors.Is(err, ErrNotFound) || count(t, d, "board_notes") != 0 || count(t, d, "board_messages") != 0 {
			t.Errorf("%s: %v, %d leads", name, err, count(t, d, "board_notes"))
		}
	}
	num, err := d.LeadScanIssue(id, lead, []string{"first", "second"}, ref)
	if err != nil || num != 1 {
		t.Fatal(num, err)
	}
	n, err := d.Note("acme", 1)
	if err != nil || n.Title != "Issue 1" || n.Severity != "medium" || n.State != "open" || n.Replies != 1 || n.Created == "" {
		t.Errorf("the lead %+v, %v", n, err)
	}
	if is, _ := d.ScanIssue("acme", id); is.State != "lead" || is.Ref != "L-001" || count(t, d, "scan_assets WHERE taken <> 0") != 2 {
		t.Errorf("the issue %+v", is)
	}
	more := scanOf("1")
	more.Issues[0].Assets = append(more.Issues[0].Assets, finding.Asset{Host: "c.example.test"})
	addScan(t, d, "acme", more)
	for eng, want := range map[string]int{"acme": 3, "beta": 0} {
		if as, err := d.ScanAssetsOf(eng, "L-001", 0); err != nil || len(as) != want {
			t.Errorf("%s: the assets %+v, %v", eng, as, err)
		}
	}
	if as, err := d.ScanAssetsOf("acme", "L-001", 1); err != nil || len(as) != 1 {
		t.Errorf("one asset: %+v, %v", as, err)
	}
	if err := d.MoveScanRef("beta", "L-001", "F-001-x"); err != nil {
		t.Fatal(err)
	}
	if is, _ := d.ScanIssue("acme", id); is.State != "lead" || is.Fresh != 1 {
		t.Errorf("moved by another engagement: %+v", is)
	}
	if err := d.MoveScanRef("acme", "L-001", "F-001-x"); err != nil {
		t.Fatal(err)
	}
	if is, _ := d.ScanIssue("acme", id); is.State != "finding" || is.Ref != "F-001-x" || is.Fresh != 0 || count(t, d, "scan_assets WHERE taken <> 0") != 3 {
		t.Errorf("after the move: %+v", is)
	}
}

// Skipped issues stay skipped when their file comes again; a taken one cannot
// be skipped, but one whose finding is gone can.
func TestSkipScanIssues(t *testing.T) {
	d, _ := open(t)
	addScan(t, d, "acme", scanOf("1", "2", "3"))
	l := scanIssues(t, d, "acme")
	if err := d.TakeScanIssue("acme", l[1].ID, "finding", "F-001-issue-2"); err != nil {
		t.Fatal(err)
	}
	states := func() (out string) {
		for _, is := range scanIssues(t, d, "acme") {
			out += is.State + " "
		}
		return out
	}
	skip := func(want int, on bool, gone []int64, ids ...int64) {
		t.Helper()
		if n, err := d.SkipScanIssues("acme", ids, gone, on); err != nil || n != want {
			t.Fatalf("skip %v of %v: %d, want %d, %v", on, ids, n, want, err)
		}
	}
	skip(1, true, nil, l[0].ID, l[1].ID, 999)
	if s := states(); s != "skipped finding new " {
		t.Fatalf("skipped: %s", s)
	}
	skip(0, true, nil, l[0].ID)
	more := scanOf("1")
	more.Issues[0].Assets = append(more.Issues[0].Assets, finding.Asset{Host: "c.example.test"})
	addScan(t, d, "acme", more)
	if is := scanIssues(t, d, "acme")[0]; is.State != "skipped" || is.Assets != 3 || is.Fresh != 0 {
		t.Errorf("the file again: %+v", is)
	}
	skip(1, false, nil, l[0].ID, l[1].ID, l[2].ID)
	if s := states(); s != "new finding new " {
		t.Errorf("unskipped: %s", s)
	}
	skip(1, true, []int64{l[1].ID}, l[1].ID)
	if is := scanIssues(t, d, "acme")[1]; is.State != "skipped" || is.Ref != "" || is.Fresh != 0 {
		t.Errorf("one whose finding is gone: %+v", is)
	}
	if n := count(t, d, "scan_assets WHERE taken <> 0"); n != 0 {
		t.Errorf("%d assets are taken still", n)
	}
}

// An issue can be without an asset: one that loses its last has none again.
func TestDropScanLastAsset(t *testing.T) {
	d, _ := open(t)
	bare := scanOf("1")
	bare.Issues[0].Assets, bare.Assets = nil, 0
	addScan(t, d, "acme", bare)
	im := addScan(t, d, "acme", scanOf("1"))
	if l := scanIssues(t, d, "acme"); len(l) != 1 || l[0].Assets != 2 {
		t.Fatalf("both files: %+v", l)
	}
	if err := d.DropScan("acme", im.ID, nil); err != nil {
		t.Fatal(err)
	}
	if l := scanIssues(t, d, "acme"); len(l) != 1 || l[0].Assets != 0 {
		t.Errorf("after the second: %+v", l)
	}
}

// A link names the assets the finding has; the others are new to it. It does
// not reach a lead, a skipped issue or another engagement.
func TestLinkScans(t *testing.T) {
	d, _ := open(t)
	addScan(t, d, "acme", scanOf("1", "2", "3"))
	addScan(t, d, "beta", scanOf("1"))
	l := scanIssues(t, d, "acme")
	if _, err := d.SkipScanIssues("acme", []int64{l[1].ID}, nil, true); err != nil {
		t.Fatal(err)
	}
	if err := d.TakeScanIssue("acme", l[2].ID, "lead", "L-001"); err != nil {
		t.Fatal(err)
	}
	links := func(ref string, has ...finding.Asset) (out []ScanLink) {
		for _, is := range append(scanIssues(t, d, "acme"), scanIssues(t, d, "beta")...) {
			out = append(out, ScanLink{ID: is.ID, Ref: ref, Has: has})
		}
		return out
	}
	want := func(ref string, fresh int) {
		t.Helper()
		l := scanIssues(t, d, "acme")
		if l[0].State != "finding" || l[0].Ref != ref || l[0].Fresh != fresh || l[1].State != "skipped" || l[1].Ref != "" || l[2].State != "lead" || l[2].Ref != "L-001" || l[2].Fresh != 0 {
			t.Errorf("%+v", l)
		}
		if b := scanIssues(t, d, "beta"); b[0].State != "new" {
			t.Errorf("another engagement's %+v", b)
		}
	}
	if err := d.LinkScans("acme", links("F-001-x", finding.Asset{Host: " A.example.TEST", Port: "443", Note: "other"}, finding.Asset{Host: "z"})); err != nil {
		t.Fatal(err)
	}
	want("F-001-x", 1)
	// to another finding: what the first had does not count
	if err := d.LinkScans("acme", links("F-002-x")); err != nil {
		t.Fatal(err)
	}
	want("F-002-x", 2)
}

// The newest import takes back what it brought and nobody took.
func TestDropScan(t *testing.T) {
	d, _ := open(t)
	first := addScan(t, d, "acme", scanOf("1", "2", "3"))
	was := scanIssues(t, d, "acme")
	drop := func(im ScanImport, gone ...int64) {
		t.Helper()
		if err := d.DropScan("acme", im.ID, gone); err != nil {
			t.Fatal(err)
		}
	}
	take := func(id int64) {
		t.Helper()
		if err := d.TakeScanIssue("acme", id, "finding", "F-001-x"); err != nil {
			t.Fatal(err)
		}
	}
	file := func(host string) scan.Result {
		res := scanOf("1", "2", "3", "4", "5", "6")
		for i := range res.Issues {
			res.Issues[i].Assets = append(res.Issues[i].Assets, finding.Asset{Host: host})
		}
		return res
	}

	second := addScan(t, d, "acme", file("c.example.test"))
	if err := d.DropScan("acme", first.ID, nil); !errors.Is(err, ErrScanNotNewest) {
		t.Errorf("the older import: %v", err)
	}
	if im, err := d.ScanImport("acme", second.ID); err != nil || im != second {
		t.Errorf("one import: %+v, %v", im, err)
	}
	drop(second)
	if l := scanIssues(t, d, "acme"); !slices.Equal(l, was) || count(t, d, "scan_assets") != 6 {
		t.Errorf("not as before the import: %+v", l)
	}
	if _, err := d.ScanImport("acme", second.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed import: %v", err)
	}
	if err := d.DropScan("acme", second.ID, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}

	// neither an import's number nor an issue's comes back: a page that was
	// drawn before names no other one
	take(was[1].ID)
	third := addScan(t, d, "acme", file("c.example.test"))
	l := scanIssues(t, d, "acme")
	if third.ID <= second.ID || len(l) != 6 || l[3].ID <= was[2].ID+3 {
		t.Errorf("import %d after %d, issues %+v", third.ID, second.ID, l)
	}
	take(was[0].ID)
	take(l[3].ID)
	take(l[5].ID)
	if _, err := d.SkipScanIssues("acme", []int64{l[4].ID, was[2].ID}, nil, true); err != nil {
		t.Fatal(err)
	}
	drop(third, l[5].ID) // its finding is gone, so it is as good as new
	l = scanIssues(t, d, "acme")
	if len(l) != 4 {
		t.Fatalf("after it: %+v", l)
	}
	for i, want := range []struct {
		state         string
		assets, fresh int
	}{
		{"finding", 3, 0}, // taken with the import's host
		{"finding", 2, 0}, // taken before it: the host it brought was free
		{"skipped", 2, 0},
		{"finding", 3, 0}, // the import's own, taken meanwhile
	} {
		if is := l[i]; is.State != want.state || is.Assets != want.assets || is.Fresh != want.fresh {
			t.Errorf("issue %d: %+v, want %+v", i, is, want)
		}
	}
	if n := count(t, d, "scan_assets"); n != 10 {
		t.Errorf("%d assets are left", n)
	}
	drop(first)
	if l := scanIssues(t, d, "acme"); len(l) != 3 || count(t, d, "scan_imports") != 0 || count(t, d, "scan_assets") != 8 {
		t.Errorf("without any import: %+v", l)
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
	theirs, err := d.ScanImports("beta")
	if err != nil || len(theirs) != 1 {
		t.Fatal(theirs, err)
	}
	_, merr := d.ScanImport("acme", theirs[0].ID)
	for name, err := range map[string]error{"issue": ierr, "assets": aerr, "take": d.TakeScanIssue("acme", id, "finding", "F-001-x"),
		"import": merr, "drop": d.DropScan("acme", theirs[0].ID, []int64{id})} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s of another engagement: %v", name, err)
		}
	}
	if n, err := d.SkipScanIssues("acme", []int64{id}, []int64{id}, true); err != nil || n != 0 {
		t.Errorf("skip of another engagement: %d, %v", n, err)
	}
	if now := scanIssues(t, d, "beta"); now[0] != b[0] {
		t.Errorf("beta's issue changed: %+v", now[0])
	}
	var taken int
	if err := d.QueryRow("SELECT count(*) FROM scan_assets WHERE taken <> 0").Scan(&taken); err != nil || taken != 0 {
		t.Errorf("%d assets taken, %v", taken, err)
	}
	// an import of another engagement in between does not make one old
	mine, err := d.ScanImports("acme")
	if err != nil || len(mine) != 1 {
		t.Fatal(mine, err)
	}
	if err := d.DropScan("acme", mine[0].ID, nil); err != nil {
		t.Errorf("acme's newest: %v", err)
	}
	if now := scanIssues(t, d, "beta"); len(now) != 1 || now[0] != b[0] || count(t, d, "scan_assets") != 2 {
		t.Errorf("beta after acme's was removed: %+v", now)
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
	if n, err := d.SkipScanIssues("acme", []int64{scanIssues(t, d, "acme")[0].ID}, nil, true); !errors.Is(err, ErrArchived) || n != 0 {
		t.Errorf("skip: %d, %v", n, err)
	}
	if l, _ := d.ScanImports("acme"); !errors.Is(d.DropScan("acme", l[0].ID, nil), ErrArchived) {
		t.Error("an import is removed")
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
	id := scanIssues(t, d, "acme")[0].ID
	if _, err := d.SkipScanIssues("acme", []int64{id}, nil, true); err != nil {
		t.Fatal(err)
	}
	if err := d.TakeScanIssue("acme", id, "finding", "F-001-x"); err != nil {
		t.Fatal(err)
	}
	if err := d.DropScan("acme", addScan(t, d, "acme", scanOf("1", "2")).ID, nil); err != nil {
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
	best, drop := time.Hour, time.Hour
	for i := range 3 {
		start := time.Now()
		im := addScan(t, d, fmt.Sprint("eng", i), res)
		if im.NewAssets != 50000 {
			t.Fatalf("%+v", im)
		}
		best = min(best, time.Since(start))
		// and to take them back: half as an import's own, half as hosts it
		// brought to issues that were there
		if _, err := d.Exec("UPDATE scan_issues SET import = 0 WHERE eng = ? AND id % 2 = 0", im.Eng); err != nil {
			t.Fatal(err)
		}
		start = time.Now()
		if err := d.DropScan(im.Eng, im.ID, nil); err != nil || count(t, d, "scan_assets") != 0 {
			t.Fatalf("removed: %v, %d assets left", err, count(t, d, "scan_assets"))
		}
		drop = min(drop, time.Since(start))
	}
	t.Logf("50,000 assets in %v, removed in %v", best, drop)
	if best > raceScale*500*time.Millisecond || drop > raceScale*500*time.Millisecond {
		t.Errorf("50,000 assets took %v, their removal %v", best, drop)
	}
}
