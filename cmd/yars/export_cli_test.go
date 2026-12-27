package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// marking makes the data folder's confluence destination (an HTML file) one
// that marks its findings reported: a file destination does only when its
// file says so.
func marking(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "confluence.yaml"),
		[]byte("name: Confluence HTML\ntype: confluence\nstatuses: [complete]\nmark_reported: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// yars init's destinations make files, and a file marks nothing reported
// unless its own file says so (Q7): neither example says mark_reported:
// true, and --mark on them says that nothing was marked.
func TestExportCLIFileDestinationDoesNotMark(t *testing.T) {
	dir := exportFixture2(t)
	for name, want := range map[string]string{"docx.yaml": "mark_reported: false\n", "confluence.yaml": "type: confluence\n"} {
		b, err := os.ReadFile(filepath.Join(dir, ".yars", "exporters", name))
		if err != nil || strings.Contains(string(b), "mark_reported: true\n") || !strings.Contains(string(b), want) {
			t.Fatalf("%s: %v\n%s", name, err, b)
		}
	}
	d := openDB(t, dir)
	out := filepath.Join(t.TempDir(), "r.html")
	var log bytes.Buffer
	code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "--mark", "--as", "dora", "acme", "F-001"}, &log)
	if code != 0 || err != nil || !strings.Contains(log.String(), "not marked: confluence has mark_reported off\n") || strings.Contains(log.String(), "marked reported") {
		t.Fatalf("code %d err %v: %s", code, err, log.String())
	}
	if s, _ := d.State("acme", "F-001"); s.Status != "complete" {
		t.Fatalf("F-001 is %s", s.Status)
	}
	// the same destination with mark_reported: true marks
	marking(t, dir)
	log.Reset()
	code, err = cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "--force", "--mark", "--as", "dora", "acme", "F-001"}, &log)
	if code != 0 || err != nil || !strings.Contains(log.String(), "marked reported F-001") || strings.Contains(log.String(), "not marked") {
		t.Fatalf("with mark_reported: true: code %d err %v: %s", code, err, log.String())
	}
	if s, _ := d.State("acme", "F-001"); s.Status != "reported" {
		t.Fatalf("F-001 is %s", s.Status)
	}
}

// A data destination needs no pandoc: yars export writes its file.
func TestExportCLIDataDestination(t *testing.T) {
	dir := exportFixture2(t)
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "tracker.yaml"), []byte("name: Tracker\ntype: data\nformat: sarif\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "acme.sarif")
	var log bytes.Buffer
	if code, err := cmdExport([]string{"--data", dir, "--exporter", "tracker", "--out", out, "acme"}, &log); code != 0 || err != nil {
		t.Fatalf("code %d err %v: %s", code, err, log.String())
	}
	b, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(b), `"yars/v1": "acme/F-001"`) || strings.Contains(string(b), "F-002") {
		t.Fatalf("%v\n%s", err, b)
	}
}

// exportFixture is a data folder with engagement acme: F-001 complete,
// F-002 draft; dora is a director and bob a reviewer. Its confluence
// destination marks reported (marking).
func exportFixture(t *testing.T) string {
	t.Helper()
	dir := exportFixture2(t)
	marking(t, dir)
	return dir
}

// exportFixture2 is exportFixture with the destinations as yars init wrote
// them.
func exportFixture2(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := cmdInit([]string{dir}); err != nil {
		t.Fatal(err)
	}
	d := openDB(t, dir)
	d.AddUser(config.User{Username: "dora", Role: "director"})
	d.AddUser(config.User{Username: "bob", Role: "reviewer"})
	r, _ := gitrepo.Open(dir)
	st := store.New(r, config.Default(), d)
	a := gitrepo.Author{Name: "t", Email: "t@t"}
	st.CreateEngagement(store.Engagement{ID: "acme", Name: "ACME"}, a)
	st.CreateFinding("acme", "SQL injection", a)
	st.CreateFinding("acme", "Open redirect", a)
	if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-001", db.State{Status: "complete"}) }); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A finding that could not be marked reported makes the command fail (exit
// 1), after the export is written and the others are marked (backlog, M8).
func TestExportCLIMarkFailureExits1(t *testing.T) {
	dir := exportFixture(t)
	d := openDB(t, dir)
	for _, when := range []string{"INSERT", "UPDATE"} { // the database refuses the mark
		if _, err := d.Exec("CREATE TRIGGER boom" + when + " BEFORE " + when + " ON finding_state WHEN NEW.status = 'reported' BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "r.html")
	var log bytes.Buffer
	code, _ := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "--mark", "--as", "dora", "acme", "F-001-sql-injection"}, &log)
	if code != 1 || !strings.Contains(log.String(), "not marked F-001") {
		t.Fatalf("code %d: %s", code, log.String())
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal("the export was not written")
	}
}

// Named findings leave YARS only when finished, as on the website (R10): a
// draft named on the command line is refused (found in the M34 triage).
func TestExportCLINamedDraftRefused(t *testing.T) {
	dir := exportFixture(t)
	out := filepath.Join(t.TempDir(), "r.html")
	var log bytes.Buffer
	code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "acme", "F-001", "F-002"}, &log)
	if code != 2 || err == nil || err.Error() != "F-002 is draft: only complete and reported findings are exported" {
		t.Fatalf("code %d err %v", code, err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("exported anyway")
	}
}

// A named finding must be one the exporter takes, as on the website: a
// reported finding is refused by an exporter of complete findings.
func TestExportCLINamedOutsideStatuses(t *testing.T) {
	dir := exportFixture(t)
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "done.yaml"), []byte("name: Done\ntype: confluence\nstatuses: [complete]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d := openDB(t, dir)
	if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-001", db.State{Status: "reported"}) }); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "r.html")
	var log bytes.Buffer
	code, err := cmdExport([]string{"--data", dir, "--exporter", "done", "--out", out, "acme", "F-001"}, &log)
	if code != 2 || err == nil || err.Error() != "F-001 is reported: done exports complete findings only" {
		t.Fatalf("code %d err %v", code, err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("exported anyway")
	}
}

// An exporter whose file does not load says why, not "unknown exporter"
// (backlog, M8).
func TestExportCLIBrokenExporter(t *testing.T) {
	dir := exportFixture(t)
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "word.yaml"), []byte("type: pandoc\nformat: \"docx;rm\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	code, err := cmdExport([]string{"--data", dir, "--exporter", "word", "acme"}, &log)
	if code != 2 || err == nil || !strings.HasPrefix(err.Error(), "word.yaml: ") || strings.Contains(err.Error(), "unknown exporter") {
		t.Fatalf("code %d err %v", code, err)
	}
	if _, err := cmdExport([]string{"--data", dir, "--exporter", "nope", "acme"}, &log); err == nil || err.Error() != `unknown exporter "nope"` {
		t.Fatalf("a missing exporter: %v", err)
	}
}

// A named finding is found by its folder, ID or number; a name that matches
// none is an error that lists it, not silently dropped (backlog, M8).
func TestExportCLIUnknownFinding(t *testing.T) {
	dir := exportFixture(t)
	out := filepath.Join(t.TempDir(), "r.html")
	var log bytes.Buffer
	code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "acme", "F-001", "nope", "F-009"}, &log)
	if code != 2 || err == nil || err.Error() != "no finding matches nope, F-009" {
		t.Fatalf("code %d err %v", code, err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("exported anyway")
	}
	for _, name := range []string{"F-001", "1", "F-001-sql-injection"} {
		out := filepath.Join(t.TempDir(), "r.html") // a file that is there is not replaced
		if code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "acme", name}, &log); code != 0 || err != nil {
			t.Errorf("%s: code %d err %v", name, code, err)
		}
	}
}

// yars export of all findings writes no file when one of them cannot be read, and
// names it: it may be a finished one. The findings named are a choice.
func TestExportCLIUnreadableFinding(t *testing.T) {
	dir := exportFixture2(t)
	writeTestFile(t, filepath.Join(dir, "engagements", "acme", "findings", "F-002-open-redirect", "finding.md"), "---\n: [\n---\n")
	for _, c := range []struct {
		names []string
		code  int
		why   string
	}{{nil, 1, "acme/F-002-open-redirect: cannot be read: "}, {[]string{"F-002"}, 2, "acme/F-002-open-redirect: cannot be read: "}, {[]string{"F-001"}, 0, ""}} {
		out := filepath.Join(t.TempDir(), "r.html")
		var log bytes.Buffer
		code, err := cmdExport(append([]string{"--data", dir, "--exporter", "confluence", "--out", out, "acme"}, c.names...), &log)
		if code != c.code || (err != nil) != (c.why != "") || err != nil && !strings.HasPrefix(err.Error(), c.why) {
			t.Errorf("%v: code %d err %v: %s", c.names, code, err, log.String())
		}
		if _, err := os.Stat(out); (err == nil) != (c.why == "") {
			t.Errorf("%v: the file: %v", c.names, err)
		}
	}
}

// Flags go before the engagement: one after it is refused, not taken for
// a finding (backlog, M8).
func TestExportCLIFlagAfterEngagement(t *testing.T) {
	dir := exportFixture(t)
	var log bytes.Buffer
	code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "acme", "F-001-sql-injection", "--out", "x.html"}, &log)
	if code != 2 || err == nil || !strings.Contains(err.Error(), `flags go before the engagement; "--out" is after it`) {
		t.Fatalf("code %d err %v", code, err)
	}
}

// --mark and --as are checked before anything is exported: a mistake in
// them (no account, an unknown one, one that is not a director's) writes
// nothing (backlog, M8).
func TestExportCLIMarkCheckedFirst(t *testing.T) {
	dir := exportFixture(t)
	out := filepath.Join(t.TempDir(), "r.html")
	for _, args := range [][]string{{"--mark"}, {"--mark", "--as", "nobody"}, {"--mark", "--as", "bob"}} {
		var log bytes.Buffer
		all := append(append([]string{"--data", dir, "--exporter", "confluence", "--out", out}, args...), "acme", "F-001-sql-injection")
		if code, err := cmdExport(all, &log); code != 2 || err == nil || !strings.Contains(err.Error(), "--as") {
			t.Errorf("%v: code %d err %v", args, code, err)
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("%v: the export was written", args)
		}
	}
}
