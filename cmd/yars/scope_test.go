package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeScope writes the scope lists of acme as a hand could.
func writeScope(t *testing.T, dir, body string) {
	t.Helper()
	p := filepath.Join(dir, "engagements", "acme", "report", "scope.yaml")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, p, body)
}

// writeCoverage writes the test coverage of acme as a hand could.
func writeCoverage(t *testing.T, dir, body string) {
	t.Helper()
	p := filepath.Join(dir, "engagements", "acme", "report", "coverage.yaml")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, p, body)
}

// yars export prints the test coverage with the numbers of the findings it has,
// and stops at a file it cannot read, in words that hold nothing of it.
func TestExportCLICoverage(t *testing.T) {
	dir := exportFixture2(t)
	export := func() (string, int, error) {
		out := filepath.Join(t.TempDir(), "r.html")
		code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "acme"}, io.Discard)
		b, _ := os.ReadFile(out)
		return string(b), code, err
	}
	// F-002 is a draft
	writeCoverage(t, dir, "wstg: \"4.2\"\ntests:\n  - test: WSTG-INFO-01\n    state: tested\n    note: by hand\n    findings: [F-002, F-001]\n")
	if b, code, err := export(); code != 0 || err != nil || !strings.Contains(b, "<h1>Test coverage</h1>") || !strings.Contains(b, "<td>Tested</td><td>1</td><td>by hand</td>") || strings.Contains(b, "F-002") {
		t.Errorf("code %d err %v:\n%s", code, err, b)
	}
	writeCoverage(t, dir, "tests: marker7q\n")
	if b, code, err := export(); code != 1 || err == nil || !strings.Contains(err.Error(), "engagement acme: ") || !strings.Contains(err.Error(), "report/coverage.yaml does not load") || strings.Contains(err.Error(), "marker7q") || b != "" {
		t.Errorf("a broken file: code %d err %v %q", code, err, b)
	}
}

// yars export prints the targets, and stops at a file it cannot read, in words
// that hold nothing of it.
func TestExportCLITargets(t *testing.T) {
	dir := exportFixture2(t)
	export := func() (string, int, error) {
		out := filepath.Join(t.TempDir(), "r.html")
		code, err := cmdExport([]string{"--data", dir, "--exporter", "confluence", "--out", out, "acme"}, io.Discard)
		b, _ := os.ReadFile(out)
		return string(b), code, err
	}
	writeScope(t, dir, "targets:\n  - target: app.example\n    note: production\n")
	if b, code, err := export(); code != 0 || err != nil || !strings.Contains(b, "<h1>Targets</h1>") || !strings.Contains(b, "<tr><td>app.example</td><td>production</td></tr>") {
		t.Errorf("code %d err %v:\n%s", code, err, b)
	}
	writeScope(t, dir, "targets: marker7q\n")
	if b, code, err := export(); code != 1 || err == nil || !strings.Contains(err.Error(), "engagement acme: ") || !strings.Contains(err.Error(), "report/scope.yaml does not load") || strings.Contains(err.Error(), "marker7q") || b != "" {
		t.Errorf("a broken file: code %d err %v %q", code, err, b)
	}
}
