package web

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// A table right under a compact panel's head fills the panel: without flush
// it takes the panel's margin and, being as wide as the panel, leaves it on
// the right.
func TestPanelTablesAreFlush(t *testing.T) {
	ents, err := os.ReadDir("templates")
	if err != nil {
		t.Fatal(err)
	}
	table := regexp.MustCompile(`class="panel compact[^>]*>\s*<div class="panelhead">[^\n]*\n\s*<table class="([^"]*)"`)
	seen := 0
	for _, en := range ents {
		b, err := os.ReadFile("templates/" + en.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range table.FindAllStringSubmatch(string(b), -1) {
			seen++
			if !strings.Contains(" "+m[1]+" ", " flush ") {
				t.Errorf("%s: the table %q is not flush", en.Name(), m[1])
			}
		}
	}
	if seen < 8 {
		t.Fatalf("only %d tables found", seen)
	}
}

// A table's last row has no bottom line, row headers (the CVSS reasons'
// Metric column) included, and row headers use the rows' soft line.
func TestTableLastRowNoBorder(t *testing.T) {
	e := setup(t)
	css := e.do(t, "dora", "GET", "/static/style.css", nil, nil).Body.String()
	for _, want := range []string{".table tbody tr:last-child > * { border-bottom: 0; }", ".reasons-view tbody th { border-bottom-color: var(--line-soft); }"} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}
