package export

import (
	"strings"
	"testing"
)

// Every format has the tables that the finding's page has: up to 50,000 cells
// in one text, and past them the table as it was typed.
func TestTableCellsInEveryFormat(t *testing.T) {
	table := func(rows int) string { // 250 columns, rows with the head
		return strings.Repeat("|", 251) + "\n" + strings.Repeat("-|", 250) + "\n" + strings.Repeat("x\n", rows-1)
	}
	for rows, tables := range map[int]int{200: 1, 201: 0} {
		for format, x := range everyFormat(t, table(rows)) {
			if n := strings.Count(x, "<table>"); n != tables {
				t.Errorf("%d rows, %s: %d tables, want %d", rows, format, n, tables)
			}
			if n := strings.Count(x, "x\n"); tables == 0 && n != rows-2 { // and the last one, at the end
				t.Errorf("%d rows, %s: %d lines as typed", rows, format, n)
			}
		}
		if n := strings.Count(mdToJira(table(rows)), "|| ||"); (n > 0) != (tables > 0) {
			t.Errorf("%d rows, Jira: %d cells of a head", rows, n)
		}
	}
}
