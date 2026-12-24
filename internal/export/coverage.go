package export

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/wstg"
)

// covered reports whether the report has the chapter of the test coverage: a
// test has a state.
func (in Input) covered() bool { return len(in.Coverage.Tests) > 0 }

// CoverageRows are the tests that have a state, each with those of its findings
// that this report has, in the report's order: a reader learns of no other.
func (in Input) CoverageRows() []store.CoverageRow {
	numbers := in.Numbers()
	out := make([]store.CoverageRow, 0, len(in.Coverage.Tests))
	for _, r := range in.Coverage.Tests {
		ids := []string{} // [] in JSON too, never null
		for _, id := range r.Findings {
			if _, ok := numbers[id]; ok {
				ids = append(ids, id)
			}
		}
		slices.SortFunc(ids, func(a, b string) int { return numbers[a] - numbers[b] })
		r.Findings = ids
		out = append(out, r)
	}
	return out
}

// coverageDoc is the coverage as a script reads it, nil when no test has a
// state.
func (in Input) coverageDoc() any {
	if !in.covered() {
		return nil
	}
	return map[string]any{"wstg": in.Coverage.WSTG, "tests": in.CoverageRows()}
}

// coverageBody is the chapter of the test coverage without its heading: the
// guide with its licence, how many tests of each of the guide's chapters have
// which state, and then the tests that have one, under their chapters: the counts
// say how many have none. The findings are named by their numbers in this
// report. With columns the tables have widths, in percent of the line: those of
// the guide's chapters stand below each other, so theirs are the same.
func (in Input) coverageBody(columns bool) string {
	var b strings.Builder
	head := func(widths [5]int, words ...Word) {
		b.WriteString(`<table class="rp-coverage">`)
		if columns {
			b.WriteString("<colgroup>")
			for _, w := range widths {
				fmt.Fprintf(&b, `<col width="%d%%" />`, w)
			}
			b.WriteString("</colgroup>")
		}
		b.WriteString("<thead><tr>")
		for _, w := range words {
			b.WriteString("<th>" + esc(in.t(w)) + "</th>")
		}
		b.WriteString("</tr></thead><tbody>\n")
	}
	rows := map[string]store.CoverageRow{}
	tests := [5]int{19, 41, 17, 11, 12}
	for _, r := range in.CoverageRows() {
		rows[r.Test] = r
		if r.Note != "" { // the names share their room with the notes
			tests = [5]int{19, 27, 17, 11, 26}
		}
	}
	b.WriteString("<p>" + esc(wstg.Credit) + "</p>\n")
	head([5]int{44, 11, 12, 15, 18}, wCovChapter, wCovTests, coverageKey(store.CoverageTested), coverageKey(store.CoverageNotTested), coverageKey(store.CoverageNotApplicable))
	for _, c := range wstg.Chapters() {
		n := map[string]int{}
		for _, t := range c.Tests {
			n[rows[t.ID].State]++
		}
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>\n", esc(c.Name), len(c.Tests),
			n[store.CoverageTested], n[store.CoverageNotTested], n[store.CoverageNotApplicable])
	}
	b.WriteString("</tbody></table>\n")

	numbers := in.Numbers()
	for _, c := range wstg.Chapters() {
		open := false
		for _, t := range c.Tests {
			r, ok := rows[t.ID]
			if !ok {
				continue
			}
			if !open {
				open = true
				b.WriteString("<h2>" + esc(c.Name) + "</h2>\n")
				head(tests, wCovID, wCovTest, wCovState, wCovFindings, wCovNote)
			}
			var of []string
			for _, id := range r.Findings {
				of = append(of, strconv.Itoa(numbers[id]))
			}
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n", esc(t.ID), esc(t.Name), esc(in.t(coverageKey(r.State))), strings.Join(of, ", "), esc(r.Note))
		}
		if open {
			b.WriteString("</tbody></table>\n")
		}
	}
	return b.String()
}

// coverageChapter is the chapter in the report's structure.
func (in Input) coverageChapter(b *strings.Builder) {
	in.Chapters()[3].write(b)
	b.WriteString(in.coverageBody(true))
}
