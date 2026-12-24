package export

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/wstg"
)

var columnsTag = regexp.MustCompile(`<colgroup>.*?</colgroup>`)

// withoutColumns is HTML without the widths of its tables' columns.
func withoutColumns(x string) string { return columnsTag.ReplaceAllString(x, "") }

// The tables of the guide's chapters stand below each other: their columns have
// the same widths in the PDF, in Word and in the preview, whatever a table holds.
func TestCoverageColumns(t *testing.T) {
	in := coveredInput(t)
	in.Coverage.Tests[0].Note = longText
	chapters := len(wstg.Chapters())
	same := func(what string, got []string) {
		t.Helper()
		if len(got) != 1+chapters || got[1] == "" || len(slices.Compact(slices.Clone(got[1:]))) != 1 {
			t.Errorf("the columns %s:\n%s", what, strings.Join(got, "\n"))
		}
	}
	_, preview, _ := strings.Cut(Preview(in), `<h1 id="rp-coverage">`)
	same("in the preview", columnsTag.FindAllString(preview, -1))

	_, tex, _ := strings.Cut(themeTeX(t, t.TempDir(), Report(in)), "Test coverage}")
	var widths []string
	for _, table := range strings.Split(tex, `\begin{longtable}`)[1:] {
		widths = append(widths, strings.Join(regexp.MustCompile(`\\real\{[0-9.]+\}`).FindAllString(table, -1), " "))
	}
	same("in the PDF", widths[:min(len(widths), 1+chapters)])

	doc := wordParts(t, in)["word/document.xml"]
	_, doc, _ = strings.Cut(doc[strings.LastIndex(doc, "Test coverage"):], "<w:tbl>")
	grids := regexp.MustCompile(`(?s)<w:tblGrid>.*?</w:tblGrid>`).FindAllString(doc, -1)
	same("in Word", grids[:min(len(grids), 1+chapters)])
}

// Without a note in the whole chapter its column leaves the room to the names of
// the tests. The widths are the whole line in both cases.
func TestCoverageColumnsWithoutNotes(t *testing.T) {
	in := coveredInput(t)
	with := columnsTag.FindAllString(Report(in), -1)
	for i := range in.Coverage.Tests {
		in.Coverage.Tests[i].Note = ""
	}
	without := columnsTag.FindAllString(Report(in), -1)
	if len(with) < 2 || len(without) < 2 || with[1] == without[1] {
		t.Fatalf("with notes %v\nwithout %v", with, without)
	}
	for _, x := range []string{with[0], with[1], without[1]} {
		sum := 0
		for _, m := range regexp.MustCompile(`width="(\d+)%"`).FindAllStringSubmatch(x, -1) {
			var n int
			fmt.Sscan(m[1], &n)
			sum += n
		}
		if sum != 100 {
			t.Errorf("%d %% in %s", sum, x)
		}
	}
}

// The name of a table is on the page where the table begins, wherever on a page
// that is.
func TestPDFTableKeepsItsName(t *testing.T) {
	if _, err := exec.LookPath("pdftotext"); err != nil {
		t.Skip("pdftotext not installed")
	}
	const n = 60
	var b strings.Builder
	for i := range n {
		b.WriteString(strings.Repeat("<p>line</p>\n", i%11))
		// every other one has a first row of many lines
		fmt.Fprintf(&b, "<h2>Name%d.</h2>\n<table><thead><tr><th>ID</th><th>Note</th></tr></thead><tbody><tr><td>cell%d.</td><td>%s</td></tr></tbody></table>\n",
			i, i, strings.Repeat(longText+" ", i%2*(1+i%7)))
	}
	dir := t.TempDir()
	tooWide(t, dir, b.String())
	out, err := exec.Command("pdftotext", "-layout", filepath.Join(dir, "report.pdf"), "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	pages := strings.Split(string(out), "\f")
	on := func(word string) int {
		return slices.IndexFunc(pages, func(p string) bool { return strings.Contains(p, word) })
	}
	for i := range n {
		if name, cell := on(fmt.Sprintf("NAME%d.", i)), on(fmt.Sprintf("cell%d.", i)); name < 0 || name != cell {
			t.Errorf("name %d is on page %d, its table on page %d", i, name+1, cell+1)
		}
	}
}
