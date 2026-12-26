package export

import (
	"fmt"
	"html"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Preview is the report as the website shows it: the pages of the PDF, made of
// the same HTML (style.css has the measures of the PDF's template). The cover
// is a page, the contents and the first chapters are one, and so is each finding,
// the first under its chapter's heading, the test coverage and each appendix.
// All findings are one page when the brand has no page for each. All but the
// cover have the PDF's running head and foot. A page is as long as what it
// holds: only the PDF breaks it, so the contents and the foot have no page
// numbers.
func Preview(in Input) string {
	in.preview = true
	var b strings.Builder
	b.WriteString(`<article class="sheet rp-front">` + "\n")
	in.cover(&b, true)
	b.WriteString("</article>\n")

	mark := in.Brand.class()
	if in.Issue != nil {
		mark = strings.TrimSuffix(in.Issue.head(in.Brand.Words)+" · "+mark, " · ")
	}
	name := esc(in.Engagement.Name)
	head := `<article class="sheet">` + "\n" + `<div class="rp-head" aria-hidden="true"><span>` + name + `</span><span>` + esc(mark) + `</span></div>` + "\n" + `<div class="rp-body">` + "\n"
	foot := name
	if c := in.Engagement.Client; c != "" {
		foot = esc(c) + " · " + name
	}
	foot = "</div>\n" + `<div class="rp-foot" aria-hidden="true">` + foot + "</div>\n</article>\n"

	page := func(write func(*strings.Builder)) {
		var body strings.Builder
		write(&body)
		b.WriteString(head + fitTables(body.String()) + foot)
	}
	apps, list := in.appendices(false), in.ordered()
	page(func(b *strings.Builder) {
		in.contents(b, apps)
		in.front(b)
		if len(list) == 0 {
			in.findingsHead(b)
		}
	})
	write := func(b *strings.Builder, i int) {
		if i == 0 {
			in.findingsHead(b)
		}
		in.finding(b, i+1, list[i])
	}
	if in.Brand.OwnPages() {
		for i := range list {
			page(func(b *strings.Builder) { write(b, i) })
		}
	} else if len(list) > 0 {
		page(func(b *strings.Builder) {
			for i := range list {
				write(b, i)
			}
		})
	}
	if in.covered() {
		page(in.coverageChapter)
	}
	for _, a := range apps {
		page(a.write)
	}
	return xmlChars(b.String())
}

// Chapter is a numbered chapter in a list of contents.
type Chapter struct {
	Number        int
	Title, Anchor string
}

func (c Chapter) write(b *strings.Builder) {
	fmt.Fprintf(b, `<h1 id="%s">%s</h1>`+"\n", c.Anchor, esc(c.Title))
}

// AfterFindings reports whether the chapter stands behind the findings.
func (c Chapter) AfterFindings() bool { return c.Number > 3 }

// Chapters are the report's numbered chapters, in its language. The last, the
// test coverage, is there only when a test has a state.
func (in Input) Chapters() []Chapter {
	out := []Chapter{{1, in.t(wSummary), "rp-summary"}, {2, in.t(wScope), "rp-scope"}, {3, in.t(wFindings), "rp-findings"}}
	if in.covered() {
		out = append(out, Chapter{4, in.t(wCoverage), "rp-coverage"})
	}
	return out
}

// contents is the list of the chapters, the findings and the appendices apps,
// with links to them.
func (in Input) contents(b *strings.Builder, apps []appendix) {
	b.WriteString(`<h1 class="unnumbered">` + esc(in.t(wContents)) + "</h1>\n" + `<ul class="rp-toc">` + "\n")
	if in.Issue != nil {
		b.WriteString(`<li><a href="#rp-control">` + esc(in.t(wControl)) + "</a></li>\n")
	}
	chapters := func(after bool) {
		for _, c := range in.Chapters() {
			if c.AfterFindings() == after {
				fmt.Fprintf(b, `<li><a href="#%s"><span>%d</span> %s</a></li>`+"\n", c.Anchor, c.Number, esc(c.Title))
			}
		}
	}
	chapters(false)
	for i, f := range in.ordered() {
		fmt.Fprintf(b, `<li class="rp-tocf"><a href="#rp-%s"><span>%d</span> %s</a></li>`+"\n", attr(f.Meta.ID), i+1, esc(f.Meta.Title))
	}
	chapters(true)
	for _, a := range apps {
		b.WriteString(`<li><a href="#` + a.anchor() + `">` + esc(a.heading()) + "</a></li>\n")
	}
	b.WriteString("</ul>\n")
}

// previewSize is the size of a picture in the preview as HTML attributes, in
// pixels. A page is 860 wide there, less in a narrow window.
func previewSize(data []byte) string {
	const px = 860 / 210.0 // to the millimetre
	w, h := printSize(data)
	if w == 0 {
		return ""
	}
	return fmt.Sprintf(` width="%.0f" height="%.0f"`, max(1, w*px), max(1, h*px))
}

var (
	tableTag   = regexp.MustCompile(`(?s)<table[ >].*?</table>`)
	rowHeading = regexp.MustCompile(`<tr><th>[^<]{1,30}</th>`)
)

// The text of a page is 162 mm wide; between two columns are 12 pt. Both in
// points, as textWidth. Over manyColumns a table is in letters of half the size
// with tinyGap between them, as the PDF's filter has it.
const (
	lineWidth   = 459
	columnGap   = 12
	manyColumns = 20
	tinyGap     = 1.4
)

// fitTables keeps every table on the page: where the longest words of its
// columns do not fit beside each other, the longest of them are marked rp-long,
// which may break anywhere. A short heading at the start of a row stays on one
// line.
func fitTables(x string) string {
	return tableTag.ReplaceAllStringFunc(x, func(t string) string {
		t = rowHeading.ReplaceAllStringFunc(t, func(h string) string {
			return "<tr><th>" + strings.ReplaceAll(strings.TrimPrefix(h, "<tr><th>"), " ", " ")
		})
		var columns []float64 // the width of each one's longest word
		eachWord(t, func(word string, column int) string {
			for len(columns) <= column {
				columns = append(columns, 0)
			}
			columns[column] = max(columns[column], textWidth(word))
			return word
		})
		gaps, room := float64(len(columns)-1), 0.0
		if len(columns) > manyColumns {
			t = strings.Replace(t, "<table", `<table class="rp-tiny"`, 1)
			room = 2 * (lineWidth - tinyGap*gaps)
		} else {
			room = lineWidth - columnGap*gaps
		}
		widest := share(columns, room)
		return eachWord(t, func(word string, _ int) string {
			if textWidth(word) > widest {
				return `<span class="rp-long">` + word + `</span>`
			}
			return word
		})
	})
}

// share is how wide a column may be so that all fit into total: a narrow one
// leaves what it does not need to the others.
func share(columns []float64, total float64) float64 {
	columns = slices.Sorted(slices.Values(columns))
	for i, w := range columns {
		if each := total / float64(len(columns)-i); w > each {
			return each
		}
		total -= w
	}
	return lineWidth
}

// textWidth is about how many points a word of HTML takes in the body's size;
// capitals and digits are wider than the other letters.
func textWidth(word string) float64 {
	n := 0.0
	for _, r := range html.UnescapeString(word) {
		if unicode.IsUpper(r) || unicode.IsDigit(r) {
			n += 6.5
		} else {
			n += 5.2
		}
	}
	return n
}

// eachWord gives every word of a table to f, with the number of its column, and
// returns the table with what f made of them. x is HTML whose attributes hold
// no ">": what is in a tag stays.
func eachWord(x string, f func(word string, column int) string) string {
	var b strings.Builder
	cells := 0 // of the row, with the one the word is in
	for x != "" {
		end := strings.IndexAny(x, "< \t\n")
		switch {
		case end < 0:
			end = len(x)
			b.WriteString(f(x, max(0, cells-1)))
		case end > 0:
			b.WriteString(f(x[:end], max(0, cells-1)))
		case x[0] != '<': // a space
			end = 1
			b.WriteString(x[:1])
		default:
			if end = strings.IndexByte(x, '>') + 1; end == 0 {
				end = len(x)
			}
			switch tag := x[:end]; {
			case strings.HasPrefix(tag, "<tr"):
				cells = 0
			case strings.HasPrefix(tag, "<td"), strings.HasPrefix(tag, "<th") && !strings.HasPrefix(tag, "<thead"):
				cells++
			}
			b.WriteString(x[:end])
		}
		x = x[end:]
	}
	return b.String()
}
