package export

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// themeTeX is the LaTeX pandoc makes of HTML with the PDF theme, in dir.
func themeTeX(t *testing.T, dir, html string) string {
	t.Helper()
	p := needTools(t, "pandoc")
	tpl, lua, err := writeTheme(dir)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(p, "-f", "html", "-t", "latex", "-o", "report.tex", "--standalone", "--metadata", "title=ACME Web", "--template="+tpl, "--lua-filter="+lua)
	cmd.Dir, cmd.Stdin = dir, strings.NewReader("<html><body>\n"+html+"</body></html>\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("pandoc: %v\n%s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(dir, "report.tex"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var overfull = regexp.MustCompile(`Overfull \\hbox \(([0-9.]+)pt too wide\)[^\n]*`)

// tooWide are the places LaTeX's log names as running over the right margin
// when it makes a PDF of the HTML, in dir.
func tooWide(t *testing.T, dir, html string) []string {
	t.Helper()
	needTools(t, "xelatex")
	return typeset(t, dir, themeTeX(t, dir, html))
}

// typeset is tooWide for the LaTeX itself.
func typeset(t *testing.T, dir, tex string) []string {
	t.Helper()
	x := needTools(t, "xelatex")
	if err := os.WriteFile(filepath.Join(dir, "report.tex"), []byte(tex), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, x, "-interaction=nonstopmode", "-halt-on-error", "report.tex")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "max_print_line=1000")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("xelatex: %v\n%s", err, out[max(0, len(out)-2000):])
	}
	b, err := os.ReadFile(filepath.Join(dir, "report.log"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range overfull.FindAllStringSubmatch(string(b), -1) {
		if pt, _ := strconv.ParseFloat(m[1], 64); pt > 1 {
			out = append(out, m[0])
		}
	}
	return out
}

const (
	longText = "Session identifiers of the payment area stay valid after login; one captured link gives full access to a customer account, its invoices and its saved cards."
	longURL  = "https://portal.example/api/v2/customers/4711/invoices/2026/attachments/download?redirect=https%3A%2F%2Fportal.example%2Flogin&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9eyJzdWIiOiIxMjM0NTY3ODkwIn0"
)

// tableOf is a table of n columns in Markdown, with words of 12 letters.
func tableOf(n int) string {
	return strings.Repeat("| Headernumber ", n) + "|\n" + strings.Repeat("|---", n) + "|\n" + strings.Repeat("| contentofone ", n) + "|"
}

// Nothing of a report runs off the page: a long reason, title, location,
// table cell, URL or piece of code wraps inside the margins.
func TestPDFNothingRunsOffThePage(t *testing.T) {
	for name, set := range map[string]func(f *finding.Finding){
		"reason": func(f *finding.Finding) { f.SetMeta("cvss_reasons", map[string]string{"AC": longText}) },
		"title":  func(f *finding.Finding) { f.SetMeta("title", longText) },
		"location": func(f *finding.Finding) {
			f.SetMeta("details", finding.OrderedMap([]string{"Location", "Business impact"}, map[string]string{"Location": longURL, "Business impact": longText}))
		},
		"assets of a retest": func(f *finding.Finding) {
			f.Meta.Retest = &finding.Retest{Source: "old/F-001", Result: "partially_fixed"}
			for range 10 {
				f.Meta.Assets = append(f.Meta.Assets, finding.Asset{Host: "application-server-01.internal.example", Port: "8443", Result: "fixed"}, finding.Asset{URL: longURL, Result: "not_fixed"})
			}
		},
		"assets": func(f *finding.Finding) {
			f.Meta.Assets = []finding.Asset{{Host: "application-server-01.internal.example", Port: "8443", URL: longURL}, {URL: longURL}}
		},
		"markdown table": func(f *finding.Finding) {
			f.SetSection("Impact", "| Host | Request | Answer |\n|---|---|---|\n| app.example | `GET "+longURL+"` | "+longText+" |\n| b.example | — | none |")
		},
		"table of many columns": func(f *finding.Finding) {
			f.SetSection("Impact", "| Host | Port | Service | Version | Authentication | Encryption | Configuration | Recommendation |\n|---|---|---|---|---|---|---|---|\n| application-server-01.internal.example | 8443 | administration | 2.4.58-1ubuntu8 | certificate | TLSv1.2 | misconfiguration | "+longText+" |")
		},
		"table of 25 columns": func(f *finding.Finding) { f.SetSection("Impact", tableOf(25)) },
		"table of 40 columns": func(f *finding.Finding) { f.SetSection("Impact", tableOf(40)) },
		"table of 60 columns": func(f *finding.Finding) { f.SetSection("Impact", tableOf(60)) },
		"table of 21 columns with capitals": func(f *finding.Finding) {
			f.SetSection("Impact", strings.NewReplacer("Headernumber", "HEAD", "contentofone", "W WW").Replace(tableOf(21)))
		},
		"code in a sentence": func(f *finding.Finding) {
			f.SetSection("Impact", "Send `GET "+longURL+"` twice.")
		},
		"URL in a sentence": func(f *finding.Finding) { f.SetSection("Impact", "Open "+longURL+" twice.") },
		"URL in a heading":  func(f *finding.Finding) { f.SetSection("Impact", "### "+longURL+"\n\nText.") },
		"URL in the title":  func(f *finding.Finding) { f.SetMeta("title", "SSRF in "+longURL) },
		"long word":         func(f *finding.Finding) { f.SetSection("Impact", strings.Repeat("0123456789abcdef", 12)) },
		"code at every place of the line": func(f *finding.Finding) {
			var b strings.Builder
			for n := range 50 {
				b.WriteString("The request " + strings.Repeat("a ", n) + "to `/api/v2/customers/4711/invoices` and `getCustomerInvoicesById`, then https://b.example/login?next=home answers as before to everyone who asks.\n\n")
			}
			f.SetSection("Impact", b.String())
		},
		"code in a list": func(f *finding.Finding) { f.SetSection("Impact", "- `"+longURL+"`\n- **"+longURL+"**") },
	} {
		t.Run(name, func(t *testing.T) {
			in := input(t)
			set(in.Findings[1])
			if got := tooWide(t, t.TempDir(), Report(in)); len(got) != 0 {
				t.Fatalf("runs off the page:\n%s", strings.Join(got, "\n"))
			}
		})
	}
}

// What is as high as a page is printed once, with the section's name above it:
// a phone's screenshot, a whole web page, a row of a table with a page of text.
// LaTeX made empty pages without an end of it.
func TestPDFHighParts(t *testing.T) {
	for name, c := range map[string]struct {
		text  string
		pages int
	}{
		"a phone's screen": {"![s](attachments/phone.png)\n\nThe end.", 4},
		"a web page":       {"![s](attachments/page.png)\n\nThe end.", 4},
		"under a heading":  {"### On the phone\n\n![s](attachments/phone.png)", 4},
		"a table's row":    {"| Text |\n|---|\n| " + strings.Repeat(longText+" ", 60) + " |", 5},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			in := input(t)
			in.Findings = []*finding.Finding{mk(t, "F-001", "High", "low", "complete", map[string]string{"Impact": c.text})}
			in.Attachment = func(_ *finding.Finding, rel string) ([]byte, bool) {
				return pictureOf(t, 1080, map[string]int{"attachments/phone.png": 2400, "attachments/page.png": 20000}[rel]), true
			}
			in.strictImages, in.imageSrc = true, (&pictures{dir: dir}).add
			tooWide(t, dir, Report(in))
			log, err := os.ReadFile(filepath.Join(dir, "report.log"))
			if err != nil {
				t.Fatal(err)
			}
			m := regexp.MustCompile(`Output written on \S+ \((\d+) pages?`).FindStringSubmatch(string(log))
			if m == nil || m[1] != strconv.Itoa(c.pages) {
				t.Errorf("%v pages, want %d", m, c.pages)
			}
			if name != "a table's row" && strings.Contains(string(log), `Overfull \vbox`) {
				t.Error("the picture does not fit below the section's name")
			}
		})
	}
}

// When the findings follow each other, one can end anywhere on a page. The next
// one's head stands on the page its text begins on, also when that is a table
// with a high row, which LaTeX does not break.
func TestPDFHeadStaysWithItsText(t *testing.T) {
	for name, begin := range map[string]string{
		"a sentence": "Begin%s.\n",
		"a table":    "| Begin%s | Text |\n|---|---|\n| a | " + strings.Repeat(longText+" ", 3) + " |\n",
		"a high row": "| Begin%s | Text |\n|---|---|\n| a | " + strings.Repeat(longText+" ", 8) + " |\n",
	} {
		t.Run(name, func(t *testing.T) {
			if most := headsStay(t, begin); most < 2 && name == "a sentence" {
				t.Error("no page has two findings")
			}
		})
	}
}

// headsStay makes a PDF of findings that begin with begin, which says Begin and
// a finding's number, and differ in length. It returns the most heads of a page.
func headsStay(t *testing.T, begin string) (most int) {
	t.Helper()
	in := input(t)
	in.Brand.PagePerFinding = new(bool)
	in.Findings = nil
	for i := range 40 {
		n := strconv.Itoa(100 + i)
		in.Findings = append(in.Findings, mk(t, "F-"+n, "Title"+n, "low", "complete",
			map[string]string{"Impact": strings.Replace(begin, "%s", n, 1) + strings.Repeat("\nOne more line.\n", 1+i*7%19)}))
	}
	pages := strings.Split(pdfText(t, Report(in)), "\f")
	for i := range in.Findings {
		n := strconv.Itoa(100 + i)
		var on []string
		for p, text := range pages {
			if strings.Contains(text, "Begin"+n) {
				on = append(on, strconv.Itoa(p+1))
				if !strings.Contains(text, "Title"+n) {
					t.Errorf("finding %s begins on page %d, without its head", n, p+1)
				}
				most = max(most, strings.Count(text, "Title"))
			}
		}
		if len(on) != 1 {
			t.Errorf("finding %s begins on the pages %v", n, on)
		}
	}
	return most
}

// More assets than a page holds go on over the next pages, with a result and
// without: none is cut at the foot of one.
func TestPDFManyAssets(t *testing.T) {
	needTools(t, "pdftotext")
	for name, retest := range map[string]*finding.Retest{"retest": {Source: "old/F-001", Result: "partially_fixed"}, "pentest": nil} {
		t.Run(name, func(t *testing.T) { pdfManyAssets(t, retest) })
	}
}

func pdfManyAssets(t *testing.T, retest *finding.Retest) {
	in := input(t)
	f := in.Findings[1]
	f.Meta.Retest = retest
	for i := range 400 {
		f.Meta.Assets = append(f.Meta.Assets, finding.Asset{Host: "srv" + strconv.Itoa(1000+i), Port: "443", Result: "fixed"})
	}
	dir := t.TempDir()
	tooWide(t, dir, Report(in))
	b, err := exec.Command("pdftotext", "-layout", filepath.Join(dir, "report.pdf"), "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	var cut []string
	for _, a := range f.Meta.Assets {
		if !strings.Contains(string(b), a.Host+":") {
			cut = append(cut, a.Host)
		}
	}
	if len(cut) > 0 {
		t.Errorf("%d assets are not on the pages, %s the first", len(cut), cut[0])
	}
}

// The boxes of a task list are drawn wherever they stand: the fonts have none,
// and LaTeX leaves out such a character without a word.
func TestPDFBoxes(t *testing.T) {
	in := input(t)
	in.Findings[1].SetMeta("title", "Open ☐ or done ☒")
	in.Findings[1].SetSection("Impact", "1. [x] done\n2. [ ] open\n\n- [x] done\n- [ ] open\n\n☑ and `☐`\n\n```\n☒ ☐\n```")
	dir := t.TempDir()
	tooWide(t, dir, Report(in))
	b, err := os.ReadFile(filepath.Join(dir, "report.log"))
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`Missing character: [^\n]*`).FindAllString(string(b), -1); len(m) > 0 {
		t.Errorf("%d characters are missing: %s", len(m), strings.Join(m, "\n"))
	}
}

// madePDF is the text of the pages of the PDF report made of in.
func madePDF(t *testing.T, in Input) []string {
	t.Helper()
	p := needTools(t, "pandoc", "xelatex", "pdftotext")
	r, _ := runner(t, p)
	r.Timeout, r.PDFTimeout = 2*time.Minute, 2*time.Minute
	res, err := r.Run(context.Background(), Exporter{ID: "pdf", Type: "pandoc", Format: "pdf"}, in)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "r.pdf")
	if err := os.WriteFile(file, res.Data, 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command("pdftotext", "-layout", file, "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\f\n"), "\f")
}

// A quote, a backtick, two hyphens, commas or angle brackets are printed as
// they were typed: LaTeX's fonts make other characters of such pairs, and
// pandoc writes a typed curly quote or a dash as one of them.
func TestPDFCharactersAsTyped(t *testing.T) {
	const name, client, class = `Portal "A" – it's --b`, `O'Neil “B” & <<Co`, `"Internal" – it’s`
	in := oneFinding(t)
	in.Engagement.Name, in.Engagement.Client = name, client
	in.Engagement.Start, in.Engagement.End = "2026-11-04", "2026-11-07"
	in.Brand = Brand{ID: "acme", Name: `"ACME" – it's`, Cover: "#13233F", Accent: "#F26B1D", Classification: class}
	in.Issue = &Issue{Version: "0.2", Status: store.IssueDraft, Rows: []IssueRow{{Version: "0.2", Status: store.IssueDraft, Date: "2026-11-10", Author: "dana", Change: `The "new" part – it's`}}}
	in.Report = []ReportText{{Name: "Executive summary", Body: `A "summary" – it's --short.`}}
	in.Findings[0].SetMeta("title", "XSS in \"q\" – it’s “bad” --x ,,y `z`")
	in.Findings[0].SetSection("Impact", "Send ' OR \"1\"=\"1 or a>>b or a,,b or it's or --data or a---b or ?\\` or !\\` or <<EOF.\n\n"+
		"Typed “double” and ‘single’ and it’s and one–two and one—two and „low“ and «guille».\n\n"+
		"Inline `code \"x\" -- 'y' “z” –`.\n\n### A \"heading\" – it's\n\n| A |\n|---|\n| \"cell\" – “cell” ,,cell |\n\n```\ncurl --data 'a=\"1\"' <<EOF\n```\n")
	pages := madePDF(t, in)
	cover, contents, rest := pages[0], pages[1], strings.Join(pages[2:], "\n")
	const title = "XSS in \"q\" – it’s “bad” --x ,,y `z`"
	for where, c := range map[string]struct {
		text string
		want []string
	}{
		"the cover":          {cover, []string{in.Brand.Name, name, client, class, "2026-11-04 – 2026-11-07"}},
		"the contents' page": {contents, []string{title + " . .", `The "new" part – it's`, `A "summary" – it's --short.`}},
		"the finding's pages": {rest, []string{title, "' OR \"1\"=\"1", "a>>b", "a,,b", "it's", "--data", "a---b", "?`", "!`", "<<EOF.",
			"“double”", "‘single’", "it’s and", "one–two", "one—two", "„low“", "«guille»",
			"code \"x\" -- 'y' “z” –", `A "heading" – it's`, `"cell" – “cell” ,,cell`, `curl --data 'a="1"' <<EOF`}},
	} {
		text := strings.Join(strings.Fields(c.text), " ")
		for _, want := range c.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %s", where, want)
			}
		}
	}
	for i, page := range pages[1:] {
		lines := strings.Split(strings.TrimSpace(page), "\n")
		if head := lines[0]; !strings.Contains(head, name) || !strings.Contains(head, class) {
			t.Errorf("the head of page %d: %s", i+2, head)
		}
		if foot := lines[len(lines)-1]; !strings.Contains(foot, client+" · "+name) {
			t.Errorf("the foot of page %d: %s", i+2, foot)
		}
	}
	if t.Failed() {
		t.Logf("the pages:\n%s", strings.Join(pages, "\n-----\n"))
	}
}

// Lists and quotes in each other are printed, nine of a kind and nineteen in
// all, and so is a code block in the last of them: LaTeX alone has four levels
// of one kind and six in all, and stops at the next, which a code block is too.
func TestPDFDeepLists(t *testing.T) {
	nest := func(marker string, step, from int) string {
		var b strings.Builder
		for i := range 9 {
			b.WriteString(strings.Repeat(" ", step*i+from) + marker + " level" + strconv.Itoa(i+1) + "\n")
		}
		return b.String()
	}
	code := func(before string) string { // words that a narrow column holds
		return before + "```\n" + before + "ping\n" + before + "```\n" + before + "behind\n"
	}
	quoted := func(text string) string {
		return "> " + strings.ReplaceAll(strings.TrimSpace(text), "\n", "\n> ") + "\n"
	}
	both, quotes := nest("-", 2, 0)+nest("1.", 3, 18), strings.Repeat("> ", 19)
	for name, c := range map[string]struct {
		text   string
		levels int
	}{
		"bullets":                 {nest("-", 2, 0), 9},
		"numbers":                 {nest("1.", 3, 0), 9},
		"quotes":                  {quotes + "level1\n", 1},
		"numbers in bullets":      {both, 18},
		"both in a quote":         {quoted(both), 18},
		"code in bullets":         {nest("-", 2, 0) + code(strings.Repeat(" ", 18)), 9},
		"code in numbers":         {nest("1.", 3, 0) + code(strings.Repeat(" ", 27)), 9},
		"code in quotes":          {quotes + "level1\n" + code(quotes), 1},
		"code in both in a quote": {quoted(both + code(strings.Repeat(" ", 45))), 18},
	} {
		t.Run(name, func(t *testing.T) {
			in := oneFinding(t)
			in.Findings[0].SetSection("Impact", c.text+"\nBetween.\n\n- after\n  1. inner\n  2. second\n\nThe end.")
			text := strings.Join(madePDF(t, in), "\n")
			if strings.HasPrefix(name, "code") && !regexp.MustCompile(`(?s)\bping\b.*\bbehind\b`).MatchString(text) {
				t.Errorf("no code block with the text behind it in\n%s", text)
			}
			if n := strings.Count(text, "level"); n != c.levels {
				t.Errorf("%d levels, want %d:\n%s", n, c.levels, text)
			}
			// the numbers of a list, and the lists after a deep one, are as before
			for _, want := range []string{`• +after`, `1\. +inner`, `2\. +second`, `The end\.`} {
				if !regexp.MustCompile(want).MatchString(text) {
					t.Errorf("no %s in\n%s", want, text)
				}
			}
			if name == "numbers" && len(regexp.MustCompile(`(?m)^ *(1|a|i|A)\. +level|\(a\) +level`).FindAllString(text, -1)) != c.levels {
				t.Errorf("a level has no number:\n%s", text)
			}
		})
	}
}

// A section's name and a severity are in capitals, whatever their letters.
func TestReportCapitals(t *testing.T) {
	const html = `<div class="rp-fhead" data-bg="112233" data-fg="FFFFFF" data-sev="Höchst"><span class="rp-ftitle">Login</span></div>` +
		`<h2>Prüfung</h2><p><span class="rp-sev" data-bg="112233" data-fg="FFFFFF">Höchst</span></p>`
	tex := themeTeX(t, t.TempDir(), html)
	if strings.Count(tex, "HÖCHST") != 2 || !strings.Contains(tex, `\yarssub{PRÜFUNG}`) {
		_, body, _ := strings.Cut(tex, `\begin{document}`)
		t.Errorf("the PDF's capitals:\n%s", body)
	}
}

// What a terminal leaves in pasted output (colour codes, a bell, a DEL) is not
// in the report: LaTeX stops at such a character. The text around it is.
func TestReportLeavesOutControls(t *testing.T) {
	p := needTools(t, "pandoc", "xelatex")
	r, _ := runner(t, p)
	const pasted = "\x1b[31mroot\x1b[0m:\a x\x7fy \u0080\u009b\u0085 \ufffe\uffff"
	for what, set := range map[string]func(in *Input){
		"text":   func(in *Input) { in.Findings[1].SetSection("Impact", pasted) },
		"code":   func(in *Input) { in.Findings[1].SetSection("Impact", "```\n"+pasted+"\n```\n\n`"+pasted+"`") },
		"entity": func(in *Input) { in.Findings[1].SetSection("Impact", "&#27;[31mroot &#x7f; &#x9b;") },
		"title":  func(in *Input) { in.Findings[1].SetMeta("title", pasted) },
		"cover":  func(in *Input) { in.Engagement.Name, in.Engagement.Client = pasted, pasted },
		"report": func(in *Input) { in.Report = []ReportText{{Name: "Executive summary", Body: pasted}} },
	} {
		for _, format := range []string{"pdf", "docx"} {
			in := input(t)
			set(&in)
			if _, err := r.Run(context.Background(), Exporter{ID: format, Type: "pandoc", Format: format}, in); err != nil {
				t.Errorf("%s in a %s: %v", what, format, err)
			}
		}
	}
}

// The document control stays on the page too: a change of 200 characters wraps
// in its column, and so do a long account name and a word without a space.
func TestPDFDocumentControlFits(t *testing.T) {
	in := input(t)
	in.Issue = &Issue{Version: "1.0", Status: store.IssueFinal, Rows: []IssueRow{
		{Version: "0.1", Status: store.IssueDraft, Date: "2026-11-10", Author: "dana", Change: (longText + longText)[:200]},
		{Version: "0.2", Status: store.IssueDraft, Date: "2026-11-11", Author: "maximilianevonderheidelberg", Change: longURL},
		{Version: "1.0", Status: store.IssueFinal, Date: "2026-11-12", Author: "dana", Change: strings.Repeat("W", 200)},
	}}
	if got := tooWide(t, t.TempDir(), Report(in)); len(got) != 0 {
		t.Fatalf("runs off the page:\n%s", strings.Join(got, "\n"))
	}
}

// A table that fits on the line keeps the widths of its text, also when a
// cell has two lines (pandoc alone makes its columns equally wide then).
func TestPDFNarrowTableKeepsItsWidths(t *testing.T) {
	in := input(t)
	widths := func() []string {
		return regexp.MustCompile(`\\real\{[0-9.]+\}`).FindAllString(themeTeX(t, t.TempDir(), Report(in)), -1)
	}
	two := widths() // F-001's location has two lines: in the overview (5 columns) and its details (2)
	if len(two) != 7 || two[0] == two[1] || two[5] == two[6] {
		t.Fatalf("widths of the tables with two lines in a cell: %v", two)
	}
	in.Findings[1].SetMeta("details", finding.OrderedMap([]string{"Location"}, map[string]string{"Location": "https://x/login"}))
	if one := widths(); len(one) != 0 {
		t.Fatalf("narrow tables got column widths: %v", one)
	}
}

// Only long words get places to break, never between a letter and its
// accent; a table with more columns than a line can share still prints.
func TestPDFBreaksLongWordsOnly(t *testing.T) {
	const brk = `\yarsbreak{}`
	for html, want := range map[string]string{
		"<p>Open <code>GET /login</code> twice, see internationalisation.</p>": "",
		"<p>" + strings.Repeat("abce\u0301", 7) + "</p>":                       "c" + brk + "e\u0301" + brk + "a",
		"<p><code>/api/v2/customers/4711/invoices</code></p>":                  `\texttt{/}` + brk + `\texttt{a}` + brk,
		"<p>https://b.example/api</p>":                                         "https:" + brk + "/" + brk + "/" + brk + "b." + brk + "example/" + brk + "api",
	} {
		tex := themeTeX(t, t.TempDir(), html)
		_, body, _ := strings.Cut(tex, `\begin{document}`)
		if want == "" && strings.Contains(body, brk) || !strings.Contains(body, want) {
			t.Errorf("%s:\n%s", html, body)
		}
	}
	// a picture is scaled to its column: beside a long text it keeps half the line
	tex := themeTeX(t, t.TempDir(), `<table><tr><td><img src="a.png" /></td><td>`+longText+`</td></tr></table>`)
	if !strings.Contains(tex, `\real{0.4`) {
		t.Errorf("a picture beside a long text:\n%s", tex[strings.Index(tex, `\begin{document}`):])
	}
	in := input(t)
	in.Findings[1].SetMeta("title", "SSRF in "+longURL)
	in.Findings[1].SetSection("Impact", strings.Repeat("| a ", 40)+"|\n"+strings.Repeat("|---", 40)+"|\n"+strings.Repeat("| 1 ", 40)+"|")
	dir := t.TempDir()
	tooWide(t, dir, Report(in)) // fails the test when xelatex does
	// the title's breaks leave nothing in the bookmarks (UTF-16, escaped)
	if out, err := os.ReadFile(filepath.Join(dir, "report.out")); err != nil || !strings.Contains(string(out), `h\000t\000t\000p\000s\000:\000/\000/`) {
		t.Errorf("bookmarks: %v\n%s", err, out)
	}
}
