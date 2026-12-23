package export

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/workflow"
)

// withdrawnInput is input with three withdrawn findings: a duplicate of a
// finding of the report, one of a finding that is not in it, and one from
// before types.
func withdrawnInput(t *testing.T) Input {
	in := input(t)
	in.Withdrawn = []AppendixRow{
		{Title: "Old <b>login</b>", Type: workflow.Duplicate, DuplicateOf: "F-002"},
		{Title: "Verbose banner", Type: workflow.Duplicate, DuplicateOf: "F-009"},
		{Title: "Open port"},
	}
	return in
}

const withdrawnTable = `<table class="rp-withdrawn"><thead><tr><th>Title</th><th>Type</th><th>Duplicate of</th></tr></thead><tbody>` + "\n" +
	"<tr><td>Old &lt;b&gt;login&lt;/b&gt;</td><td>Duplicate</td><td>3</td></tr>\n" +
	"<tr><td>Verbose banner</td><td>Duplicate</td><td>—</td></tr>\n" +
	"<tr><td>Open port</td><td>—</td><td>—</td></tr>\n</tbody></table>\n"

// The withdrawn findings are the last appendix. A duplicate names the number of
// its finding in this report, "—" when that one is not in it, and so does what is
// not known.
func TestAppendixNumbers(t *testing.T) {
	in := withdrawnInput(t)
	inOrder(t, Report(in), `id="rp-F-002"`, `<div class="rp-newpage"></div>`+"\n"+`<h1 id="rp-appendix-a" class="unnumbered">Appendix A · Withdrawn findings</h1>`+"\n"+withdrawnTable)
	inOrder(t, XHTML(in, false), "<h1>3 Missing HSTS</h1>", "<h1>Appendix A · Withdrawn findings</h1>\n"+withdrawnTable)

	// the numbers are the report's, whatever orders it
	in.Order = []string{"F-002"}
	if x := Report(in); !strings.Contains(x, "<td>Duplicate</td><td>1</td>") {
		t.Errorf("in the team's order:\n%s", x)
	}
	// a type this YARS does not know is none
	in.Withdrawn = []AppendixRow{{Title: "Odd", Type: "nonsense"}}
	if x := Report(in); !strings.Contains(x, "<tr><td>Odd</td><td>—</td><td>—</td></tr>") {
		t.Errorf("an unknown type:\n%s", x)
	}
	in.Withdrawn = nil
	for _, typ := range workflow.WithdrawTypes {
		in.Withdrawn = append(in.Withdrawn, AppendixRow{Title: typ, Type: typ})
	}
	x := Report(in)
	for _, typ := range workflow.WithdrawTypes {
		if want := "<tr><td>" + typ + "</td><td>" + workflow.WithdrawLabel(typ) + "</td>"; !strings.Contains(x, want) {
			t.Errorf("the report lacks %s", want)
		}
	}
}

// They follow the team's appendices and have the next letter.
func TestAppendixAfterTheTeams(t *testing.T) {
	in := appendixInput(t)
	in.Withdrawn = withdrawnInput(t).Withdrawn
	for name, x := range map[string]string{"report": Report(in), "HTML": XHTML(in, false)} {
		if !strings.HasSuffix(x, ">Appendix C · Withdrawn findings</h1>\n"+withdrawnTable+"\n") {
			t.Errorf("the %s ends with\n%s", name, x[max(0, len(x)-600):])
		}
	}
	if got := in.AppendixTitles(); len(got) != 3 || got[2] != (AppendixTitle{"C", "Withdrawn findings", "rp-appendix-c"}) {
		t.Errorf("the titles: %v", got)
	}
}

// Nothing counts them: up to the appendix the report is the one without them.
// Without any no document speaks of them.
func TestAppendixNotCounted(t *testing.T) {
	in := withdrawnInput(t)
	without := in
	without.Withdrawn = nil
	if !slices.Equal(in.Counts(), without.Counts()) || in.total() != without.total() {
		t.Errorf("counts %v, total %d", in.Counts(), in.total())
	}
	for name, f := range map[string]func(Input) string{"report": Report, "HTML": func(in Input) string { return XHTML(in, false) }} {
		x, plain := f(in), f(without)
		if !strings.HasPrefix(x, plain) {
			t.Errorf("the %s is another one before the appendix:\n%s", name, x)
		}
	}
	for name, x := range map[string]string{"report": Report(without), "preview": Preview(without), "HTML": XHTML(without, false)} {
		if strings.Contains(x, "rp-withdrawn") || strings.Contains(strings.ToLower(x), "withdrawn") {
			t.Errorf("the %s without any:\n%s", name, x)
		}
	}
}

// The preview has them on a page of their own, and its contents lead there.
func TestAppendixPreviewPage(t *testing.T) {
	in := withdrawnInput(t)
	x := Preview(in)
	pages := sheetsOf(t, x)
	if len(pages) != 3+len(in.Findings) {
		t.Fatalf("%d pages for %d findings and an appendix", len(pages), len(in.Findings))
	}
	if last := pages[len(pages)-1]; !strings.Contains(last, `<h1 id="rp-appendix-a" class="unnumbered">Appendix A · Withdrawn findings</h1>`+"\n"+withdrawnTable) {
		t.Errorf("the last page:\n%s", last)
	}
	inOrder(t, pages[1], `<a href="#rp-F-002">`, `<li><a href="#rp-appendix-a">Appendix A · Withdrawn findings</a></li>`, "</ul>")
}

// A Jira issue, a script and a page pushed to Confluence get nothing of them. The
// Confluence file has them.
func TestAppendixNotInJiraScriptPush(t *testing.T) {
	in := withdrawnInput(t)
	in.Withdrawn = append(in.Withdrawn, AppendixRow{Title: "MARKER", Type: "other"})
	has := func(x string) bool {
		return strings.Contains(x, "MARKER") || strings.Contains(strings.ToLower(x), "withdrawn")
	}

	r, e, j, _ := jiraSetup(t)
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	if b, err := json.Marshal(j.bodies); err != nil || j.n != len(in.Findings) || has(string(b)) {
		t.Errorf("Jira got %d issues, %v:\n%s", j.n, err, b)
	}

	r, dir := runner(t, "")
	writeFile(t, dir, "dump.sh", "#!/bin/sh\ncat\n", 0o755)
	res, err := r.Run(context.Background(), Exporter{ID: "s", Type: "script", Script: "dump.sh", Extension: "json"}, in)
	if err != nil || !strings.Contains(string(res.Data), "Missing HSTS") || has(string(res.Data)) {
		t.Errorf("a script, %v:\n%s", err, res.Data)
	}

	one := in
	one.Findings = in.Findings[:1]
	for _, in := range []Input{in, one} {
		c := &fakeConfluence{pages: map[string]*fakePage{}}
		r, e := confSetup(t, c)
		if _, err := r.Run(context.Background(), e, in); err != nil {
			t.Fatal(err)
		}
		if len(c.writes) == 0 || !strings.Contains(c.writes[len(c.writes)-1], "Missing HSTS") || has(strings.Join(c.writes, "\n")) {
			t.Errorf("the page of %d findings:\n%s", len(in.Findings), strings.Join(c.writes, "\n"))
		}
	}
	r, _ = runner(t, "")
	if res, err := r.Run(context.Background(), Exporter{ID: "c", Type: "confluence"}, in); err != nil || !strings.Contains(string(res.Data), "MARKER") {
		t.Errorf("the Confluence file, %v:\n%s", err, res.Data)
	}
}

// In the Word report the appendix is a heading in the contents that starts a
// page, and its table has widths.
func TestWordAppendix(t *testing.T) {
	in := withdrawnInput(t)
	doc := wordParts(t, in)["word/document.xml"]
	for _, style := range []string{"Heading1", "TOC1"} {
		if got := styled(doc, style); len(got) != 4 || got[3] != "Appendix A · Withdrawn findings" {
			t.Errorf("%s: %q", style, got)
		}
	}
	if n := strings.Count(doc, "<w:pageBreakBefore/>"); n != len(in.Findings)+1 {
		t.Errorf("%d page breaks", n)
	}
	tables := regexp.MustCompile(`(?s)<w:tbl>.*?</w:tbl>`).FindAllString(doc, -1)
	last := tables[len(tables)-1]
	if !strings.Contains(last, "Verbose banner") || strings.Contains(last, `<w:tblW w:type="auto"`) || strings.Count(last, "<w:gridCol w:w=") != 3 {
		t.Errorf("the table:\n%s", last)
	}
}

// The PDF starts a page for it and lists it in the contents; long titles stay on
// the page.
func TestPDFAppendix(t *testing.T) {
	in := withdrawnInput(t)
	tex := themeTeX(t, t.TempDir(), Report(in))
	if !regexp.MustCompile(`\\clearpage\s+(\\hypertarget\{rp-appendix-a\}\{%\s*)?\\section\*\{Appendix\s+A\s+·\s+Withdrawn\s+findings\}`).MatchString(tex) {
		t.Errorf("no page of its own:\n%s", tex[max(0, len(tex)-3000):])
	}
	for _, typ := range workflow.WithdrawTypes {
		in.Withdrawn = append(in.Withdrawn, AppendixRow{Title: longText, Type: typ, DuplicateOf: "F-001"}, AppendixRow{Title: longURL, Type: typ})
	}
	if got := tooWide(t, t.TempDir(), Report(in)); len(got) != 0 {
		t.Errorf("runs off the page:\n%s", strings.Join(got, "\n"))
	}
}

// The heads and the types are in the report's language in every document.
func TestAppendixLanguage(t *testing.T) {
	in := withdrawnInput(t)
	in.Brand.Words = Words{"withdrawn.title": "Titel", "withdrawn.type": "Art", "withdrawn.duplicateof": "Dublette & von", "chapter.withdrawn": "Zurückgezogen", "chapter.appendix": "Anhang", "withdrawn.duplicate": "Dublette"}
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "HTML": XHTML(in, false)} {
		for _, want := range []string{">Anhang A · Zurückgezogen</h1>", "<th>Titel</th><th>Art</th><th>Dublette &amp; von</th>", "<td>Dublette</td><td>3</td>"} {
			if !strings.Contains(x, want) {
				t.Errorf("the %s lacks %s", name, want)
			}
		}
	}
	for _, typ := range workflow.WithdrawTypes {
		k := Word("withdrawn." + strings.ReplaceAll(typ, "_", ""))
		if got := Words(nil).text(k); got != workflow.WithdrawLabel(typ) {
			t.Errorf("%s is %q", k, got)
		}
	}
}
