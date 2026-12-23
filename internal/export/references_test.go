package export

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/refs"
)

// refIDs are IDs of the three kinds, not in the reports' order.
var refIDs = []string{"CVE-2024-3094", "CWE-89", "A03:2021", "CWE-564"}

// withRefs is one finding with the texts ids under its references key.
func withRefs(t *testing.T, ids ...string) Input {
	t.Helper()
	in := oneFinding(t)
	if err := in.Findings[0].SetMeta("references", ids); err != nil {
		t.Fatal(err)
	}
	return in
}

// refCell is the cell a report has for the ID id, as the lists name and link it.
func refCell(t *testing.T, id string) string {
	t.Helper()
	r, ok := refs.Of(id)
	if !ok {
		t.Fatalf("%s is no ID", id)
	}
	return "<td>" + refRow(r, "").html() + "</td>"
}

// The references are rows of their own, one for each: CWE, OWASP, CVE, the
// first of a kind with its name, before the team's own rows. Any other text
// under the key goes nowhere.
func TestSummaryReferences(t *testing.T) {
	const other = "https://tracker.example/PT-7"
	in := withRefs(t, append([]string{other}, refIDs...)...)
	f := in.Findings[0]
	var got []string
	rows := summary(f, in.Cfg, nil)
	for i, r := range rows {
		if r.Ref.ID == "" {
			continue
		}
		if r.Key != wRef || !strings.HasPrefix(r.Value, r.Ref.ID) {
			t.Errorf("row %d: %+v", i, r)
		}
		got = append(got, r.Label+" "+r.Ref.ID)
		if len(got) == 4 && (i+1 == len(rows) || rows[i+1].Label != "Location") {
			t.Errorf("the references are not before the details rows: %v", rows)
		}
	}
	if s := strings.Join(got, "|"); s != "CWE CWE-89| CWE-564|OWASP A03:2021|CVE CVE-2024-3094" {
		t.Errorf("rows: %s", s)
	}
	script, err := json.Marshal(scriptDocs(in))
	if err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "HTML": XHTML(in, false), "Confluence": XHTML(in, true), "Jira": jiraText(f, in), "script": string(script)} {
		if strings.Contains(x, "tracker.example") {
			t.Errorf("the %s has the other text", name)
		}
		if !strings.Contains(x, "CWE-564") {
			t.Errorf("the %s lacks a reference", name)
		}
	}
	for _, ids := range [][]string{nil, {other}} {
		in := withRefs(t, ids...)
		for _, r := range summary(in.Findings[0], in.Cfg, nil) {
			if r.Ref != (refs.Ref{}) || r.Key == wRef {
				t.Errorf("%q: a row %+v", ids, r)
			}
		}
	}
	// after the results of a retest
	f.Meta.Retest = &finding.Retest{Source: "old/F-001", Result: "fixed"}
	f.Meta.Assets = []finding.Asset{{Host: "a.example", Result: "fixed"}, {Host: "b.example"}}
	rows = summary(f, in.Cfg, nil)
	for i, r := range rows {
		if r.Label == refs.CWE && rows[i-1].Key != wRetestAssets {
			t.Errorf("the references are not after the retest: %v", rows)
		}
	}
}

// A cell is the ID as a link, then the name as text.
func TestRowHTML(t *testing.T) {
	for _, c := range []struct {
		r    row
		want string
	}{
		{row{Value: "a<b\nc"}, "a&lt;b<br />c"},
		{refRow(refs.Ref{Kind: refs.CWE, ID: "CWE-1", Name: `<b>"x"</b>`, URL: `https://x.example/?a=1&b="`}, refs.CWE),
			`<a href="https://x.example/?a=1&amp;b=&#34;">CWE-1</a> &lt;b&gt;&#34;x&#34;&lt;/b&gt;`},
		{refRow(refs.Ref{Kind: refs.CVE, ID: "CVE-2024-3094", URL: "https://x.example/"}, ""), `<a href="https://x.example/">CVE-2024-3094</a>`},
		{refRow(refs.Ref{Kind: refs.OWASP, ID: "A03:2021", Name: "x & y"}, ""), "A03:2021 x &amp; y"},
		{refRow(refs.Ref{Kind: refs.OWASP, ID: "A03:2021"}, ""), "A03:2021"},
	} {
		if got := c.r.html(); got != c.want {
			t.Errorf("%+v:\n%s\nwant\n%s", c.r, got, c.want)
		}
	}
}

// refTable is the rows of refIDs, one after the other, as every document has
// them.
func refTable(t *testing.T) string {
	t.Helper()
	out := ""
	for _, c := range [][2]string{{"CWE", "CWE-89"}, {"", "CWE-564"}, {"OWASP", "A03:2021"}, {"CVE", "CVE-2024-3094"}} {
		out += "<tr><th>" + c[0] + "</th>" + refCell(t, c[1]) + "</tr>\n"
	}
	return out
}

func TestReportReferences(t *testing.T) {
	want := refTable(t)
	if !strings.Contains(want, `<a href="https://cwe.mitre.org/data/definitions/89.html">CWE-89</a>`) || !strings.Contains(want, `<a href="https://www.cve.org/CVERecord?id=CVE-2024-3094">CVE-2024-3094</a>`) {
		t.Fatalf("no links:\n%s", want)
	}
	if x := Report(withRefs(t, refIDs...)); !strings.Contains(x, `<table class="rp-details"><tbody>`+"\n"+want+"<tr><th>Location</th>") {
		t.Errorf("the report lacks\n%s\n%s", want, x)
	}
}

func TestPreviewReferences(t *testing.T) {
	want := refTable(t)
	if x := strings.ReplaceAll(Preview(withRefs(t, refIDs...)), "\u00a0", " "); !strings.Contains(x, want) {
		t.Errorf("the preview lacks\n%s\n%s", want, x)
	}
}

func TestXHTMLReferences(t *testing.T) {
	want := refTable(t)
	in := withRefs(t, refIDs...)
	for _, macros := range []bool{false, true} {
		x := XHTML(in, macros)
		if !strings.Contains(x, want+"<tr><th>Location</th>") {
			t.Errorf("macros %v: it lacks\n%s\n%s", macros, want, x)
		}
		if macros {
			wellFormed(t, "the page", "<page>"+strings.NewReplacer("ac:", "", "ri:", "").Replace(x)+"</page>")
		}
	}
}

// In a Jira issue every row says its kind: there an empty label is a cell of its
// own, not a gap under the one above.
func TestJiraReferences(t *testing.T) {
	in := withRefs(t, refIDs...)
	var got []string
	for _, l := range strings.Split(jiraText(in.Findings[0], in), "\n") {
		if strings.Contains(l, "CWE") || strings.Contains(l, "OWASP") || strings.Contains(l, "CVE") {
			got = append(got, l)
		}
	}
	if len(got) != 4 {
		t.Fatalf("the rows: %q", got)
	}
	for i, want := range []string{"||CWE|[CWE-89|https://cwe.mitre.org/data/definitions/89.html]", "||CWE|[CWE-564|https://cwe.mitre.org/data/definitions/564.html]", "||OWASP|", "||CVE|[CVE-2024-3094|https://www.cve.org/CVERecord?id=CVE-2024-3094]"} {
		if !strings.HasPrefix(got[i], want) || !strings.HasSuffix(got[i], "|") {
			t.Errorf("row %d: %s\nwant %s…|", i, got[i], want)
		}
	}
}

// A name is text in one cell: no bar parts it, no brace opens a macro, and no
// two backslashes stand together, which Jira reads as a line break.
func TestJiraRef(t *testing.T) {
	const link = "[CWE-1|https://x.example/]"
	for name, want := range map[string]string{
		"":             link,
		"a|b":          link + ` a\|b`,
		"{color} x":    link + ` \{color\} x`,
		`ends in \`:    link + " ends in \\\u200b",
		`\\UNC\share`:  link + " \\\u200b\\\u200bUNC\\\u200bshare",
		`\{html} \|`:   link + " \\\u200b\\{html\\} \\\u200b\\|",
		"two\n lines ": link + " two  lines",
	} {
		got := jiraRef(refs.Ref{Kind: refs.CWE, ID: "CWE-1", Name: name, URL: "https://x.example/"})
		if got != want || strings.Contains(got, `\\`) {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
	if got := jiraRef(refs.Ref{Kind: refs.OWASP, ID: "A03:2021", Name: "x"}); got != "A03:2021 x" {
		t.Errorf("without a page: %q", got)
	}
}

// manyRefs is more IDs than the editor takes: a merge can leave them.
func manyRefs() []string {
	var ids []string
	for i := range 60 {
		ids = append(ids, fmt.Sprintf("CWE-%d", 700+i), fmt.Sprintf("CVE-2024-%019d", 1000+i))
	}
	return append(ids, "API1:2023")
}

// Word has the same rows, with the IDs as links.
func TestWordReferences(t *testing.T) {
	files := wordParts(t, withRefs(t, refIDs...))
	doc, rels := files["word/document.xml"], files["word/_rels/document.xml.rels"]
	var rows []string
	for _, m := range regexp.MustCompile(`(?s)<w:tr[ >].*?</w:tr>`).FindAllString(doc, -1) {
		text := ""
		for _, w := range wordText.FindAllStringSubmatch(m, -1) {
			text += w[1]
		}
		for _, id := range refIDs {
			if !strings.Contains(text, id) {
				continue
			}
			rows = append(rows, id)
			r, _ := refs.Of(id)
			link := regexp.MustCompile(`<w:hyperlink r:id="([^"]+)"`).FindStringSubmatch(m)
			if (link != nil) != (r.URL != "") {
				t.Errorf("%s with the address %q: link %q\n%s", id, r.URL, link, m)
			} else if link != nil && !regexp.MustCompile(`<Relationship [^>]*Id="`+link[1]+`"[^>]*Target="`+regexp.QuoteMeta(r.URL)+`"`).MatchString(rels) {
				t.Errorf("%s leads elsewhere:\n%s", id, rels)
			}
		}
	}
	if got := strings.Join(rows, " "); got != "CWE-89 CWE-564 A03:2021 CVE-2024-3094" {
		t.Errorf("the rows: %s", got)
	}
}

// A Markdown destination has one line of the table for each, with the link.
func TestMarkdownReferences(t *testing.T) {
	p, err := exec.LookPath("pandoc")
	if err != nil {
		t.Skip("pandoc not installed")
	}
	r, _ := runner(t, p)
	r.Timeout = time.Minute
	in := withRefs(t, refIDs...)
	in.Findings[0].SetMeta("details", map[string]string{"Location": "POST /login"}) // a line break makes pandoc write the table as HTML
	res, err := r.Run(context.Background(), Exporter{ID: "md", Type: "pandoc", Format: "gfm"}, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`(?m)^\| (\*\*)?CWE(\*\*)? +\| \[CWE-89\]\(https://cwe\.mitre\.org/data/definitions/89\.html\).*\|$`,
		`(?m)^\| +\| \[CWE-564\]\(https://cwe\.mitre\.org/data/definitions/564\.html\).*\|$`,
		`(?m)^\| (\*\*)?OWASP(\*\*)? +\| .*A03:2021.*\|$`,
		`(?m)^\| (\*\*)?CVE(\*\*)? +\| \[CVE-2024-3094\]\(https://www\.cve\.org/CVERecord\?id=CVE-2024-3094\).*\|$`,
	} {
		if !regexp.MustCompile(want).Match(res.Data) {
			t.Errorf("no line %s in\n%s", want, res.Data)
		}
	}
}

// The PDF has the rows too, and a list longer than a page goes on over the next
// one: no ID is cut, none runs off the page.
func TestPDFReferences(t *testing.T) {
	if _, err := exec.LookPath("pdftotext"); err != nil {
		t.Skip("pdftotext not installed")
	}
	dir := t.TempDir()
	if got := tooWide(t, dir, Report(withRefs(t, manyRefs()...))); len(got) != 0 {
		t.Errorf("runs off the page:\n%s", strings.Join(got, "\n"))
	}
	b, err := exec.Command("pdftotext", "-layout", filepath.Join(dir, "report.pdf"), "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range manyRefs() {
		if !bytes.Contains(b, []byte(id)) {
			t.Errorf("the PDF lacks %s", id)
		}
	}
	tex, err := os.ReadFile(filepath.Join(dir, "report.tex"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(tex, []byte(`\href{https://cwe.mitre.org/data/definitions/700.html}`)) {
		t.Error("the PDF does not link an ID")
	}
}
