package export

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/wstg"
)

// coveredInput is a report whose findings are F-001, F-003 and F-002, by
// number, with an appendix. Of the guide's tests three have a state.
func coveredInput(t *testing.T) Input {
	in := reportInput(t)
	in.Report = append(in.Report, ReportText{Name: "Tools", Body: "nmap", Appendix: true})
	in.Coverage = store.Coverage{WSTG: "4.2", Tests: []store.CoverageRow{
		{Test: "WSTG-INFO-01", State: store.CoverageTested, Note: `the "shop" & <b>`, Findings: []string{"F-002", "F-009", "F-001"}},
		{Test: "WSTG-INFO-02", State: store.CoverageNotTested, Note: "no time", Findings: []string{"F-009"}},
		{Test: "WSTG-INPV-05", State: store.CoverageNotApplicable},
	}}
	return in
}

const (
	coverageSums = `<table class="rp-coverage"><thead><tr><th>Chapter</th><th>Tests</th><th>Tested</th><th>Not tested</th><th>Not applicable</th></tr></thead><tbody>` + "\n" +
		"<tr><td>Information Gathering</td><td>10</td><td>1</td><td>1</td><td>0</td></tr>\n"
	coverageInfo = "<h2>Information Gathering</h2>\n" + `<table class="rp-coverage"><thead><tr><th>ID</th><th>Test</th><th>State</th><th>Findings</th><th>Note</th></tr></thead><tbody>` + "\n" +
		"<tr><td>WSTG-INFO-01</td><td>Conduct Search Engine Discovery Reconnaissance for Information Leakage</td><td>Tested</td><td>1, 3</td><td>the &#34;shop&#34; &amp; &lt;b&gt;</td></tr>\n" +
		"<tr><td>WSTG-INFO-02</td><td>Fingerprint Web Server</td><td>Not tested</td><td></td><td>no time</td></tr>\n</tbody></table>\n"
)

// The chapter stands after the findings and before the appendices, on a page of
// its own: the guide, the counts of all its chapters, then the tests that have a
// state, by chapter. It is there once a test has one.
func TestReportCoverage(t *testing.T) {
	in := coveredInput(t)
	x := withoutColumns(Report(in))
	inOrder(t, x, `id="rp-F-002"`, `<div class="rp-newpage"></div>`+"\n"+`<h1 id="rp-coverage">Test coverage</h1>`+"\n<p>"+wstg.Credit+"</p>\n"+coverageSums, coverageInfo,
		"<td>WSTG-INPV-05</td>", `<div class="rp-newpage"></div>`+"\n"+`<h1 id="rp-appendix-a"`)
	pages := sheetsOf(t, withoutColumns(Preview(in)))
	if len(pages) != 2+len(in.Findings)+2 {
		t.Fatalf("%d pages", len(pages))
	}
	inOrder(t, pages[2+len(in.Findings)], `<h1 id="rp-coverage">Test coverage</h1>`, wstg.Credit, coverageSums, coverageInfo)
	for name, x := range map[string]string{"report": x, "preview": Preview(in)} {
		if got := strings.Count(x, "<tr><td>WSTG-"); got != 3 {
			t.Errorf("the %s has %d tests, want the 3 with a state", name, got)
		}
		for _, c := range wstg.Chapters() {
			if !strings.Contains(x, fmt.Sprintf("<tr><td>%s</td><td>%d</td>", esc(c.Name), len(c.Tests))) {
				t.Errorf("the %s does not count the tests of %s", name, c.Name)
			}
			set := c.Name == "Information Gathering" || c.Name == "Input Validation Testing"
			if strings.Contains(x, ">"+esc(c.Name)+"</h2>") != set {
				t.Errorf("the %s: a heading for %s is %v, want %v", name, c.Name, !set, set)
			}
		}
	}
	in.Coverage = store.Coverage{WSTG: "4.2"}
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "HTML": XHTML(in, false), "Confluence": XHTML(in, true)} {
		if strings.Contains(x, "Test coverage") || strings.Contains(x, "rp-coverage") || strings.Contains(x, "WSTG") {
			t.Errorf("the %s without a state has the chapter:\n%s", name, x)
		}
	}
}

// Without a finding the chapter is there too.
func TestReportCoverageNoFindings(t *testing.T) {
	in := coveredInput(t)
	in.Findings = nil
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in)} {
		inOrder(t, x, `<h1 id="rp-findings">`, `<h1 id="rp-coverage">`, `<h1 id="rp-appendix-a"`)
		if !strings.Contains(x, "<td>Tested</td><td></td>") {
			t.Errorf("the %s names a finding:\n%s", name, x)
		}
	}
}

// Nothing a reader gets has the ID of a finding that the report does not have.
func TestCoverageNamesOnlyItsFindings(t *testing.T) {
	in := coveredInput(t)
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "HTML": XHTML(in, false), "Confluence": XHTML(in, true)} {
		if strings.Contains(x, "F-009") {
			t.Errorf("the %s names F-009", name)
		}
	}
	// the numbers are those of the report, whatever its order is; by severity
	// they are 1 and 3
	in.Order = []string{"F-003", "F-001", "F-002"}
	if x := Report(in); !strings.Contains(x, "<td>Tested</td><td>2, 3</td>") {
		t.Errorf("in another order:\n%s", x)
	}
	in.Findings = in.Findings[:0:0]
	for _, f := range coveredInput(t).Findings {
		if f.Meta.ID == "F-002" {
			in.Findings = append(in.Findings, f)
		}
	}
	if x := Report(in); !strings.Contains(x, "<td>Tested</td><td>1</td>") {
		t.Errorf("one finding alone:\n%s", x)
	}
}

func TestPreviewContentsCoverage(t *testing.T) {
	in := coveredInput(t)
	want := []Chapter{{1, "Executive summary", "rp-summary"}, {2, "Scope and overview", "rp-scope"}, {3, "Findings", "rp-findings"}, {4, "Test coverage", "rp-coverage"}}
	if got := in.Chapters(); !slices.Equal(got, want) {
		t.Errorf("the chapters: %v", got)
	}
	const entry = `<li><a href="#rp-coverage"><span>4</span> Test coverage</a></li>`
	inOrder(t, sheetsOf(t, Preview(in))[1], `<li><a href="#rp-findings">`, `<a href="#rp-F-002">`, entry, `<li><a href="#rp-appendix-a">`)
	in.Coverage = store.Coverage{}
	if got := in.Chapters(); !slices.Equal(got, want[:3]) {
		t.Errorf("without a state: %v", got)
	}
}

func TestCoverageInDocuments(t *testing.T) {
	in := coveredInput(t)
	for _, macros := range []bool{false, true} {
		x := XHTML(in, macros)
		inOrder(t, x, "<h1>3 ", "<h1>Test coverage</h1>\n<p>"+wstg.Credit+"</p>\n"+coverageSums, coverageInfo, "<h1>Appendix A ")
		_, chapter, _ := strings.Cut(x, "<h1>Test coverage</h1>")
		chapter, _, _ = strings.Cut(chapter, "<h1>")
		dec := xml.NewDecoder(strings.NewReader("<div>" + chapter + "</div>"))
		for {
			if _, err := dec.Token(); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatal(err)
			}
		}
	}
	z, err := HTMLZip(in)
	if err != nil {
		t.Fatal(err)
	}
	if x := unzip(t, z.Data)["acme/index.html"]; !strings.Contains(x, coverageInfo) {
		t.Errorf("the HTML ZIP:\n%s", x)
	}
	var full bytes.Buffer
	if _, err := FullZip(&full, in, t.TempDir(), nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if x := withoutColumns(unzip(t, full.Bytes())["acme/report.html"]); !strings.Contains(x, coverageInfo) {
		t.Errorf("the Full ZIP:\n%s", x)
	}
}

// A page pushed to Confluence has it, unless it is one finding's own.
func TestCoverageConfluencePush(t *testing.T) {
	in := coveredInput(t)
	one := in
	one.Findings = in.Findings[:1]
	for _, c := range []struct {
		in   Input
		want bool
	}{{in, true}, {one, false}} {
		c1 := &fakeConfluence{pages: map[string]*fakePage{}}
		r, e := confSetup(t, c1)
		if _, err := r.Run(context.Background(), e, c.in); err != nil {
			t.Fatal(err)
		}
		if all := strings.Join(c1.writes, "\n"); len(c1.writes) == 0 || strings.Contains(all, "Test coverage") != c.want || strings.Contains(all, "WSTG-INFO-02") != c.want {
			t.Errorf("a page of %d findings:\n%s", len(c.in.Findings), all)
		}
	}
}

// A script and the JSON download get the IDs of the findings they have, no
// others, and null where no test has a state. CSV and SARIF are findings alone.
func TestCoverageData(t *testing.T) {
	r, dir := runner(t, "")
	writeFile(t, dir, "dump.sh", "#!/bin/sh\ncat\n", 0o755)
	const want = `{"tests":[{"test":"WSTG-INFO-01","state":"tested","note":"the \"shop\" & <b>","findings":["F-001","F-002"]},` +
		`{"test":"WSTG-INFO-02","state":"not-tested","note":"no time","findings":[]},{"test":"WSTG-INPV-05","state":"not-applicable","note":"","findings":[]}],"wstg":"4.2"}`
	for want, in := range map[string]Input{want: coveredInput(t), "null": input(t)} {
		script, err := r.Run(context.Background(), Exporter{ID: "s", Type: "script", Script: "dump.sh", Extension: "json"}, in)
		if err != nil {
			t.Fatal(err)
		}
		data, err := r.Run(context.Background(), Exporter{ID: "j", Type: "data", Format: "json"}, in)
		if err != nil {
			t.Fatal(err)
		}
		for name, b := range map[string][]byte{"the script": script.Data, "the JSON": data.Data} {
			var doc map[string]json.RawMessage
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := json.Compact(&got, doc["coverage"]); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if s := strings.NewReplacer(`\u0026`, "&", `\u003c`, "<", `\u003e`, ">").Replace(got.String()); s != want {
				t.Errorf("%s has %s\nwant %s", name, s, want)
			}
		}
	}
	for _, format := range []string{"csv", "sarif"} {
		res, err := r.Run(context.Background(), Exporter{ID: format, Type: "data", Format: format}, coveredInput(t))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(res.Data, []byte("WSTG")) || bytes.Contains(res.Data, []byte("no time")) {
			t.Errorf("%s has the coverage:\n%s", format, res.Data)
		}
	}
}

// The chapter's words are the language's; the guide's names stay as they are.
func TestCoverageLanguage(t *testing.T) {
	in := coveredInput(t)
	in.Brand.Words = Words{"chapter.coverage": "Prüfungen & mehr", "coverage.chapter": "Kapitel", "coverage.nottested": "Nicht geprüft", "coverage.note": "Notiz"}
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "HTML": XHTML(in, false)} {
		for _, want := range []string{">Prüfungen &amp; mehr</h1>", "<th>Kapitel</th>", "<th>Nicht geprüft</th>", "<td>Nicht geprüft</td>", "<th>Notiz</th>", ">Information Gathering</h2>"} {
			if !strings.Contains(x, want) {
				t.Errorf("the %s lacks %s", name, want)
			}
		}
	}
}

// The longest notes, and a finding for every test, stay on the page.
func TestPDFCoverageStaysOnThePage(t *testing.T) {
	in := input(t)
	for i, c := range wstg.Chapters() {
		for _, test := range c.Tests {
			in.Coverage.Tests = append(in.Coverage.Tests, store.CoverageRow{Test: test.ID, State: store.CoverageStates[i%3], Findings: []string{"F-001", "F-002", "F-003"},
				Note: []string{longText, longURL, ""}[i%3]})
		}
	}
	if got := tooWide(t, t.TempDir(), Report(in)); len(got) != 0 {
		t.Errorf("runs off the page:\n%s", strings.Join(got, "\n"))
	}
}

func TestWordCoverageReal(t *testing.T) {
	doc := wordParts(t, coveredInput(t))["word/document.xml"]
	want := []string{"1 · Executive summary", "2 · Scope and overview", "3 · Findings", "4 · Test coverage", "Appendix A · Tools"}
	for _, style := range []string{"Heading1", "TOC1"} {
		if got := styled(doc, style); !slices.Equal(got, want) {
			t.Errorf("%s: %q", style, got)
		}
	}
	if h := styled(doc, "Heading3"); !slices.Contains(h, "Information Gathering") || slices.Contains(h, "Client-side Testing") {
		t.Errorf("the chapters of the guide: %q", h)
	}
	if !strings.Contains(doc, "WSTG-INFO-01") || !strings.Contains(doc, "no time") {
		t.Error("Word lacks a test")
	}
}
