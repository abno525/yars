package export

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/store"
)

// riskHigh is the line of a report whose overall risk is high.
const riskHigh = `<p class="rp-risk"><span class="rp-risklabel">Overall risk</span> <span class="rp-sev tag sev-high" data-bg="C4520F" data-fg="FFFFFF">high</span></p>` + "\n"

// The overall risk stands on the cover, over the bar, and in the summary, over
// the counts, below the summary's text.
func TestReportRisk(t *testing.T) {
	in := reportInput(t)
	in.Engagement.Risk = "high"
	x := Report(in)
	if n := strings.Count(x, "rp-risk\""); n != 2 {
		t.Fatalf("%d lines", n)
	}
	cover, rest, _ := strings.Cut(x, "</p>\n</div>\n")
	if !strings.Contains(cover, "</p>\n"+riskHigh+`<p class="rp-bar">`) {
		t.Errorf("the cover:\n%s", cover)
	}
	if !strings.Contains(rest, "issues.</p>\n\n"+riskHigh+`<table class="rp-counts">`) {
		t.Errorf("the summary:\n%s", rest)
	}

	// a severity of the team's own, with characters HTML reads
	in.Cfg.Severities = append(slices.Clone(in.Cfg.Severities), "<b>&x")
	in.Engagement.Risk = "<b>&x"
	if x := Report(in); strings.Count(x, `data-bg="E6E8EC" data-fg="0F172A">&lt;b&gt;&amp;x</span></p>`) != 2 {
		t.Errorf("a severity of the team's own:\n%s", x)
	}
}

// The filters of the PDF and of Word see spans only: pandoc drops the class of
// a paragraph. Each class they read for the cover's risk is on a span there.
func TestFiltersFindTheRisk(t *testing.T) {
	in := input(t)
	in.Engagement.Risk = "high"
	cover, _, _ := strings.Cut(Report(in), "</p>\n</div>\n")
	for _, class := range []string{"rp-risklabel", "rp-sev"} {
		if strings.Count(cover, `<span class="`+class) != 1 {
			t.Errorf("no span, or several, of the class %s on the cover:\n%s", class, cover)
		}
		for name, lua := range map[string][]byte{"pdf": themeFilter, "word": wordFilter} {
			_, fn, _ := strings.Cut(string(lua), "local function cover(div)")
			fn, _, _ = strings.Cut(fn, "\nend\n")
			if !strings.Contains(fn, "s['"+class+"']") {
				t.Errorf("the %s filter's cover does not read %s", name, class)
			}
		}
	}
	if !bytes.Contains(themeTemplate, []byte(`\newcommand{\yarsrisk}`)) {
		t.Error("the template has no command for the risk")
	}
}

// Without a risk, and with one that is no severity, every output is what it is
// for an engagement without the key.
func TestReportWithoutRisk(t *testing.T) {
	plain := reportInput(t)
	for _, risk := range []store.RiskName{"~", "extreme", "High", " "} {
		in := reportInput(t)
		in.Engagement.Risk = risk
		if Report(in) != Report(plain) || Preview(in) != Preview(plain) {
			t.Errorf("the risk %q changes the report", risk)
		}
	}
	if x := Report(plain) + Preview(plain); strings.Contains(x, "risk") {
		t.Errorf("a report without a risk:\n%s", x)
	}
}

// What has no cover and no summary has no risk: the HTML ZIP and what
// Confluence and a pandoc template get.
func TestHTMLZipNoRisk(t *testing.T) {
	page := func(risk store.RiskName) string {
		t.Helper()
		in := reportInput(t)
		in.Engagement.Risk = risk
		res, err := HTMLZip(in)
		if err != nil {
			t.Fatal(err)
		}
		return unzip(t, res.Data)["acme/index.html"] + XHTML(in, true)
	}
	if got, want := page("high"), page(""); got != want || got == "" {
		t.Errorf("with a risk:\n%s\nwithout:\n%s", got, want)
	}
}

func TestFullZipRisk(t *testing.T) {
	in := input(t)
	in.Engagement.Risk = "high"
	var buf bytes.Buffer
	if _, err := FullZip(&buf, in, t.TempDir(), nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if x := unzip(t, buf.Bytes())["acme/report.html"]; strings.Count(x, riskHigh) != 2 {
		t.Errorf("report.html:\n%s", x)
	}
}

func TestPreviewRisk(t *testing.T) {
	in := reportInput(t)
	in.Engagement.Risk = "high"
	pages := sheetsOf(t, Preview(in))
	if !strings.Contains(pages[0], riskHigh+`<p class="rp-bar">`) || !strings.Contains(pages[1], riskHigh+`<table class="rp-counts">`) {
		t.Errorf("the preview:\n%s\n%s", pages[0], pages[1])
	}
	if strings.Contains(strings.Join(pages, ""), "style=") {
		t.Error("an inline style")
	}
}

// A script gets the risk by the same rule: a value that is no severity is not
// passed on.
func TestScriptRisk(t *testing.T) {
	r, dir := runner(t, "")
	writeFile(t, dir, "dump.sh", "#!/bin/sh\ncat\n", 0o755)
	for risk, want := range map[store.RiskName]any{"high": "high", "~": nil, "extreme": nil, "": nil} {
		in := input(t)
		in.Engagement.Risk = risk
		res, err := r.Run(context.Background(), Exporter{ID: "s", Type: "script", Script: "dump.sh", Extension: "json"}, in)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Engagement map[string]any `json:"engagement"`
		}
		if err := json.Unmarshal(res.Data, &doc); err != nil {
			t.Fatal(err)
		}
		if got, ok := doc.Engagement["risk"]; got != want || ok != (want != nil) || doc.Engagement["name"] != "ACME Web" {
			t.Errorf("%q: the script reads %v", risk, doc.Engagement)
		}
	}
}

// The Word report has the risk on its cover, below the subtitle, and over the
// counts. Without one the cover has no line for it, and the subtitle keeps the
// space below it that its style has.
func TestWordRiskReal(t *testing.T) {
	in := reportInput(t)
	in.Cfg.Severities = append(slices.Clone(in.Cfg.Severities), "50%&more")
	in.Engagement.Risk = "50%&more"
	doc := wordParts(t, in)["word/document.xml"]
	line := regexp.MustCompile(`^Overall risk[ \x{2002}]+50%&amp;MORE\x{2002}+$`)
	if got := styled(doc, "CoverRisk"); len(got) != 1 || !line.MatchString(got[0]) {
		t.Errorf("the cover: %q", got)
	}
	after := doc[strings.Index(doc, `w:val="CoverSubtitle"`):]
	if !strings.HasPrefix(after, `w:val="CoverSubtitle"/><w:spacing w:after="200"`) || strings.Index(after, `w:val="CoverRisk"`) > strings.Index(after, `w:val="CoverCounts"`) {
		t.Errorf("the line is not between the subtitle and the counts:\n%.1500s", after)
	}
	summary := doc[strings.LastIndex(doc, "Executive summary"):strings.LastIndex(doc, "Scope and overview")]
	if i := strings.Index(summary, "Overall risk"); i < 0 || i > strings.Index(summary, "<w:tbl>") || !strings.Contains(summary[i:], "MORE") {
		t.Errorf("the summary:\n%s", summary)
	}

	in.Engagement.Risk = "~"
	doc = wordParts(t, in)["word/document.xml"]
	if len(styled(doc, "CoverRisk")) != 0 || strings.Contains(doc, "Overall risk") || strings.Contains(doc, `w:val="CoverSubtitle"/><w:spacing`) {
		t.Error("a line without a risk")
	}
}

// The PDF has the risk on its first page and in the summary, and the cover
// stays one page, also with a long title and a logo. A title that fills the
// cover without a risk still fits with one.
func TestPDFRiskReal(t *testing.T) {
	p, err := exec.LookPath("pandoc")
	if err != nil {
		t.Skip("pandoc not installed")
	}
	for _, tool := range []string{"xelatex", "pdftotext"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	r, _ := runner(t, p)
	r.Timeout = 2 * time.Minute
	in := reportInput(t)
	in.Engagement.Start, in.Engagement.End = "2026-11-04", "2026-11-07"
	in.Cfg.Severities = append(slices.Clone(in.Cfg.Severities), "50%&more_#1")
	pages := func(in Input) []string {
		t.Helper()
		res, err := r.Run(context.Background(), Exporter{ID: "pdf", Type: "pandoc", Format: "pdf"}, in)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "r.pdf")
		if err := os.WriteFile(file, res.Data, 0o600); err != nil {
			t.Fatal(err)
		}
		text, err := exec.Command("pdftotext", "-layout", file, "-").Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimRight(string(text), "\f\n"), "\f")
	}
	check := func(what, tag string, in Input) {
		t.Helper()
		got := pages(in)
		line := regexp.MustCompile(`(?m)^ *Overall risk +` + regexp.QuoteMeta(tag) + `$`)
		if !line.MatchString(got[0]) || !strings.Contains(got[0], "1 high") || !strings.Contains(got[0], "TESTERS") {
			t.Errorf("%s: the first page:\n%s", what, got[0])
		}
		if len(got) < 3 || !strings.Contains(got[1], "Contents") || len(line.FindAllString(strings.Join(got[1:], "\n"), -1)) != 1 {
			t.Errorf("%s: the pages after the cover:\n%s", what, strings.Join(got[1:], "\n"))
		}
	}
	in.Engagement.Risk = "high"
	check("a risk", "HIGH", in)
	in.Engagement.Risk = "50%&more_#1"
	check("a severity with the characters of LaTeX", "50%&MORE_#1", in)
	in.Engagement.Risk = "high"
	in.Engagement.Name = strings.TrimSpace(strings.Repeat("Customer portal and payment area ", 3))
	in.Brand = Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F2C230", Classification: "ACME RESTRICTED", Logo: logoPNG(t, 300, 80)}
	check("a long title and a logo", "HIGH", in)
	in.Engagement.Name = strings.TrimSpace(strings.Repeat("Customer portal ", 11)) // seven lines
	full := pages(in)
	in.Engagement.Risk = ""
	got := pages(in)
	if strings.Contains(strings.Join(got, "\n"), "Overall risk") {
		t.Errorf("without a risk:\n%s", strings.Join(got, "\n"))
	}
	if strings.Contains(got[1], "Contents") && !strings.Contains(full[1], "Contents") {
		t.Errorf("the risk pushes the cover on a second page:\n%s", full[1])
	}
}
