package export

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// appendixInput is a report with a summary, a section under Scope and overview
// and three appendices, the second of them without text.
func appendixInput(t *testing.T) Input {
	in := input(t)
	in.Report = []ReportText{
		{Name: "Executive summary", Body: "Three findings."},
		{Name: "Tools & <scripts>", Body: "nmap\n\n![shot](attachments/shot.png)", Appendix: true},
		{Name: "Hosts", Body: " \n", Appendix: true},
		{Name: "Scope", Body: "The web portal."},
		{Name: "Glossary", Body: "XSS: cross-site scripting", Appendix: true},
	}
	in.ReportAttachment = func(string) ([]byte, bool) { return pictureOf(t, 40, 20), true }
	return in
}

// inOrder fails the test when x does not hold each of parts once, one after the
// other.
func inOrder(t *testing.T, x string, parts ...string) {
	t.Helper()
	last := -1
	for _, p := range parts {
		i := strings.Index(x, p)
		if n := strings.Count(x, p); n != 1 {
			t.Errorf("%q is there %d times", p, n)
		} else if i < last {
			t.Errorf("%q is too early", p)
		}
		last = i
	}
	if t.Failed() {
		t.Logf("in:\n%s", x)
	}
}

// The appendices follow the last finding, each on a page of its own, in the
// order of the report sections. One without text is left out and takes no
// letter.
func TestAppendices(t *testing.T) {
	in := appendixInput(t)
	x := Report(in)
	inOrder(t, x, `<h1 id="rp-summary">`, "Three findings.", `<h1 id="rp-scope">`, "<h2>Scope</h2>\n<p>The web portal.</p>", `id="rp-F-002"`,
		`<div class="rp-newpage"></div>`+"\n"+`<h1 id="rp-appendix-a" class="unnumbered">Appendix A · Tools &amp; &lt;scripts&gt;</h1>`+"\n<p>nmap</p>\n", `alt="shot"`,
		`<div class="rp-newpage"></div>`+"\n"+`<h1 id="rp-appendix-b" class="unnumbered">Appendix B · Glossary</h1>`+"\n<p>XSS: cross-site scripting</p>\n")
	if strings.Contains(x, "Hosts") || strings.Contains(x, "<h2>Glossary</h2>") || strings.Count(x, "Appendix ") != 2 {
		t.Errorf("an empty appendix, or one that is a section too:\n%s", x)
	}
	want := []AppendixTitle{{"A", "Tools & <scripts>", "rp-appendix-a"}, {"B", "Glossary", "rp-appendix-b"}}
	if got := in.AppendixTitles(); !slices.Equal(got, want) {
		t.Errorf("the titles: %v, want %v", got, want)
	}
}

// An appendix that holds a comment alone prints nothing, so it is as empty as one
// without text. A comment beside text leaves the text.
func TestAppendixCommentOnly(t *testing.T) {
	in := input(t)
	in.Report = []ReportText{{Name: "Summary", Body: "Three findings."}, {Name: "Tools", Body: "<!-- todo -->\n\n<!-- and\nmore -->", Appendix: true},
		{Name: "Hosts", Body: "<!-- todo -->\n\nportal.example", Appendix: true}, {Name: "Markup", Body: "`<!-- raw HTML omitted -->`", Appendix: true}}
	want := []AppendixTitle{{"A", "Hosts", "rp-appendix-a"}, {"B", "Markup", "rp-appendix-b"}}
	if got := in.AppendixTitles(); !slices.Equal(got, want) {
		t.Errorf("the titles: %v, want %v", got, want)
	}
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "Confluence": XHTML(in, true), "HTML": XHTML(in, false)} {
		if strings.Contains(x, "Tools") || !strings.Contains(x, "Appendix A · Hosts</h1>") || !strings.Contains(x, "<p>portal.example</p>") {
			t.Errorf("the %s:\n%s", name, x)
		}
	}
}

// The summary is the first report section that is no appendix, printed once.
func TestAppendixFirstSection(t *testing.T) {
	in := input(t)
	in.Report = []ReportText{{Name: "Tools", Body: "nmap", Appendix: true}, {Name: "Summary", Body: "Three findings."}, {Name: "Scope", Body: "The web portal."}}
	x := Report(in)
	inOrder(t, x, `<h1 id="rp-summary">`, "<p>Three findings.</p>", `<table class="rp-counts">`, `<h1 id="rp-scope">`, "<h2>Scope</h2>", `<h1 id="rp-findings">`, "Appendix A · Tools", "<p>nmap</p>")
	if strings.Contains(x, "<h2>Summary</h2>") || strings.Contains(x, "<h2>Tools</h2>") {
		t.Errorf("the summary or the appendix is a section under Scope and overview:\n%s", x)
	}
}

func TestAppendixLetters(t *testing.T) {
	for n, want := range map[int]string{1: "A", 26: "Z", 27: "AA", 28: "AB", 52: "AZ", 53: "BA", 703: "AAA"} {
		if got := appendixLetter(n); got != want {
			t.Errorf("number %d is %s, want %s", n, got, want)
		}
	}
	in := input(t)
	for i := range 27 {
		in.Report = append(in.Report, ReportText{Name: fmt.Sprint("Part ", i), Body: "x", Appendix: true})
	}
	if got := in.AppendixTitles(); len(got) != 27 || got[26] != (AppendixTitle{"AA", "Part 26", "rp-appendix-aa"}) {
		t.Errorf("the titles: %v", got)
	}
}

// Confluence, the HTML and a destination with a template have them after the
// findings too, without a mark for a page.
func TestAppendicesXHTML(t *testing.T) {
	for _, macros := range []bool{false, true} {
		x := XHTML(appendixInput(t), macros)
		inOrder(t, x, "<h1>Executive summary</h1>", "<h1>Scope</h1>", "<h1>1 ", "<h1>3 ", "<h1>Appendix A · Tools &amp; &lt;scripts&gt;</h1>\n<p>nmap</p>", "<h1>Appendix B · Glossary</h1>\n<p>XSS")
		if strings.Contains(x, "rp-newpage") || strings.Contains(x, "Hosts") || strings.Contains(x, "<h1>Glossary</h1>") {
			t.Errorf("macros %v:\n%s", macros, x)
		}
	}
}

// Each appendix is a page of the preview, and the contents lead to it with the
// heading it has, as the PDF's do.
func TestAppendicesPreview(t *testing.T) {
	in := appendixInput(t)
	x := Preview(in)
	pages := sheetsOf(t, x)
	if len(pages) != 2+len(in.Findings)+2 {
		t.Fatalf("%d pages for %d findings and 2 appendices", len(pages), len(in.Findings))
	}
	inOrder(t, pages[1], `<a href="#rp-findings">`, `<a href="#rp-F-002">`,
		`<li><a href="#rp-appendix-a">Appendix A · Tools &amp; &lt;scripts&gt;</a></li>`, `<li><a href="#rp-appendix-b">Appendix B · Glossary</a></li>`, "</ul>")
	for i, a := range in.AppendixTitles() {
		page := pages[len(pages)-2+i]
		if !strings.Contains(page, `<div class="rp-body">`+"\n"+`<h1 id="`+a.Anchor+`" class="unnumbered">Appendix `+a.Letter+" · ") || strings.Count(x, `id="`+a.Anchor+`"`) != 1 {
			t.Errorf("appendix %s has no page of its own:\n%s", a.Letter, page)
		}
	}
	if !strings.Contains(pages[len(pages)-2], `alt="shot" width=`) {
		t.Error("the appendix's picture has no size")
	}
	if strings.Contains(x, "rp-newpage") {
		t.Error("the preview has the PDF's mark for a page")
	}
}

// A script gets every section in the order of the configuration, and is told
// which are appendices; another section is as it was.
func TestAppendixScript(t *testing.T) {
	r, dir := runner(t, "")
	writeFile(t, dir, "dump.sh", "#!/bin/sh\ncat\n", 0o755)
	res, err := r.Run(context.Background(), Exporter{ID: "s", Type: "script", Script: "dump.sh", Extension: "json"}, appendixInput(t))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Report []map[string]any }
	if err := json.Unmarshal(res.Data, &doc); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range doc.Report {
		a, has := s["appendix"]
		got = append(got, fmt.Sprint(s["name"], " ", has, " ", a))
	}
	want := []string{"Executive summary false <nil>", "Tools & <scripts> true true", "Hosts true true", "Scope false <nil>", "Glossary true true"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Without an appendix nothing of a report speaks of one, and its pages are the
// findings'.
func TestNoAppendices(t *testing.T) {
	in := reportInput(t)
	pages := map[string]int{"report": len(in.Findings)}
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "Confluence": XHTML(in, true), "HTML": XHTML(in, false)} {
		if strings.Count(x, "rp-newpage") != pages[name] || strings.Contains(strings.ToLower(x), "appendix") {
			t.Errorf("the %s:\n%s", name, x)
		}
	}
	if got := in.AppendixTitles(); len(got) != 0 {
		t.Errorf("titles: %v", got)
	}
}

// A config.yaml edited by hand can name a section that is not there, or make
// every section an appendix: the first says nothing, and with the second the
// summary has its counts alone.
func TestAppendicesLoadedByHand(t *testing.T) {
	texts := func(yaml string) Input {
		t.Helper()
		in := input(t)
		var err error
		if in.Cfg, err = config.Parse([]byte("report_sections: [Summary, Scope]\nappendices: " + yaml)); err != nil {
			t.Fatal(err)
		}
		for _, n := range in.Cfg.ReportSections {
			in.Report = append(in.Report, NewReportText(in.Cfg, n, "About "+n+"."))
		}
		return in
	}
	if x := Report(texts("[Nowhere]")); strings.Contains(x, "Appendix") || !strings.Contains(x, "About Summary.") || !strings.Contains(x, "<h2>Scope</h2>") {
		t.Errorf("an unknown name:\n%s", x)
	}
	x := Report(texts("[Scope, Summary]"))
	inOrder(t, x, `<h1 id="rp-summary">Executive summary</h1>`+"\n"+`<table class="rp-counts">`, `<h1 id="rp-scope">Scope and overview</h1>`+"\n"+`<table class="rp-kv">`, "Appendix A · Summary", "Appendix B · Scope")
}
