package export

import (
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// gapInput has three findings of an engagement with more: their IDs have gaps
// and are in another order than their severities.
func gapInput(t *testing.T) Input {
	t.Helper()
	first := mk(t, "F-001", "Session fixation", "medium", "complete", nil)
	third := mk(t, "F-003", "Missing HSTS", "low", "complete", nil)
	last := mk(t, "F-007", "SQL injection", "high", "complete", map[string]string{"Impact": "![shot](attachments/shot.png)"})
	return Input{Engagement: store.Engagement{ID: "acme", Name: "ACME Web"}, Findings: []*finding.Finding{first, third, last}, Cfg: config.Default(),
		Attachment: func(*finding.Finding, string) ([]byte, bool) { return pictureOf(t, 40, 20), true }}
}

// A document numbers its findings 1 to N in the order it prints them, by
// severity or by hand. Of the IDs only the anchors and the names of the
// pictures are left, which no reader sees as a finding's number.
func TestReportNumbersWithoutGaps(t *testing.T) {
	unseen := regexp.MustCompile(` (?:id|href|src)="[^"]*"`)
	for _, c := range []struct {
		order, titles []string
	}{
		{nil, []string{"SQL injection", "Session fixation", "Missing HSTS"}},
		{[]string{"F-003", "F-007"}, []string{"Missing HSTS", "SQL injection", "Session fixation"}},
	} {
		in := gapInput(t)
		in.Order = c.order
		z, err := HTMLZip(in)
		if err != nil {
			t.Fatal(err)
		}
		docs := map[string]string{"report": Report(in), "preview": Preview(in), "HTML ZIP": unzip(t, z.Data)["acme/index.html"]}
		for name, x := range docs {
			if m := regexp.MustCompile(`.*F-0.*`).FindString(unseen.ReplaceAllString(x, "")); m != "" {
				t.Errorf("order %v: the %s has an ID: %s", c.order, name, m)
			}
		}
		for i, title := range c.titles {
			n := string(rune('1' + i))
			row, head := `<tr><td class="fid">`+n+`</td><td>`+title+`</td>`, `<span class="rp-fid">`+n+`</span> <span class="rp-ftitle">`+title+`</span>`
			for name, wants := range map[string][]string{"report": {row, head}, "preview": {row, head, `<span>` + n + `</span> ` + title + `</a></li>`}, "HTML ZIP": {"<h1>" + n + " " + title + "</h1>"}} {
				for _, want := range wants {
					if strings.Count(docs[name], want) != 1 {
						t.Errorf("order %v: the %s lacks %s", c.order, name, want)
					}
				}
			}
		}
		if !strings.Contains(docs["report"], `<table class="rp-overview"><thead><tr><th>No.</th><th>Finding</th>`) {
			t.Errorf("order %v: the overview's head", c.order)
		}
	}
}

// An ID the team wrote in a text is the team's: no document makes a number of
// it, which docs/exporters.md says.
func TestIDInATextStays(t *testing.T) {
	in := gapInput(t)
	in.Findings[0].SetSection("Impact", "As bad as F-007, see there.")
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "XHTML": XHTML(in, false)} {
		if !strings.Contains(x, "As bad as F-007, see there.") {
			t.Errorf("the %s changed the text", name)
		}
	}
}

// The text for Confluence, HTML and other formats counts the findings. An old
// repository can have two with one ID: each has a number of its own.
func TestXHTMLNumbers(t *testing.T) {
	in := input(t)
	in.Findings = append(in.Findings, mk(t, "F-001", "Open redirect", "high", "complete", nil))
	for _, macros := range []bool{false, true} {
		inOrder(t, XHTML(in, macros), "<h1>1 SQL injection</h1>", "<h1>2 Open redirect</h1>", "<h1>3 XSS</h1>", "<h1>4 Missing HSTS</h1>")
	}
	inOrder(t, Report(in), `<span class="rp-fid">1</span> <span class="rp-ftitle">SQL injection</span>`, `<span class="rp-fid">2</span> <span class="rp-ftitle">Open redirect</span>`)
}

// A finding's own page at Confluence is headed by its ID, as its title is: it
// would be number 1 on every such page. The page of several findings numbers
// them, and so does a file of one.
func TestConfluencePageKeepsID(t *testing.T) {
	push := func(in Input) (title, body string) {
		t.Helper()
		c := &fakeConfluence{pages: map[string]*fakePage{}}
		r, e := confSetup(t, c)
		if _, err := r.Run(context.Background(), e, in); err != nil {
			t.Fatal(err)
		}
		return c.pages["1"].Title, c.writes[len(c.writes)-1]
	}
	if title, body := push(oneFinding(t)); title != "F-001 SQL injection — ACME Web" || !strings.HasPrefix(body, "<h1>F-001 SQL injection</h1>") {
		t.Errorf("one finding: %q\n%s", title, body)
	}
	in := input(t)
	in.Findings = in.Findings[:2]
	if title, body := push(in); title != "ACME Web — findings" {
		t.Errorf("two findings: %q", title)
	} else {
		inOrder(t, body, "<h1>1 SQL injection</h1>", "<h1>2 Missing HSTS</h1>")
	}
	r, _ := runner(t, "")
	res, err := r.Run(context.Background(), Exporter{ID: "c", Type: "confluence"}, oneFinding(t))
	if err != nil || !strings.Contains(string(res.Data), "<h1>1 SQL injection</h1>") {
		t.Errorf("a file of one finding: %v\n%s", err, res.Data)
	}
}

// In the PDF's contents the titles stand below each other, those behind a
// number of two digits too.
func TestPDFNumbersInLine(t *testing.T) {
	p, err := exec.LookPath("pandoc")
	if err != nil {
		t.Skip("pandoc not installed")
	}
	for _, tool := range []string{"xelatex", "pdftotext"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	in := gapInput(t)
	in.Findings = nil
	for i := range 12 {
		in.Findings = append(in.Findings, mk(t, fmt.Sprintf("F-%03d", 20+3*i), "Weak cipher", "low", "complete", nil))
	}
	r, _ := runner(t, p)
	r.Timeout = 2 * time.Minute
	res, err := r.Run(context.Background(), Exporter{ID: "pdf", Type: "pandoc", Format: "pdf"}, in)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "r.pdf")
	if err := os.WriteFile(file, res.Data, 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command("pdftotext", "-bbox", "-f", "2", "-l", "2", file, "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	// the first twelve are the contents', then comes the overview
	at := regexp.MustCompile(`<word xMin="([\d.]+)"[^>]*>Weak</word>`).FindAllStringSubmatch(string(b), 12)
	if len(at) != 12 {
		t.Fatalf("%d findings in the contents:\n%s", len(at), b)
	}
	for i, m := range at {
		if m[1] != at[0][1] {
			t.Errorf("the title of finding %d stands at %s, the first at %s", i+1, m[1], at[0][1])
		}
	}
	// a finding's head has its number beside the title, as Word's
	if b, err = exec.Command("pdftotext", "-layout", file, "-").Output(); err != nil {
		t.Fatal(err)
	}
	if n := len(regexp.MustCompile(`(?m)^\f? *\d+ +Weak cipher *–?$`).FindAll(b, -1)); n != 12 {
		t.Errorf("%d heads with the number beside the title:\n%s", n, b)
	}
}

func TestNumbersAreInReportOrder(t *testing.T) {
	in := input(t)
	if got, want := in.Numbers(), map[string]int{"F-001": 1, "F-003": 2, "F-002": 3}; !maps.Equal(got, want) {
		t.Errorf("by severity: %v, want %v", got, want)
	}
	in.Order = []string{"F-002"}
	if got, want := in.Numbers(), map[string]int{"F-002": 1, "F-001": 2, "F-003": 3}; !maps.Equal(got, want) {
		t.Errorf("by hand: %v, want %v", got, want)
	}
	// of two with one ID the first counts, and the other has its place
	in.Order, in.Findings = nil, append(in.Findings, mk(t, "F-001", "Open redirect", "high", "complete", nil))
	if got, want := in.Numbers(), map[string]int{"F-001": 1, "F-003": 3, "F-002": 4}; !maps.Equal(got, want) {
		t.Errorf("two with one ID: %v, want %v", got, want)
	}
}
