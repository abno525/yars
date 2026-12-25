package export

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
)

// testersCell is the Testers fact of a report's cover.
func testersCell(t *testing.T, x string) string {
	t.Helper()
	_, x, ok := strings.Cut(x, `<span class="rp-m" data-k="Testers">`)
	if !ok || strings.Contains(x, `data-k="Testers"`) {
		t.Fatalf("not one Testers line:\n%s", x)
	}
	x, _, _ = strings.Cut(x, "</span>")
	return x
}

// The cover names the testers it is given, in the PDF's and Word's report, the
// preview and the Full ZIP. Without a line it names the findings' authors.
func TestReportTesters(t *testing.T) {
	in := input(t)
	check := func(what, want string) {
		t.Helper()
		var buf bytes.Buffer
		if _, err := FullZip(&buf, in, t.TempDir(), nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		for where, x := range map[string]string{"report": Report(in), "preview": Preview(in), "Full ZIP": unzip(t, buf.Bytes())["acme/report.html"]} {
			if got := testersCell(t, x); got != want {
				t.Errorf("%s, %s: %q, want %q", what, where, got, want)
			}
		}
	}
	check("no line", "alice")
	in.Engagement.Testers = "~" // what the file has is the caller's to read
	check("a line that does not print", "alice")
	in.Testers = "Bea <b>, C&D"
	check("a line", "Bea &lt;b&gt;, C&amp;D")
	in.Testers, in.Findings = "", nil
	check("nobody", "—")
}

// Without a line the cover names who wrote a finding with others too, each
// person once. The JSON file names a finding's co-authors beside its author;
// the CSV and the SARIF name neither.
func TestTestersCoAuthors(t *testing.T) {
	in := input(t)
	in.Findings[0].Meta.CoAuthors = finding.Names{"eve", "the team", "bob"}
	in.Findings[1].Meta.Author, in.Findings[1].Meta.CoAuthors = "eve", finding.Names{"alice"}
	in.Findings[1].Meta.FoundBy = finding.Names{"zoe", "the scanner"}
	for where, x := range map[string]string{"report": Report(in), "preview": Preview(in)} {
		if got := testersCell(t, x); got != "alice, bob, eve, zoe" {
			t.Errorf("%s: %q", where, got)
		}
	}
	doc := jsonMap(t, dataOf(t, "json", in).Data)
	f := findingIn(t, doc, in.Findings[0].Meta.ID)
	if got, _ := f["co_authors"].([]any); len(got) != 2 || got[0] != "eve" || got[1] != "bob" {
		t.Errorf("JSON: %v", f["co_authors"])
	}
	if _, has := findingIn(t, doc, "F-003")["co_authors"]; has {
		t.Error("JSON: a key without co-authors")
	}
	if got, _ := findingIn(t, doc, in.Findings[1].Meta.ID)["found_by"].([]any); len(got) != 1 || got[0] != "zoe" {
		t.Errorf("JSON: found by %v", got)
	}
	for _, id := range []string{"csv", "sarif"} {
		if b := string(dataOf(t, id, in).Data); strings.Contains(b, "bob") || strings.Contains(b, "zoe") {
			t.Errorf("%s names a co-author or a finder:\n%s", id, b)
		}
	}
}

// A script reads the line the cover prints.
func TestScriptTesters(t *testing.T) {
	r, dir := runner(t, "")
	writeFile(t, dir, "dump.sh", "#!/bin/sh\ncat\n", 0o755)
	in := input(t)
	in.Engagement.Testers, in.Engagement.Brand, in.Engagement.AI = "~", "acme", "off"
	for line, want := range map[string]string{"": "alice", "Bea, Carl": "Bea, Carl"} {
		in.Testers = line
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
		if e := doc.Engagement; e["testers"] != want || e["name"] != "ACME Web" || e["brand"] != "acme" || e["ai"] != "off" {
			t.Errorf("%q: the script reads %v", line, e)
		}
	}
	if in.Engagement.Testers != "~" {
		t.Errorf("the input was changed: %q", in.Engagement.Testers)
	}
}

// Names of 200 characters, and one long word, wrap in their column of the PDF's
// cover, which stays one page.
func TestPDFTestersReal(t *testing.T) {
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
	in := input(t)
	for what, line := range map[string]string{
		"names":    strings.TrimSuffix(strings.Repeat("Alice Example, ", 13), ", "),
		"one word": strings.Repeat("x", 200),
		"email":    "alice.example@security-testing.example",
	} {
		in.Testers = line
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
		pages := strings.Split(string(text), "\f")
		_, facts, ok := strings.Cut(pages[0], "TESTERS")
		if !ok || !strings.Contains(facts, "ACME") || len(pages) < 2 || !strings.Contains(pages[1], "Contents") {
			t.Errorf("%s: the cover:\n%s\nthe next page:\n%s", what, pages[0], pages[1])
		}
		if regexp.MustCompile(`x{40}|example@security-testing\.example`).MatchString(facts) {
			t.Errorf("%s: a word runs out of its column:\n%s", what, facts)
		}
	}
}

// The Word report has the line in its cell of the cover.
func TestWordTestersReal(t *testing.T) {
	in := input(t)
	in.Testers = "Bea & Carl"
	got := styled(wordParts(t, in)["word/document.xml"], "CoverValue")
	if len(got) != 4 || got[2] != "Bea &amp; Carl" || got[3] != "ACME" {
		t.Errorf("the facts: %q", got)
	}
}
