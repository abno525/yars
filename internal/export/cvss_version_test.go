package export

import (
	"context"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
)

const (
	vec31  = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N" // input's F-001
	vec40a = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:L/VA:N/SC:N/SI:L/SA:N"
)

// bothVersions is input with a 4.0 vector on F-003 and reasons for the metrics
// with the longest names.
func bothVersions(t *testing.T) (in Input, f *finding.Finding) {
	t.Helper()
	in = input(t)
	f = in.Findings[2]
	f.SetMeta("severity", cvss.Derive(vec40a, ""))
	f.SetMeta("cvss", vec40a)
	f.SetMeta("cvss_reasons", map[string]string{"VC": longText, "SI": "reaches the backup"})
	return in, f
}

// scoreText is the score of a vector as a report prints it.
func scoreText(t *testing.T, vector string) string {
	t.Helper()
	v, err := cvss.Parse(vector)
	if err != nil {
		t.Fatal(err)
	}
	sc, _ := cvss.Score(v)
	return cvss.FormatScore(sc)
}

// pdfText is the text of the PDF made of HTML, laid out as on its pages.
func pdfText(t *testing.T, html string) string {
	t.Helper()
	needTools(t, "pdftotext")
	dir := t.TempDir()
	if got := tooWide(t, dir, html); len(got) != 0 {
		t.Errorf("runs off the page:\n%s", strings.Join(got, "\n"))
	}
	b, err := exec.Command("pdftotext", "-layout", filepath.Join(dir, "report.pdf"), "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A report with vectors of both versions has each with its prefix, its score
// and the names of its own metrics, in every format.
func TestExportBothVersions(t *testing.T) {
	in, f := bothVersions(t)
	z, err := HTMLZip(in)
	if err != nil {
		t.Fatal(err)
	}
	has := func(t *testing.T, text string) {
		t.Helper()
		for _, want := range []string{vec31, vec40a, scoreText(t, vec31), scoreText(t, vec40a), "Attack Complexity", "race with refresh",
			"Vulnerable System Confidentiality", "Subsequent System Integrity", "reaches the backup"} {
			if !strings.Contains(text, want) {
				t.Errorf("no %s in\n%s", want, text)
			}
		}
	}
	for name, text := range map[string]string{
		"report": Report(in), "preview": Preview(in), "HTML": XHTML(in, false), "HTML ZIP": unzip(t, z.Data)["acme/index.html"],
		"Confluence": XHTML(in, true), "Jira": jiraText(in.Findings[1], in) + jiraText(f, in),
	} {
		t.Run(name, func(t *testing.T) { has(t, text) })
	}
	t.Run("Word", func(t *testing.T) { has(t, wordParts(t, in)["word/document.xml"]) })
	t.Run("PDF", func(t *testing.T) { has(t, pdfText(t, Report(in))) })
}

// A 4.0 vector is half as long again as a 3.1 one. It stays on one line of a
// finding's head, also beside a long severity's name.
func TestVector40FitsTheHead(t *testing.T) {
	in, f := bothVersions(t)
	const sev = "extraordinary-severe"
	in.Cfg.Severities = append([]string{sev}, in.Cfg.Severities...)
	f.SetMeta("severity", sev)
	f.SetMeta("severity_reason", "lab host")
	text := pdfText(t, Report(in))
	if !regexp.MustCompile(strings.ToUpper(sev) + ` +` + regexp.QuoteMeta(vec40a)).MatchString(text) {
		t.Errorf("not on one line:\n%s", text)
	}
	// nor does the longest name of a metric break, as in the preview
	if !regexp.MustCompile(`Vulnerable System Confidentiality +High +Session`).MatchString(text) {
		t.Errorf("a metric's name is on two lines:\n%s", text)
	}
}

// The severity somebody chose beside a 4.0 vector, before YARS read one, is
// the report's and the one a ticket is sent with. SARIF has no score beside it:
// who reads the score first would show the rating.
func TestKeptSeverityExported(t *testing.T) {
	in := oneFinding(t)
	sev := "low"
	if cvss.Derive(vec40a, "") == sev {
		sev = "medium"
	}
	in.Findings[0].SetMeta("cvss", vec40a)
	in.Findings[0].SetMeta("cvss_reasons", map[string]string{})
	in.Findings[0].SetMeta("severity", sev)
	if x := XHTML(in, false); !strings.Contains(x, "<tr><th>Severity</th><td>"+sev+"</td></tr>") {
		t.Errorf("the finding:\n%s", x)
	}
	if x := Report(in); !strings.Contains(x, `data-sev="`+sev+`"`) {
		t.Errorf("the report:\n%s", x)
	}
	if _, rules, _ := sarifOf(t, in); rules[0].Properties["severity"] != sev || rules[0].Properties["cvss"] != vec40a || rules[0].Properties["security-severity"] != nil {
		t.Errorf("SARIF: %v", rules[0].Properties)
	}
	rated := oneFinding(t)
	rated.Findings[0].SetMeta("cvss", vec40a)
	rated.Findings[0].SetMeta("severity", cvss.Derive(vec40a, ""))
	if _, rules, _ := sarifOf(t, rated); rules[0].Properties["security-severity"] != scoreText(t, vec40a) {
		t.Errorf("SARIF of the rating: %v", rules[0].Properties)
	}
	r, e, j, _ := jiraSetup(t)
	e.Jira.Priorities = map[string]string{sev: "P7"}
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	fields := j.bodies[len(j.bodies)-1]["fields"].(map[string]any)
	if p, _ := fields["priority"].(map[string]any); p["name"] != "P7" {
		t.Errorf("sent with %v", fields["priority"])
	}
}
