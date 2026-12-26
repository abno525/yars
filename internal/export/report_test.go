package export

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/jpeg"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

func TestReportHTML(t *testing.T) {
	in := input(t)
	in.Engagement.Start, in.Engagement.End = "2026-11-04", "2026-11-07"
	x := Report(in)
	for _, want := range []string{
		`<div class="rp-cover">`, `<span class="rp-title">ACME Web</span>`, `<span class="rp-sub">ACME · 2026-11-04 – 2026-11-07</span>`,
		`<h1 id="rp-summary">Executive summary</h1>`, `<h1 id="rp-scope">Scope and overview</h1>`, `<h1 id="rp-findings">Findings</h1>`,
		`<div class="rp-fhead sevbar-high" id="rp-F-001" data-bg="C4520F" data-fg="FFFFFF" data-sev="high">`,
		`<span class="rp-vec">CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N</span>`, `<span class="rp-score">7.4</span>`,
		`<span class="rp-sev tag sev-high" data-bg="C4520F" data-fg="FFFFFF">high</span>`,
		`<tr><th>Location</th><td>https://x/login<br />param user</td></tr>`,
		`<h2>Description</h2>`,
	} {
		if !strings.Contains(x, want) {
			t.Errorf("missing %q", want)
		}
	}
	// severity counts: one high, one medium, one low, zeros kept
	if !strings.Contains(x, `<td class="num">1</td><td class="num">1</td><td class="num">1</td><td class="num">0</td>`) &&
		!strings.Contains(x, `<td class="num">0</td><td class="num">1</td><td class="num">1</td><td class="num">1</td><td class="num">0</td>`) {
		t.Errorf("counts:\n%s", x)
	}
	if strings.Index(x, `id="rp-F-001"`) > strings.Index(x, `id="rp-F-003"`) || strings.Index(x, `id="rp-F-003"`) > strings.Index(x, `id="rp-F-002"`) {
		t.Error("findings not by severity")
	}
	in.Findings[1].SetMeta("details", map[string]string{"Location": `<script>x</script>`})
	if x := Report(in); strings.Contains(x, "<script>") {
		t.Fatal("not escaped")
	}
}

// The cover carries the engagement's brand: its name, its classification and
// its logo, every word escaped. Without a brand it is YARS's, and CONFIDENTIAL.
// The report of the PDF and of Word holds no logo: pandoc gets it as a file.
func TestReportBrand(t *testing.T) {
	cover := func(in Input) string { // the cover's first paragraph
		t.Helper()
		_, x, ok := strings.Cut(Report(in), `<div class="rp-cover">`+"\n")
		if !ok {
			t.Fatal("no cover")
		}
		p, _, _ := strings.Cut(x, "\n")
		return p
	}
	const rest = ` <span class="rp-kicker">Penetration test report</span> <span class="rp-title">ACME Web</span> <span class="rp-sub">ACME</span>`
	in := input(t)
	if got, want := cover(in), `<p><span class="rp-brand">YARS</span>`+rest+` <span class="rp-class">CONFIDENTIAL</span></p>`; got != want {
		t.Errorf("no brand:\n got %s\nwant %s", got, want)
	}

	in.Brand = Brand{ID: "acme", Name: `<b>A&B`, Cover: "#102A43", Accent: "#F2C230", Classification: `"R" & <i>D`}
	name := `<p><span class="rp-brand">&lt;b&gt;A&amp;B</span>` + rest
	class := ` <span class="rp-class">&#34;R&#34; &amp; &lt;i&gt;D</span>`
	if got, want := cover(in), name+class+`</p>`; got != want {
		t.Errorf("a brand without a logo:\n got %s\nwant %s", got, want)
	}

	in.Brand.Logo = logoPNG(t, 30, 8)
	// with a height: the report in the Full ZIP has no stylesheet
	logo := ` <span class="rp-logo"><img alt="&lt;b&gt;A&amp;B" height="56" src="data:image/png;base64,` + base64.StdEncoding.EncodeToString(in.Brand.Logo) + `"></span>`
	if got, want := cover(in), name+class+logo+`</p>`; got != want {
		t.Errorf("a brand with a logo:\n got %s\nwant %s", got, want)
	}

	in.Brand.Classification = ""
	if got, want := cover(in), name+logo+`</p>`; got != want {
		t.Errorf("a brand without a classification:\n got %s\nwant %s", got, want)
	}

	in.strictImages = true
	if got, want := cover(in), name+`</p>`; got != want {
		t.Errorf("the PDF's report:\n got %s\nwant %s", got, want)
	}
}

// kickerOf is the line over the report's title.
func kickerOf(t *testing.T, in Input) string {
	t.Helper()
	_, x, ok := strings.Cut(Report(in), `<span class="rp-kicker">`)
	if !ok {
		t.Fatal("no line over the title")
	}
	k, _, _ := strings.Cut(x, "</span>")
	return k
}

// An issued report names its version over the title. Before the summary stands
// the document control: every version, oldest first, its words escaped. Its
// heading has no number, so the chapters keep theirs.
func TestReportIssue(t *testing.T) {
	in := reportInput(t)
	in.Issue = &Issue{Version: "0.2", Status: store.IssueDraft, Rows: []IssueRow{
		{Version: "0.1", Status: store.IssueDraft, Date: "2026-11-10", Author: "dana", Change: "First draft"},
		{Version: "0.2", Status: store.IssueDraft, Date: "2026-11-12", Author: "erin", Change: `<b>F-003</b> & "scope"`},
	}}
	const table = `<table class="rp-control"><colgroup><col width="10%" /><col width="10%" /><col width="14%" /><col width="16%" /><col width="50%" /></colgroup>` +
		"<thead><tr><th>Version</th><th>Status</th><th>Date</th><th>Author</th><th>Change</th></tr></thead><tbody>\n" +
		"<tr><td>0.1</td><td>draft</td><td>2026-11-10</td><td>dana</td><td>First draft</td></tr>\n" +
		"<tr><td>0.2</td><td>draft</td><td>2026-11-12</td><td>erin</td><td>&lt;b&gt;F-003&lt;/b&gt; &amp; &#34;scope&#34;</td></tr>\n" +
		"</tbody></table>\n"
	if got := ControlTable(in.Issue.Rows); got != table {
		t.Errorf("the table:\n got %s\nwant %s", got, table)
	}
	const before = "</div>\n" + `<h1 id="rp-control" class="unnumbered">Document control</h1>` + "\n"
	const after = `<h1 id="rp-summary">Executive summary</h1>`
	if x := Report(in); !strings.Contains(x, before+table+after) {
		t.Errorf("no document control between the cover and the summary:\n%s", x)
	}

	for _, c := range []struct{ kind, version, status, want string }{
		{"", "0.2", store.IssueDraft, "Penetration test report · version 0.2 draft"},
		{"", "1.0", store.IssueFinal, "Penetration test report · version 1.0"},
		{"retest", "1.1", store.IssueDraft, "Retest report · version 1.1 draft"},
	} {
		in.Engagement.Type, in.Issue.Version, in.Issue.Status = c.kind, c.version, c.status
		if got := kickerOf(t, in); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.version, c.status, got, c.want)
		}
	}
}

// A plain download has no version and no document control.
func TestReportWithoutIssue(t *testing.T) {
	in := reportInput(t)
	if x := Report(in); strings.Contains(x, "rp-control") || strings.Contains(x, "Document control") ||
		!strings.Contains(x, "</div>\n"+`<h1 id="rp-summary">Executive summary</h1>`) {
		t.Errorf("a report without a version:\n%s", x)
	}
	if got := kickerOf(t, in); got != "Penetration test report" {
		t.Errorf("the line over its title: %q", got)
	}
}

// A severity set over the CVSS rating is the report's: in the head, the
// counts and the order. The details name the rating, and the explanations
// start with the reason. One that differs without a reason counts as the
// rating and is not mentioned.
func TestReportOverride(t *testing.T) {
	const counts = `<tbody><tr><td class="num">0</td><td class="num">%</td><td class="num">1</td><td class="num">%</td><td class="num">0</td></tr>`
	countsOf := func(high, low string) string {
		return strings.Replace(strings.Replace(counts, "%", high, 1), "%", low, 1)
	}
	in := input(t)
	high := in.Findings[1] // F-001, 7.4
	high.SetMeta("severity", "low")
	high.SetMeta("severity_reason", `<b>lab</b> & "x"`)
	x := Report(in)
	for _, want := range []string{
		`<div class="rp-fhead sevbar-low" id="rp-F-001"`, `<span class="rp-score">7.4</span>`, countsOf("0", "2"),
		`<tr><th>CVSS rating</th><td>high</td></tr>`,
		"<th>Explanation</th></tr></thead><tbody>\n<tr><td>Severity</td><td>low</td><td>&lt;b&gt;lab&lt;/b&gt; &amp; &#34;x&#34;</td></tr>\n<tr><td>Attack Complexity</td>",
	} {
		if !strings.Contains(x, want) {
			t.Errorf("missing %q in:\n%s", want, x)
		}
	}
	if strings.Index(x, `id="rp-F-003"`) > strings.Index(x, `id="rp-F-001"`) {
		t.Error("the overridden finding is not below the medium one")
	}

	in = input(t)
	in.Findings[1].SetMeta("severity", "low")
	x = Report(in)
	if !strings.Contains(x, `<div class="rp-fhead sevbar-high" id="rp-F-001"`) || !strings.Contains(x, countsOf("1", "1")) {
		t.Errorf("without a reason the rating counts:\n%s", x)
	}
	if strings.Contains(x, "CVSS rating") || strings.Contains(x, "<tr><td>Severity</td>") {
		t.Errorf("an override without a reason is printed:\n%s", x)
	}
}

// The overview of a retest's report says how each finding ended: "New" for one
// that is no copy, a dash for a copy without a result. Not retested is a
// result. No other report has the column.
func TestReportRetestOverview(t *testing.T) {
	const head = `<th>CVSS</th><th>Location</th><th>Result</th></tr></thead>`
	// the result at the end of a finding's row, by its title
	cell := func(x, title string) string {
		t.Helper()
		_, x, _ = strings.Cut(x, `<table class="rp-overview">`)
		_, x, ok := strings.Cut(x, "<td>"+title+"</td>")
		row, _, _ := strings.Cut(x, "</tr>")
		i := strings.LastIndex(row, "<td>")
		if !ok || i < 0 {
			t.Fatalf("no row of %s", title)
		}
		return row[i:]
	}
	for _, c := range []struct{ result, want string }{
		{"not_fixed", "Not fixed"}, {"risk_accepted", "Risk accepted"}, {"not_retested", "Not retested"}, {"", "—"}, {"maybe", "—"},
	} {
		in := input(t)
		in.Engagement.Type = "retest"
		for _, f := range in.Findings {
			if f.Meta.Retest != nil {
				f.Meta.Retest.Result = c.result
			}
		}
		for name, x := range map[string]string{"report": Report(in), "preview": strings.ReplaceAll(Preview(in), "\u00a0", " ")} {
			if !strings.Contains(x, head) {
				t.Errorf("the %s has no Result column", name)
			}
			if got := cell(x, "XSS"); got != "<td>"+c.want+"</td>" {
				t.Errorf("%q in the %s: %s, want %s", c.result, name, got, c.want)
			}
			if got := cell(x, "SQL injection"); got != "<td>New</td>" {
				t.Errorf("a new finding in the %s: %s", name, got)
			}
			if !strings.Contains(x, "<tr><th>Retest result</th><td>"+c.want+"</td></tr>") {
				t.Errorf("%q in the %s: not in the finding's details", c.result, name)
			}
		}
		in.Engagement.Type = "pentest"
		if x := Report(in); strings.Contains(x, "<th>Result</th>") || strings.Contains(x, "<td>New</td>") {
			t.Error("a pentest has the Result column")
		}
	}
}

// A copy whose assets have results names them after its own, in every document
// and in Jira's text. Without one there is no row, and no other finding has it.
func TestSummaryAssetResults(t *testing.T) {
	const label = "Retest by asset"
	// the rows' texts, one for each asset; the first row alone has the name
	at := func(rows []row) string {
		t.Helper()
		var out []string
		for i, r := range rows {
			if r.Key != wRetestAssets {
				continue
			}
			if want := map[bool]string{true: label}[len(out) == 0]; r.Label != want {
				t.Errorf("row %d is called %q, want %q", len(out)+1, r.Label, want)
			}
			if len(out) == 0 && (i == 0 || rows[i-1].Key != wRetestResult) {
				t.Errorf("the rows are not after the retest result: %v", rows)
			}
			out = append(out, r.Value)
		}
		return strings.Join(out, "\n")
	}
	in := input(t)
	rt := in.Findings[2]
	for _, c := range []struct {
		assets []finding.Asset
		want   string
	}{
		{nil, ""},
		{[]finding.Asset{{Host: "app.example"}}, ""},
		{[]finding.Asset{{Host: "app.example", Result: "maybe"}}, ""},
		{[]finding.Asset{{Host: "app.example", URL: "https://app.example/", Note: "n", Result: "fixed"}, {URL: "https://api.example/x", Result: "not_fixed"}, {Host: "db.example"}},
			"app.example: Fixed\nhttps://api.example/x: Not fixed\ndb.example: —"},
		{[]finding.Asset{{Host: "app.example", Port: "443", Result: "not_retested"}, {Host: "b.example", Port: "80", Result: "maybe"}, {Note: "left over", Result: "fixed"}}, "app.example:443: Not retested\nb.example:80: —"},
		// rows with one host are told apart by their URLs
		{[]finding.Asset{{Host: "app.example", URL: "https://app.example/search", Result: "fixed"}, {Host: "App.example", URL: "https://app.example/admin", Result: "not_fixed"}, {Host: "app.example", Result: "fixed"}, {Host: "db.example", URL: "https://db.example/", Result: "fixed"}},
			"app.example (https://app.example/search): Fixed\nApp.example (https://app.example/admin): Not fixed\napp.example: Fixed\ndb.example: Fixed"},
		{[]finding.Asset{{Host: "app.example", URL: "https://app.example/a", Port: "443", Result: "fixed"}, {Host: "app.example", URL: "https://app.example/b", Port: "443"}, {Host: "app.example", URL: "https://app.example/a", Port: "80"}},
			"app.example:443 (https://app.example/a): Fixed\napp.example:443 (https://app.example/b): —\napp.example:80: —"},
		// a port is no part of a URL
		{[]finding.Asset{{URL: "https://api.example/x", Port: "8443", Result: "fixed"}}, "https://api.example/x (:8443): Fixed"},
	} {
		rt.Meta.Assets = c.assets
		if got := at(summary(rt, in.Cfg, nil)); got != c.want {
			t.Errorf("%v: %q, want %q", c.assets, got, c.want)
		}
	}
	rt.Meta.Assets = []finding.Asset{{Host: "a<b|c", Result: "fixed"}}
	for name, x := range map[string]string{"report": Report(in), "preview": strings.ReplaceAll(Preview(in), "\u00a0", " "), "HTML": XHTML(in, false), "Confluence": XHTML(in, true)} {
		if !strings.Contains(x, "<tr><th>"+label+"</th><td>a&lt;b|c: Fixed</td></tr>") {
			t.Errorf("the %s lacks the row:\n%s", name, x)
		}
	}
	if x := jiraText(rt, in); !strings.Contains(x, "||"+label+"|") || strings.Contains(x, "a<b|c") {
		t.Errorf("Jira's text:\n%s", x)
	}
	// the word of the row and of the results in the language of the report
	if got := summary(rt, in.Cfg, Words{wRetestAssets: "‹1›", "retest.fixed": "‹2›"}); !slices.Contains(got, row{Key: wRetestAssets, Label: "‹1›", Value: "a<b|c: ‹2›"}) {
		t.Errorf("in another language: %v", got)
	}
	rt.Meta.Retest = nil
	if got := at(summary(rt, in.Cfg, nil)); got != "" {
		t.Errorf("a finding that is no copy: %q", got)
	}
}

// The affected assets of a finding are in every document and in Jira's text, by
// host, port and URL and without the note. A retest's copy whose assets have
// results names them there, and only there.
func TestSummaryAssets(t *testing.T) {
	const label = "Affected assets"
	in := input(t)
	f, rt := in.Findings[1], in.Findings[2]
	if f.Meta.Retest != nil || rt.Meta.Retest == nil {
		t.Fatal("the findings are not those this test is for")
	}
	assets := []finding.Asset{{Host: "a<b|c", Port: "443", URL: "https://app.example/x", Note: "secretnote"}, {Note: "secretnote"}, {Host: "db.example", Result: "fixed"}, {URL: "https://api.example/", Port: "8443"}}
	want := []row{{Key: wAssets, Label: label, Value: "a<b|c:443 (https://app.example/x)"}, {Key: wAssets, Value: "db.example"}, {Key: wAssets, Value: "https://api.example/ (:8443)"}}
	at := func(f *finding.Finding, w Words) []row {
		var out []row
		for _, r := range summary(f, in.Cfg, w) {
			if r.Key == wAssets {
				out = append(out, r)
			}
		}
		return out
	}
	if got := at(f, nil); got != nil {
		t.Errorf("a finding without assets: %v", got)
	}
	f.Meta.Assets = assets
	if got := at(f, nil); !slices.Equal(got, want) {
		t.Errorf("%v\nwant\n%v", got, want)
	}
	if got := at(f, Words{wAssets: "‹1›"}); len(got) != 3 || got[0].Label != "‹1›" {
		t.Errorf("in another language: %v", got)
	}
	for name, x := range map[string]string{"report": Report(in), "preview": strings.ReplaceAll(Preview(in), "\u00a0", " "), "HTML": XHTML(in, false), "Confluence": XHTML(in, true)} {
		if !strings.Contains(x, "<tr><th>"+label+"</th><td>a&lt;b|c:443 (https://app.example/x)</td></tr>\n<tr><th></th><td>db.example</td></tr>") || strings.Contains(x, "secretnote") {
			t.Errorf("the %s:\n%s", name, x)
		}
	}
	if x := jiraText(f, in); !strings.Contains(x, "||"+label+"|a<b\\|c:443 (https://app.example/x)|\n|| |db.example|\n") || strings.Contains(x, "secretnote") {
		t.Errorf("Jira's text:\n%s", x)
	}

	rt.Meta.Assets = []finding.Asset{{Host: "a.example"}, {Host: "b.example", Result: "maybe"}}
	if got := at(rt, nil); len(got) != 2 || got[1].Value != "b.example" {
		t.Errorf("a copy without a result by asset: %v", got)
	}
	rt.Meta.Assets[0].Result = "fixed"
	if got := at(rt, nil); got != nil || strings.Count(jiraText(rt, in), "a.example") != 1 {
		t.Errorf("a copy with a result by asset has the assets twice: %v\n%s", got, jiraText(rt, in))
	}
}

// Jira refuses a description of more than 32,767 characters: the list of assets
// ends there with how many more there are, and the finding's text is whole.
func TestJiraManyAssets(t *testing.T) {
	in := input(t)
	f := in.Findings[1]
	f.SetSection("Impact", strings.Repeat("ä", 20000)+" the end")
	for i := range 3000 {
		f.Meta.Assets = append(f.Meta.Assets, finding.Asset{Host: fmt.Sprintf("h%d.example", i)})
	}
	x := jiraText(f, in)
	n := strings.Count(x, ".example|\n")
	if len([]rune(x)) > jiraMax || len([]rune(x)) < jiraMax-100 || !strings.Contains(x, " the end") || !strings.Contains(x, "|| |h1.example|\n") {
		t.Errorf("%d characters, %d assets:\n%.300s", len([]rune(x)), n, x)
	}
	if !strings.Contains(x, fmt.Sprintf("|| |h%d.example|\n|| |+%d|\n", n-1, 3000-n)) {
		t.Errorf("after %d assets the text does not count the others", n)
	}
	f.Meta.Assets = f.Meta.Assets[:200]
	if x := jiraText(f, in); strings.Count(x, ".example|\n") != 200 || strings.Contains(x, "|| |+") {
		t.Error("a list that fits is cut")
	}
	// a text that is too long by itself has no asset, and still says how many
	f.SetSection("Impact", strings.Repeat("a", jiraMax))
	if x := jiraText(f, in); !strings.Contains(x, "||Affected assets|+200|\n") {
		t.Errorf("a long text: %.300s", x)
	}
}

// Each asset has a row of its own, in order: a row does not go on over the next
// page of a PDF, so a long list in one row would be cut.
func TestSummaryManyAssets(t *testing.T) {
	in := input(t)
	rt := in.Findings[2]
	var want, got []string
	rt.Meta.Assets = nil
	for i := range 300 {
		rt.Meta.Assets = append(rt.Meta.Assets, finding.Asset{Host: fmt.Sprintf("h%d.example", i), Result: "fixed"})
		want = append(want, fmt.Sprintf("h%d.example: Fixed", i))
	}
	last := 0
	for i, r := range summary(rt, in.Cfg, nil) {
		if r.Key != wRetestAssets {
			continue
		}
		if len(got) > 0 && last != i-1 {
			t.Errorf("row %d stands apart from the one before", i)
		}
		last, got = i, append(got, r.Value)
	}
	if !slices.Equal(got, want) {
		t.Errorf("%d rows, want %d, each in its place", len(got), len(want))
	}
}

// A long location breaks beside a result, which stays whole.
func TestPreviewRetestOverview(t *testing.T) {
	in := input(t)
	in.Engagement.Type = "retest"
	for _, f := range in.Findings {
		f.SetMeta("details", map[string]string{"Location": "https://x/" + strings.Repeat("a", 190)})
	}
	_, x, _ := strings.Cut(Preview(in), `<table class="rp-overview">`)
	x, _, _ = strings.Cut(x, "</table>")
	if strings.Count(x, `<span class="rp-long">https://x/`) != len(in.Findings) || !strings.Contains(x, "<td>Not fixed</td></tr>") || !strings.Contains(x, "<td>New</td></tr>") {
		t.Errorf("the overview:\n%s", x)
	}
}

// R10: the summary counts the exported findings that have a severity; one
// without is left out of the counts and their total (it stays in the body).
func TestExportSummaryCountsScoredOnly(t *testing.T) {
	high := mk(t, "F-001", "SQL injection", "high", "complete", nil)
	draft := mk(t, "F-002", "Open redirect", "", "draft", nil)
	in := Input{Engagement: store.Engagement{ID: "acme", Name: "ACME Web"}, Findings: []*finding.Finding{high, draft}, Cfg: config.Default()}
	x := Report(in)
	sum := 0
	for _, c := range in.Counts() {
		sum += c.N
	}
	if sum != 1 {
		t.Fatalf("counts sum to %d", sum)
	}
	if !strings.Contains(x, "<tr><th>Findings</th><td>1</td></tr>") {
		t.Fatalf("summary total:\n%s", x)
	}
	if !strings.Contains(x, `data-w="110.0">1 high</span>`) {
		t.Fatalf("the cover bar is not all high:\n%s", x)
	}
	if !strings.Contains(x, `id="rp-F-002"`) {
		t.Fatal("the unscored finding left the report body")
	}
}

// No document has a Field | Value row (R6, Q9), the preview neither.
func TestNoFieldValueRow(t *testing.T) {
	in := input(t)
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "Confluence": XHTML(in, true), "HTML": XHTML(in, false)} {
		if strings.Contains(x, "<th>Field</th>") {
			t.Errorf("the %s has a Field | Value row", name)
		}
	}
}

// A finding whose details are all empty has no table of them, and one without
// a vector the score "–".
func TestReportEmptyDetails(t *testing.T) {
	in := input(t)
	for _, f := range in.Findings {
		f.SetMeta("details", map[string]string{})
		f.SetMeta("cvss", "")
		f.Meta.Retest = nil // its result is a details row; SetMeta keeps the state
	}
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in)} {
		if strings.Contains(x, "rp-details") {
			t.Errorf("the %s has an empty details table:\n%s", name, x)
		}
		if strings.Count(x, `<td class="num">–</td>`) != len(in.Findings) || strings.Count(x, `<span class="rp-score">–</span>`) != len(in.Findings) {
			t.Errorf("the %s: score without a vector:\n%s", name, x)
		}
	}
}

// sheetsOf are the preview's pages.
func sheetsOf(t *testing.T, x string) []string {
	t.Helper()
	var out []string
	for _, s := range strings.Split(x, `<article class="sheet`)[1:] {
		body, _, ok := strings.Cut(s, "</article>")
		if !ok {
			t.Fatalf("a page without an end:\n%s", s)
		}
		out = append(out, body)
	}
	return out
}

// The preview is the PDF's pages: the cover alone; the contents with the
// chapters; then each finding on a page of its own, in the report's order. All
// but the cover have the running head (the name; the version and the
// classification) and the foot. What a page holds is the report's own HTML.
func TestPreviewPages(t *testing.T) {
	in := reportInput(t)
	in.Engagement.Name, in.Engagement.Client = "ACME <Web>", "ACME & Co"
	in.Brand = Brand{ID: "acme", Name: "Firm", Cover: "#102A43", Accent: "#F2C230", Classification: "ACME RESTRICTED"}
	in.Issue = &Issue{Version: "0.2", Status: store.IssueDraft, Rows: []IssueRow{{Version: "0.2", Status: store.IssueDraft, Date: "2026-11-12", Author: "erin", Change: "x"}}}
	pages := sheetsOf(t, Preview(in))
	if len(pages) != 2+len(in.Findings) {
		t.Fatalf("%d pages for %d findings", len(pages), len(in.Findings))
	}
	if !strings.HasPrefix(pages[0], ` rp-front">`) || !strings.Contains(pages[0], `<div class="rp-cover">`) || strings.Contains(pages[0], "rp-head") || strings.Contains(pages[0], "<h1") {
		t.Errorf("the first page is not the cover alone:\n%s", pages[0])
	}
	const head = `">` + "\n" + `<div class="rp-head" aria-hidden="true"><span>ACME &lt;Web&gt;</span><span>DRAFT 0.2 · ACME RESTRICTED</span></div>` + "\n" + `<div class="rp-body">` + "\n"
	const foot = "</div>\n" + `<div class="rp-foot" aria-hidden="true">ACME &amp; Co · ACME &lt;Web&gt;</div>` + "\n"
	for i, p := range pages[1:] {
		if !strings.HasPrefix(p, head) || !strings.HasSuffix(p, foot) {
			t.Errorf("page %d has no head or no foot:\n%s", i+2, p)
		}
	}
	const contents = `<h1 class="unnumbered">Contents</h1>` + "\n" + `<ul class="rp-toc">` + "\n" +
		`<li><a href="#rp-control">Document control</a></li>` + "\n" +
		`<li><a href="#rp-summary"><span>1</span> Executive summary</a></li>` + "\n" +
		`<li><a href="#rp-scope"><span>2</span> Scope and overview</a></li>` + "\n" +
		`<li><a href="#rp-findings"><span>3</span> Findings</a></li>` + "\n" +
		`<li class="rp-tocf"><a href="#rp-F-001"><span>1</span> SQL injection</a></li>` + "\n"
	if !strings.Contains(pages[1], contents) {
		t.Errorf("the contents:\n%s", pages[1])
	}

	// the report in the PDF's parts: behind the cover, up to the findings, then
	// a part for each, the first under the chapter's heading
	_, rest, _ := strings.Cut(Report(in), "</p>\n</div>\n")
	parts := strings.Split(rest, `<div class="rp-newpage"></div>`+"\n")
	if len(parts) != len(pages)-1 {
		t.Fatalf("the report has %d parts", len(parts))
	}
	if first := `<h1 id="rp-findings">Findings</h1>` + "\n" + `<div class="rp-fhead `; !strings.HasPrefix(parts[1], first) {
		t.Errorf("the first finding's page starts with\n%.200s", parts[1])
	}
	for i, part := range parts {
		if !strings.Contains(strings.ReplaceAll(pages[i+1], " ", " "), part) {
			t.Errorf("page %d is not the report's part:\n%s\nwant\n%s", i+2, pages[i+1], part)
		}
	}

	in.Issue, in.Brand, in.Engagement.Client = nil, Brand{}, ""
	p := sheetsOf(t, Preview(in))[1]
	if !strings.Contains(p, `<span>ACME &lt;Web&gt;</span><span>CONFIDENTIAL</span></div>`) || !strings.Contains(p, `aria-hidden="true">ACME &lt;Web&gt;</div>`) || strings.Contains(p, "rp-control") {
		t.Errorf("without a version, a brand and a client:\n%s", p)
	}
}

// The Findings chapter starts a page and the first finding stands under its
// heading; each later one starts a page. The report says so, the filters of the
// PDF and of Word follow it. Without a finding the chapter needs no page.
func TestFindingsPages(t *testing.T) {
	in := input(t)
	breaks := func(x, mark string) int { return strings.Count(x, mark) }
	x := Report(in)
	if n := breaks(x, `<div class="rp-newpage"></div>`); n != len(in.Findings) {
		t.Errorf("%d pages for %d findings", n, len(in.Findings))
	}
	tex := themeTeX(t, t.TempDir(), x)
	at, first := strings.Index(tex, `{Findings}`), strings.Index(tex, `\yarsfinding{`)
	if at < 0 || first < at || strings.Contains(tex[at:first], `\clearpage`) || breaks(tex, `\clearpage`) != len(in.Findings) {
		t.Errorf("the PDF's pages: %d breaks, the chapter at %d, the first finding at %d", breaks(tex, `\clearpage`), at, first)
	}
	doc := wordParts(t, in)["word/document.xml"]
	for _, p := range wordPar.FindAllString(doc, -1) {
		if strings.Contains(p, `<w:pStyle w:val="Heading2"/>`) && strings.Contains(p, `>1</w:t>`) && strings.Contains(p, "<w:pageBreakBefore/>") {
			t.Error("Word starts a page for the first finding")
		}
	}

	in.Findings = nil
	if n := breaks(Report(in), "rp-newpage"); n != 0 {
		t.Errorf("%d pages without a finding", n)
	}
	if p := sheetsOf(t, Preview(in)); len(p) != 2 || !strings.Contains(p[1], `<h1 id="rp-findings">`) {
		t.Errorf("the preview without a finding has %d pages", len(p))
	}
}

// A brand without a page per finding has the findings follow each other. The
// chapter still starts a page; before each later finding is a gap, and its head
// is not left alone at the foot of a page.
func TestFindingsFollowEachOther(t *testing.T) {
	in := input(t)
	in.Findings[0].SetSection("Impact", "- one\n- two") // a finding that ends with a list
	in.Brand.PagePerFinding = new(bool)
	const gap = `<div class="rp-gap"></div>` + "\n"
	more := len(in.Findings) - 1
	x := Report(in)
	if n := strings.Count(x, "rp-newpage"); n != 1 {
		t.Errorf("%d pages are started", n)
	}
	if n, before := strings.Count(x, "rp-gap"), strings.Count(x, gap+`<div class="rp-fhead `); n != more || before != more {
		t.Errorf("%d gaps, %d of them before a finding, want %d", n, before, more)
	}

	dir := t.TempDir()
	_, tex, _ := strings.Cut(themeTeX(t, dir, x), `\begin{document}`)
	if n, gaps := strings.Count(tex, `\clearpage`), strings.Count(tex, `\yarsgap`); n != 1 || gaps != more {
		t.Errorf("the PDF starts %d pages and has %d gaps", n, gaps)
	}
	if got := tooWide(t, dir, x); len(got) != 0 { // fails the test when xelatex does
		t.Errorf("too wide: %q", got)
	}

	doc := wordParts(t, in)["word/document.xml"]
	if n := strings.Count(doc, "<w:pageBreakBefore/>"); n != 1 {
		t.Errorf("Word starts %d pages", n)
	}
	heads := 0
	pars := wordPar.FindAllString(doc, -1)
	for i, p := range pars {
		if strings.Contains(p, `<w:pStyle w:val="Heading2"/>`) {
			if heads++; strings.Contains(p, `<w:spacing w:before="680" w:after="120"/>`) != (heads > 1) {
				t.Errorf("Word's finding %d:\n%s", heads, p)
			}
			if strings.Contains(pars[i-1], "ListGap") {
				t.Error("Word has two gaps after a list")
			}
		}
	}
	if heads != len(in.Findings) {
		t.Errorf("Word has %d findings", heads)
	}

	pages := sheetsOf(t, Preview(in))
	if len(pages) != 3 || strings.Count(pages[2], `<div class="rp-fhead `) != len(in.Findings) || !strings.Contains(pages[2], `<h1 id="rp-findings">`) {
		t.Errorf("the preview has %d pages", len(pages))
	}
}

// A report without a finding says so, in its language, and has no table with a
// head alone.
func TestReportSaysNoFindings(t *testing.T) {
	in := input(t)
	const none = "Findings</h1>\n<p>No findings.</p>\n"
	for name, doc := range map[string]string{"the report": Report(in), "the preview": Preview(in), "the ZIP": XHTML(in, false)} {
		if strings.Contains(doc, "No findings.") {
			t.Errorf("%s with findings says there are none", name)
		}
	}
	in.Findings = nil
	for name, doc := range map[string]string{"the report": Report(in), "the preview": Preview(in), "the ZIP": XHTML(in, false)} {
		if !strings.Contains(doc, none) || strings.Contains(doc, "rp-overview") {
			t.Errorf("%s:\n%s", name, doc)
		}
	}
	if doc := wordParts(t, in)["word/document.xml"]; !strings.Contains(doc, "No findings.") {
		t.Error("the Word report does not say it")
	}
	in.Brand.Words = Words{wNone: "Keine <Befunde>."}
	if doc := Report(in); !strings.Contains(doc, "<p>Keine &lt;Befunde&gt;.</p>") {
		t.Error("not in the report's language")
	}
}

// The cover's bar is the PDF's: a part for each severity found, as wide as its
// share of 110 mm, 0.6 mm between them, in the report's colours, with the
// counts below. Nothing in it is an inline style, which the page's policy
// refuses.
func TestPreviewBar(t *testing.T) {
	in := input(t) // high, medium, low
	in.Findings = append(in.Findings, mk(t, "F-009", "Another", "low", "complete", nil))
	p := sheetsOf(t, Preview(in))[0]
	const want = `<p class="rp-bar"><svg viewBox="0 0 162 3.5" aria-hidden="true">` +
		`<rect x="0.0" width="27.5" height="3.5" fill="#C4520F" /><rect x="28.1" width="27.5" height="3.5" fill="#F6C343" /><rect x="56.2" width="55.0" height="3.5" fill="#9CC3E6" /></svg>` +
		`<span>1 high</span> <span>1 medium</span> <span>2 low</span> </p>`
	if !strings.Contains(p, want) {
		t.Errorf("the bar:\n%s\nwant\n%s", p, want)
	}
	if strings.Contains(p, "style=") {
		t.Error("an inline style")
	}
	in.Findings = nil
	if p := sheetsOf(t, Preview(in))[0]; !strings.Contains(p, `<p class="rp-bar"></p>`) {
		t.Errorf("a bar without findings:\n%s", p)
	}
}

// A picture is in the preview as it is in the PDF: as large, at the 860 pixels
// a page has for its 210 mm, and left out where the PDF leaves it out. The
// brand's logo stays.
func TestPreviewPictures(t *testing.T) {
	var photo bytes.Buffer
	if err := jpeg.Encode(&photo, image.NewGray(image.Rect(0, 0, 64, 32)), nil); err != nil {
		t.Fatal(err)
	}
	shot := pictureOf(t, 300, 200)
	const gone = `<em>[image removed: shot]</em>`
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"a small one":             {shot, ` width="433" height="289" />`},
		"of a fine screen":        {withDensity(pictureOf(t, 600, 300), 5669), ` width="433" height="217" />`},
		"wider than the page":     {pictureOf(t, 1920, 1080), ` width="663" height="373" />`},
		"higher than the page":    {pictureOf(t, 1080, 2400), ` width="396" height="880" />`},
		"a line":                  {pictureOf(t, 3000, 1), ` width="663" height="1" />`},
		"a photo held upright":    {exif(photo.Bytes(), 72, 6), ` width="46" height="92" />`},
		"cut in half":             {shot[:len(shot)/2], gone},
		"over 64 megapixels":      {pictureOf(t, 9000, 8000), gone},
		"no picture but its name": {[]byte("text"), gone},
	} {
		in := input(t)
		in.Brand = Brand{ID: "acme", Name: "Firm", Cover: "#102A43", Accent: "#F2C230", Logo: logoPNG(t, 30, 8)}
		in.Findings[1].SetSection("Impact", "![shot](attachments/shot.png)")
		in.Attachment = func(*finding.Finding, string) ([]byte, bool) { return c.data, true }
		x := Preview(in)
		if c.want != gone {
			c.want = base64.StdEncoding.EncodeToString(c.data) + `" alt="shot"` + c.want
		}
		if !strings.Contains(x, c.want) {
			t.Errorf("%s: no %.60s…%s", name, c.want, c.want[max(0, len(c.want)-40):])
		}
		if !strings.Contains(x, `class="rp-logo"`) {
			t.Errorf("%s: the cover lost its logo", name)
		}
	}
}

// Control characters, which the PDF leaves out, are not in the preview: a font
// may have any sign for one.
func TestPreviewLeavesOutControls(t *testing.T) {
	in := input(t)
	in.Engagement.Name = "ACME\x1b Web"
	in.Findings[1].SetMeta("title", "Log\x07in")
	in.Findings[1].SetSection("Impact", "\x1b[31mroot &#27;[0m")
	if x := Preview(in); strings.ContainsAny(x, "\x07\x1b") || !strings.Contains(x, "<p>[31mroot [0m</p>") || !strings.Contains(x, "ACME Web") || !strings.Contains(x, "Login") {
		t.Errorf("the preview:\n%q", x)
	}
}

// Over 20 columns the PDF has the smallest letters and next to no space
// between two columns, and so has the preview; its words break later then.
func TestPreviewManyColumns(t *testing.T) {
	table := func(n int, word string) string {
		return "<table>\n<thead>\n<tr>" + strings.Repeat("<th>"+word+"</th>", n) + "</tr>\n</thead>\n</table>"
	}
	const tiny, long = `<table class="rp-tiny">`, `<span class="rp-long">`
	if got := fitTables(table(20, "abc")); strings.Contains(got, tiny) {
		t.Errorf("20 columns: %.60s", got)
	}
	if got := fitTables(table(21, "abcdefg")); !strings.HasPrefix(got, tiny) || strings.Contains(got, long) {
		t.Errorf("21 columns of 7 letters: %.90s", got)
	}
	if got := fitTables(table(40, "abcdefg")); !strings.HasPrefix(got, tiny) || strings.Count(got, long) != 40 {
		t.Errorf("40 columns of 7 letters: %.90s", got)
	}
}

// A table is never wider than the page: when the longest words of its columns
// do not fit beside each other, the longest of them may break anywhere, and no
// other word. A tag and an address in it are left alone, and a short row
// heading stays on one line.
func TestPreviewLongWords(t *testing.T) {
	long := "https://app.example/" + strings.Repeat("a", 80)
	marked := func(word string) string { return `<span class="rp-long">` + word + `</span>` }
	row := func(cells ...string) string {
		return "<tr>\n<td>" + strings.Join(cells, "</td>\n<td>") + "</td>\n</tr>\n"
	}
	table := func(rows ...string) string {
		return "<table>\n<thead>\n" + strings.ReplaceAll(rows[0], "td>", "th>") + "</thead>\n<tbody>\n" + strings.Join(rows[1:], "") + "</tbody>\n</table>"
	}
	eight := func(cell string) string { return row(slices.Repeat([]string{cell}, 8)...) }
	head := row("Host", "Port", "Service", "Version", "Authentication", "Recommendation")
	for _, c := range []struct{ name, in, want string }{
		{"not a table: the page breaks it", "<p>" + long + "</p>", ""},
		{"short words", table(row("a b", "c"), row("d", "e")), ""},
		{"an address", table(row("a"), row(`<a href="`+long+`">`+long+`</a> x`)), table(row("a"), row(`<a href="`+long+`">`+marked(long)+`</a> x`))},
		// only the host needs more than the others leave it
		{"a wide table", table(head, row("application-server-01.internal.example", "8443", "administration", "2.4.58", "certificate", "one link gives access")),
			table(head, row(marked("application-server-01.internal.example"), "8443", "administration", "2.4.58", "certificate", "one link gives access"))},
		{"a long word in any row", table(row("a", "b"), row("c", "d"), row(long, "e"), row("f", long)),
			table(row("a", "b"), row("c", "d"), row(marked(long), "e"), row("f", marked(long)))},
		{"no column has room", table(eight("abcdefghij")), table(eight(marked("abcdefghij")))},
		{"capitals and digits are wider", table(row("a"), row(strings.Repeat("x", 75)), row(strings.Repeat("X", 75)), row(strings.Repeat("0", 75))),
			table(row("a"), row(strings.Repeat("x", 75)), row(marked(strings.Repeat("X", 75))), row(marked(strings.Repeat("0", 75))))},
		{"an entity is one character", table(eight("&lt;&amp;&lt;&amp;&lt;&amp;")), ""},
		{"words outside a cell", "<table>a<tr>" + long + "<td>b</td></tr></table>", "<table>a<tr>" + marked(long) + "<td>b</td></tr></table>"},
	} {
		if c.want == "" {
			c.want = c.in
		}
		if got := fitTables(c.in); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
	// the headings of rows
	for _, c := range []struct{ in, want string }{
		{"<table><tr><th>Business impact</th><td>x y</td></tr></table>", "<table><tr><th>Business impact</th><td>x y</td></tr></table>"},
		{"<table><tr><th>" + strings.Repeat("word ", 9) + "</th><td>x</td></tr></table>", "<table><tr><th>" + strings.Repeat("word ", 9) + "</th><td>x</td></tr></table>"},
	} {
		if got := fitTables(c.in); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", c.in, got, c.want)
		}
	}
}

func TestHTMLZip(t *testing.T) {
	in := imageInput(t, "http://169.254.169.254/x.png")
	res, err := HTMLZip(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Filename != "acme-html.zip" || res.ContentType != "application/zip" {
		t.Fatalf("%+v", res.Filename)
	}
	files := unzip(t, res.Data)
	page := files["acme/index.html"]
	if !strings.Contains(page, `<img src="images/F-001-shot.png" alt="shot" />`) || strings.Contains(page, "base64") || strings.Contains(page, "169.254") {
		t.Fatalf("page:\n%s", page)
	}
	if files["acme/images/F-001-shot.png"] != string(pngBytes()) {
		t.Fatalf("files %v", keys(files))
	}
}

func TestFullZip(t *testing.T) {
	repo := t.TempDir()
	os.MkdirAll(filepath.Join(repo, ".git"), 0o755)
	writeFile(t, repo, ".git/HEAD", "ref: refs/heads/main\n", 0o644)
	os.MkdirAll(filepath.Join(repo, "findings", "F-001-x"), 0o755)
	writeFile(t, filepath.Join(repo, "findings", "F-001-x"), "finding.md", "# x", 0o644)
	os.MkdirAll(filepath.Join(repo, ".git", "refs", "heads"), 0o755)
	for _, n := range []string{".git/index.lock", ".git/refs/heads/main.lock", "findings/F-001-x/poetry.lock"} {
		writeFile(t, repo, n, "x", 0o644)
	}
	secret := filepath.Join(t.TempDir(), "secret")
	writeFile(t, filepath.Dir(secret), "secret", "not in the zip", 0o644)
	if err := os.Symlink(secret, filepath.Join(repo, "link")); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	res, err := FullZip(&buf, input(t), repo, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	files := unzip(t, buf.Bytes())
	if res.Filename != "acme-full.zip" || res.ContentType != "application/zip" || res.Data != nil || files["acme/.git/HEAD"] == "" || files["acme/findings/F-001-x/finding.md"] != "# x" || !strings.Contains(files["acme/report.html"], "SQL injection") {
		t.Fatalf("files %v", keys(files))
	}
	if _, ok := files["acme/link"]; ok {
		t.Fatal("symlink followed")
	}
	// git's lock files stay out, a file of the finding that ends the same not
	for n, want := range map[string]bool{"acme/.git/index.lock": false, "acme/.git/refs/heads/main.lock": false, "acme/findings/F-001-x/poetry.lock": true} {
		if _, ok := files[n]; ok != want {
			t.Errorf("%s in the ZIP: %v, want %v", n, ok, want)
		}
	}
}

// The text written in the engagement's Report tab is in every report.
func TestReportSectionsExported(t *testing.T) {
	in := reportInput(t)
	x := Report(in)
	sum := strings.Index(x, `<h1 id="rp-summary">Executive summary</h1>`)
	text := strings.Index(x, "We found <strong>three</strong> issues.")
	counts := strings.Index(x, `<table class="rp-counts">`)
	if sum < 0 || text < sum || counts < text {
		t.Fatalf("executive summary text (%d %d %d):\n%s", sum, text, counts, x)
	}
	scope := strings.Index(x, "<h2>Scope</h2>\n<p>The web portal.</p>")
	if scope < strings.Index(x, `id="rp-scope"`) || scope > strings.Index(x, `class="rp-kv"`) {
		t.Fatalf("scope:\n%s", x)
	}
	if strings.Contains(x, "Methodology") || strings.Contains(x, "<img") {
		t.Fatalf("empty section or image:\n%s", x)
	}

	h := XHTML(in, false)
	if !strings.Contains(h, "<h1>Executive summary</h1>\n<p>We found <strong>three</strong> issues.</p>") || !strings.Contains(h, "<h1>Scope</h1>") ||
		strings.Index(h, "<h1>Scope</h1>") > strings.Index(h, "<h1>1 SQL injection</h1>") {
		t.Fatalf("xhtml:\n%s", h)
	}
}
