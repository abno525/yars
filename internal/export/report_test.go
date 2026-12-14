package export

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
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
	for _, preview := range []bool{false, true} { // every web table has a header row; this one always
		in.Preview = preview
		if x := Report(in); !strings.Contains(x, before+table+after) {
			t.Errorf("preview %v: no document control between the cover and the summary:\n%s", preview, x)
		}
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

// The documents keep the report design (no Field | Value row); the web
// preview, like every web table, has one.
func TestReportKVHeaderOnlyInPreview(t *testing.T) {
	in := input(t)
	if x := Report(in); strings.Contains(x, "<th>Field</th>") {
		t.Fatal("document body has a Field | Value row")
	}
	// R6 (Q9): Confluence pages neither
	for _, macros := range []bool{true, false} {
		if x := XHTML(in, macros); strings.Contains(x, "<th>Field</th>") {
			t.Fatalf("Confluence page (macros %v) has a Field | Value row", macros)
		}
	}
	in.Preview = true
	if x := Report(in); strings.Count(x, kvHead) < 2 {
		t.Fatalf("preview lacks the header:\n%s", x)
	}
}

// D17: in the preview, a finding whose details are all empty shows its
// details table as every empty web table: the header and one "—" row.
func TestReportPreviewEmptyDetails(t *testing.T) {
	in := input(t)
	in.Preview = true
	for _, f := range in.Findings {
		f.SetMeta("details", map[string]string{})
		f.SetMeta("cvss", "")
		f.Meta.Retest = nil // its result is a details row; SetMeta keeps the state
	}
	x := Report(in)
	want := `<table class="rp-details">` + kvHead + `<tbody>` + "\n" + `<tr class="emptyrow"><td colspan="2">—</td></tr>`
	if strings.Count(x, want) != len(in.Findings) {
		t.Fatalf("empty details tables:\n%s", x)
	}
	// D20: no vector shows "—" in the preview, as on the board
	if strings.Count(x, `<td class="num">—</td>`) != len(in.Findings) || strings.Count(x, `<span class="rp-score">—</span>`) != len(in.Findings) {
		t.Fatalf("score without a vector:\n%s", x)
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
		strings.Index(h, "<h1>Scope</h1>") > strings.Index(h, "<h1>F-001") {
		t.Fatalf("xhtml:\n%s", h)
	}
}
