package export

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// linkCases are links as a section has them, and how a document and a Jira
// issue show them. Without a reader of attachments every picture is removed.
var linkCases = map[string]struct{ md, html, jira string }{
	"the name as text": {"See [r.pdf](attachments/r.pdf).", "See <code>r.pdf</code>.", "See {{r.pdf}}."},
	"the name as code": {"[`r.pdf`](attachments/r.pdf)", "<code>r.pdf</code>", "{{r.pdf}}"},
	"another text":     {"[the report](attachments/r.pdf)", "the report (<code>r.pdf</code>)", "the report ({{r.pdf}})"},
	"a text with bold": {"[**all** packets](attachments/c_1.pcap)", "<strong>all</strong> packets (<code>c_1.pcap</code>)", "*all* packets ({{c_1.pcap}})"},
	"a link's title":   {`[the report](attachments/r.pdf "from the scan")`, "the report (<code>r.pdf</code>)", "the report ({{r.pdf}})"},
	"two on a line": {"[a.txt](attachments/a.txt) and [b](attachments/b.zip)", "<code>a.txt</code> and b (<code>b.zip</code>)",
		"{{a.txt}} and b ({{b.zip}})"},
	"to a picture": {"[shot.png](attachments/shot.png)", "<code>shot.png</code>", "{{shot.png}}"},
	"a picture as text": {"[![s](attachments/shot.png)](attachments/shot.png)", "<em>[image removed: s]</em> (<code>shot.png</code>)",
		`\[image: s\] ({{shot.png}})`},
	"an outside URL": {"[r.pdf](https://x.test/attachments/r.pdf)", `<a href="https://x.test/attachments/r.pdf">r.pdf</a>`,
		"[r.pdf|https://x.test/attachments/r.pdf]"},
	"out of the folder": {"[x](attachments/../x)", `<a href="attachments/../x">x</a>`, "x (attachments/../x)"},
	"in a folder":       {"[x](attachments/a/x.txt)", `<a href="attachments/a/x.txt">x</a>`, "x (attachments/a/x.txt)"},
	// a link shown as text is no link
	"in inline code": {"`[x](attachments/evil.svg)` and `[r.pdf](attachments/r.pdf)`",
		"<code>[x](attachments/evil.svg)</code> and <code>[r.pdf](attachments/r.pdf)</code>",
		`{{\[x\](attachments/evil.svg)}} and {{\[r.pdf\](attachments/r.pdf)}}`},
	"beside inline code": {"`[a](attachments/a.txt)` is [a](attachments/a.txt)", "<code>[a](attachments/a.txt)</code> is a (<code>a.txt</code>)",
		`{{\[a\](attachments/a.txt)}} is a ({{a.txt}})`},
	"its end in inline code": {"[x `](attachments/r.pdf)`", "[x <code>](attachments/r.pdf)</code>", `\[x {{\](attachments/r.pdf)}}`},
}

// A link to a file of the finding leads nowhere in a document: it reads as
// the file's name, in a finding's section and in the engagement's report text.
// Every other link stays.
func TestAttachmentLinkIsName(t *testing.T) {
	for name, c := range linkCases {
		in := reportInput(t)
		in.Findings[0].SetSection("Impact", c.md)
		in.Report = []ReportText{{Name: "Executive summary", Body: c.md}, {Name: "Scope", Body: c.md}}
		for doc, x := range map[string]string{"XHTML": XHTML(in, false), "Confluence": XHTML(in, true), "Report": Report(in)} {
			if n := strings.Count(x, "<p>"+c.html+"</p>"); n != 3 {
				t.Errorf("%s, %s: %d of 3 read %q:\n%s", name, doc, n, c.html, x[strings.LastIndex(x, "Impact"):])
			}
		}
	}
}

// In a Jira issue too, also in a table's cell.
func TestAttachmentLinkJira(t *testing.T) {
	for name, c := range linkCases {
		if got := mdToJira(c.md); got != c.jira {
			t.Errorf("%s:\n%q\ngot\n%q\nwant\n%q", name, c.md, got, c.jira)
		}
	}
	if got, want := mdToJira("| File |\n|---|\n| [cap](attachments/c.pcap) |"), "||File||\n|cap ({{c.pcap}})|"; got != want {
		t.Errorf("in a table:\n%q\nwant\n%q", got, want)
	}
}

// A file kept outside git may have a picture's name. Its pointer is text, and
// no document shows it as a picture; nor one that does not parse.
func TestPointerIsNoPicture(t *testing.T) {
	pointer := store.Pointer{SHA256: strings.Repeat("a", 64), Size: 5}.Bytes()
	files := map[string][]byte{"attachments/cap.png": pointer, "attachments/bad.png": pointer[:60], "attachments/shot.png": pngBytes()}
	in := input(t)
	in.Findings[0].SetSection("Impact", "![cap](attachments/cap.png) ![bad](attachments/bad.png) ![shot](attachments/shot.png)")
	in.Attachment = func(_ *finding.Finding, rel string) ([]byte, bool) {
		b, ok := files[rel]
		return b, ok
	}
	const want = `<em>[image removed: cap]</em> <em>[image removed: bad]</em> <img src="`
	for doc, x := range map[string]string{"XHTML": XHTML(in, false), "Report": Report(in)} {
		if !strings.Contains(x, want+"data:image/png;base64,") {
			t.Errorf("%s:\n%s", doc, x[strings.LastIndex(x, "Impact"):])
		}
	}
	// nor is it sent as a file of its own
	res, err := HTMLZip(in)
	if err != nil {
		t.Fatal(err)
	}
	names := unzip(t, res.Data)
	if len(names) != 2 || names["acme/images/F-002-shot.png"] == "" || !strings.Contains(names["acme/index.html"], want+"images/") {
		t.Errorf("HTML ZIP: %v\n%s", keys(names), names["acme/index.html"])
	}
	in.attach = func(_ *finding.Finding, rel, _ string, _ []byte) string {
		if rel != "attachments/shot.png" {
			t.Errorf("Confluence gets %s as a picture", rel)
		}
		return rel
	}
	XHTML(in, true)
}
