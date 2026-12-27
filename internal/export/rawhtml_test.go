package export

import (
	"context"
	"encoding/xml"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/render"
)

// readerSees is the text of x without its elements, on one line.
func readerSees(x string) string {
	x = regexp.MustCompile(`<[^>]*>`).ReplaceAllString(x, " ")
	return strings.Join(strings.Fields(html.UnescapeString(x)), " ")
}

// everyFormat is the text body as each format shows it: as the section Impact
// of a finding, and as a section of the report.
func everyFormat(t *testing.T, body string) map[string]string {
	t.Helper()
	in := oneFinding(t)
	in.Findings[0].SetSection("Impact", body)
	out := map[string]string{"html_sections": scriptDocs(in)[0].HTMLSections["Impact"], "report section": reportHTML(body, in, false)}
	for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "HTML": XHTML(in, false), "Confluence": XHTML(in, true)} {
		_, x, ok := strings.Cut(x, "<h2>Impact</h2>")
		if !ok {
			t.Fatalf("the %s has no Impact", name)
		}
		x, _, _ = strings.Cut(x, "</div>\n<div class=\"rp-foot\"")
		out[name] = x
	}
	return out
}

// Text in angle brackets reads in every format as on the finding's page: a
// placeholder, a type or the name of an element is part of the sentence.
func TestRawHTMLIsText(t *testing.T) {
	pages := render.New(100)
	for _, c := range []struct{ name, md, want string }{
		{"placeholders", "Open https://<tenant>.portal.example as <user name> now.", "Open https://<tenant>.portal.example as <user name> now."},
		{"a type", "It returns List<String> each time.", "It returns List<String> each time."},
		{"over two lines", "The element <a\nhref=\"x\"> is written.", `The element <a href="x"> is written.`},
		{"a line break in a table", "| A | B |\n|---|---|\n| one<br>two | three |", "A B one<br>two three"},
		{"a heading", "### The <iframe> element", "The <iframe> element"},
		{"a list", "- <title> of the page\n- two", "<title> of the page two"},
		{"the text of a link", "See [the <svg> file](https://x.example).", "See the <svg> file ."},
		{"a line that starts with an element", "<form action=\"/x\"> has no token.\nEvery account is open.\n\nEnd.", `<form action="/x"> has no token. Every account is open. End.`},
		{"an element alone on a line", "The host is\n\n<target-host>\nand its port is 443.", "The host is <target-host> and its port is 443."},
		{"a script without its end", "<script> tags are not filtered.\n\nSecond paragraph.\n\nLast words.", "<script> tags are not filtered. Second paragraph. Last words."},
		{"a script with its end", "<script>alert(1)</script> is run.\n\nEnd.", "<script>alert(1)</script> is run. End."},
		{"PHP", "<?php system(); is written to the file.\n\nLast words.", "<?php system(); is written to the file. Last words."},
		{"a document type", "<!DOCTYPE a [ <!ENTITY x \"y\"> ]> is read.", `<!DOCTYPE a [ <!ENTITY x "y"> ]> is read.`},
		{"an entity in a block", "<div>&lt; and &amp;</div>", "<div>&lt; and &amp;</div>"},
	} {
		if got := readerSees(string(pages.HTML(c.md))); got != c.want {
			t.Errorf("%s: the page shows %q", c.name, got)
		}
		for format, x := range everyFormat(t, c.md) {
			if got := readerSees(x); got != c.want {
				t.Errorf("%s, %s:\n got %q\nwant %q", c.name, format, got, c.want)
			}
		}
	}
}

// A comment is left out of a report, and nothing else with it. One without its
// end is no comment.
func TestRawHTMLComments(t *testing.T) {
	for _, c := range []struct{ name, md, want string }{
		{"before text", "<!-- note --> The text.\n\nEnd.", "The text. End."},
		{"behind text", "The text <!-- note --> goes on.", "The text goes on."},
		{"over a blank line", "<!-- note\n\nnote --> The text.", "The text."},
		{"over a blank line, under a line of text", "The text\n<!-- note\n\nnote -->\ngoes on.", "The text goes on."},
		{"over a blank line, behind text", "The text <!-- a\n\nb --> goes on.", "The text <!-- a b --> goes on."},
		{"over a blank line, inside an element", "<div>\n<!-- a\n\nb -->\n</div>", "<div> <!-- a b --> </div>"},
		{"alone", "<!-- note -->\n\nThe text.", "The text."},
		{"between elements", "<div>\n<!-- note -->\nThe text.\n</div>", "<div> The text. </div>"},
		{"two on a line", "<!-- note --> The text <!-- note --> goes on.", "The text goes on."},
		{"empty", "<!--> The text <!-- note -->", "The text"},
		{"empty in a line", "The <!--> text <!---> goes on.", "The text goes on."},
		{"in an attribute", "The element <a title=\"<!-- x -->\"> is written.", `The element <a title="<!-- x -->"> is written.`},
		{"in an attribute at the start of a line", "<div title=\"<!-- note -->\"> is written.", `<div title=""> is written.`},
		{"in a script", "<script><!-- note --></script> is written.", "<script></script> is written."},
		{"in code", "`<!-- x -->` is written.", "<!-- x --> is written."},
		{"without its end", "<!-- is typed.\n\nThe text.", "<!-- is typed. The text."},
	} {
		for format, x := range everyFormat(t, c.md) {
			if got := readerSees(x); got != c.want {
				t.Errorf("%s, %s:\n got %q\nwant %q", c.name, format, got, c.want)
			}
		}
	}
}

// parts reads x as XML and returns the names of its elements, each with its
// attributes.
func parts(t *testing.T, format, x string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	d := xml.NewDecoder(strings.NewReader("<root>" + x + "</root>"))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatalf("the %s is no XML: %v\n%s", format, err, x)
		}
		if s, ok := tok.(xml.StartElement); ok {
			name := s.Name.Space + ":" + s.Name.Local
			for _, a := range s.Attr {
				name += " " + a.Name.Local + "=" + a.Value
			}
			out[name] = true
		}
	}
}

// Typed HTML adds no element to a format and no attribute, reads no file of the
// finding and leaves the format XML, which Confluence asks for.
func TestRawHTMLAddsNoElement(t *testing.T) {
	const plain = "a\\\nb\n\n- [x] c\n\n```\nd\n```\n\n`e`"
	typed := strings.Join([]string{
		"<script>alert(1)</script>",
		"<div onclick=\"x\">\n<!-- note --> a & b &lt;script&gt; ' \"\n</div>",
		"text <img src=\"attachments/a.png\" alt=\"x\" /> text",
		"<img src=\"attachments/a.png\" alt=\"x\" />",
		"<a href=\"attachments/a.pdf\">x</a>",
		"<pre><code class=\"language-x\">]]></ac:plain-text-body></code></pre>",
		"text <pre><code>]]></code></pre> text",
		"<input checked=\"\" disabled=\"\" type=\"checkbox\" /> text",
		"<ac:structured-macro ac:name=\"html\">x</ac:structured-macro>",
		"<ri:attachment ri:filename=\"x\" />",
		"<!-- a --> text <!-- b",
		"<![CDATA[ x ]]> text",
		"<?php x",
	}, "\n\n")
	formats := map[string]func(Input) string{"report": Report, "preview": Preview,
		"HTML": func(in Input) string { return XHTML(in, false) }, "Confluence": func(in Input) string { return XHTML(in, true) }}
	for format, write := range formats {
		in := oneFinding(t)
		in.Attachment = func(_ *finding.Finding, rel string) ([]byte, bool) {
			t.Errorf("the %s reads %s", format, rel)
			return nil, false
		}
		in.Findings[0].SetSection("Impact", plain)
		known := parts(t, format, write(in))
		in.Findings[0].SetSection("Impact", plain+"\n\n"+typed)
		x := write(in)
		for p := range parts(t, format, x) {
			if !known[p] {
				t.Errorf("the %s has the new element %s", format, p)
			}
		}
		if !strings.Contains(x, "&lt;script&gt;alert(1)&lt;/script&gt;") {
			t.Errorf("the %s does not show what was typed", format)
		}
	}
}

// The PDF and the Word file hold the text too, and what stands behind it.
func TestRawHTMLInTheFiles(t *testing.T) {
	p := needTools(t, "pandoc", "xelatex", "pdftotext")
	in := oneFinding(t)
	in.Findings[0].SetSection("Description", "The portal is at https://<tenant>.portal.example.\n\n<form action=/search> has no token.\nEvery account is open.\n\n| Field | Answer |\n|---|---|\n| name | one<br>two |")
	in.Findings[0].SetSection("Impact", "<script> tags are not filtered.\n\nThe session cookie is read.")
	r, _ := runner(t, p)
	r.Timeout, r.PDFTimeout = 3*time.Minute, 3*time.Minute
	for _, format := range []string{"pdf", "docx"} {
		res, err := r.Run(context.Background(), Exporter{ID: "x", Type: "pandoc", Format: format}, in)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		file := filepath.Join(t.TempDir(), "report."+format)
		if err := os.WriteFile(file, res.Data, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("pdftotext", "-layout", file, "-")
		if format == "docx" {
			cmd = exec.Command(p, "--sandbox", "-f", "docx", "-t", "plain", "--wrap=none", file)
		}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		text := strings.Join(strings.Fields(string(out)), " ")
		for _, want := range []string{"https://<tenant>.portal.example", "<form action=/search> has no token.", "Every account is open.", "one<br>two", "<script> tags are not filtered.", "The session cookie is read."} {
			if !strings.Contains(text, want) {
				t.Errorf("the %s lacks %q:\n%s", format, want, out)
			}
		}
	}
}
