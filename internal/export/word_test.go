package export

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

var wordDest = Exporter{ID: "docx", Type: "pandoc", Format: "docx"}

// wellFormed fails the test when a part of a Word file is no XML: Word does
// not open such a file.
func wellFormed(t *testing.T, name, part string) {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(part))
	for {
		if _, err := dec.Token(); err == io.EOF {
			return
		} else if err != nil {
			t.Fatalf("%s is not well formed: %v\n%s", name, err, part)
		}
	}
}

// The reference file gives pandoc the look of the report: the brand's colours
// in its styles, and on each page but the cover a head with the engagement, the
// version and the classification, and a foot with the client and the page. It
// has every part pandoc asks a reference file for.
func TestWordReference(t *testing.T) {
	in := input(t)
	in.Engagement.Name, in.Engagement.Client = "Prüfung <A&B>\x07", `"C" & D`
	in.Brand = Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F2C230", Classification: "NUR FÜR <A&B>"}
	in.Issue = &Issue{Version: "0.2", Status: store.IssueDraft}
	b, err := wordReference(in)
	if err != nil {
		t.Fatal(err)
	}
	files := unzip(t, b)
	for _, name := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/_rels/document.xml.rels", "word/styles.xml", "word/settings.xml",
		"word/webSettings.xml", "word/fontTable.xml", "word/theme/theme1.xml", "word/header1.xml", "word/footer1.xml"} {
		if files[name] == "" {
			t.Errorf("no %s", name)
		}
	}
	token := regexp.MustCompile(`\{[a-z]+\}`)
	for name, part := range files {
		wellFormed(t, name, part)
		if m := token.FindString(part); m != "" {
			t.Errorf("%s: %s is not filled in", name, m)
		}
	}
	for name, want := range map[string][]string{
		"word/header1.xml": {">Prüfung &lt;A&amp;B&gt;<", ">DRAFT 0.2 · NUR FÜR &lt;A&amp;B&gt;<"},
		"word/footer1.xml": {">&#34;C&#34; &amp; D · Prüfung &lt;A&amp;B&gt;<", " PAGE "},
		"word/styles.xml":  {`w:fill="102A43"`, `w:color="F2C230"`},
	} {
		for _, w := range want {
			if !strings.Contains(files[name], w) {
				t.Errorf("%s lacks %q:\n%s", name, w, files[name])
			}
		}
	}

	// YARS's own colours and classification without a brand; no version in the
	// head of a plain download, no client where the engagement names none
	in = input(t)
	in.Engagement.Client = ""
	if b, err = wordReference(in); err != nil {
		t.Fatal(err)
	}
	files = unzip(t, b)
	if s := files["word/styles.xml"]; !strings.Contains(s, `w:fill="13233F"`) || !strings.Contains(s, `w:color="F26B1D"`) {
		t.Errorf("the colours without a brand:\n%s", s)
	}
	if h, f := files["word/header1.xml"], files["word/footer1.xml"]; !strings.Contains(h, ">CONFIDENTIAL<") || !strings.Contains(f, ">ACME Web<") {
		t.Errorf("head and foot without a brand:\n%s\n%s", h, f)
	}
	// a brand without a classification prints none
	in.Brand = Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F2C230"}
	if b, err = wordReference(in); err != nil {
		t.Fatal(err)
	}
	if h := unzip(t, b)["word/header1.xml"]; strings.Contains(h, "CONFIDENTIAL") {
		t.Errorf("a brand without a classification:\n%s", h)
	}
}

// A Word report without a template of its own has the PDF's design: pandoc
// gets the report's HTML, a reference file and a filter. The contents, the
// chapters' numbers and the levels of the headings are the theme's, so a
// destination's own arguments for them are left out; the others stay.
func TestWordTheme(t *testing.T) {
	pb, pdir := fakePandoc(t, recordingPandoc)
	r, edir := runner(t, pb)
	in := input(t)
	in.Brand = Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F2C230", Classification: "ACME RESTRICTED", Logo: logoPNG(t, 300, 80)}
	ex := wordDest
	ex.Args = []string{"--toc", "--table-of-contents", "-N", "--number-sections", "--shift-heading-level-by=1", "--number-offset=3", "--toc-depth=2", "--dpi=120"}
	res, err := r.Run(context.Background(), ex, in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Filename != "acme.docx" || !bytes.Contains(res.Data, []byte(`<div class="rp-cover">`)) || !bytes.Contains(res.Data, []byte(`<h1 id="rp-summary">`)) {
		t.Fatalf("%s is not the report:\n%.300s", res.Filename, res.Data)
	}
	args, _ := os.ReadFile(filepath.Join(pdir, "args.txt"))
	got := string(args)
	// the logo is 14 mm high, as on the PDF's cover
	for _, want := range []string{"-t\ndocx\n", "--reference-doc=", "--lua-filter=", "--metadata\nyars-logo=52.5 14.0\n", "--metadata\nyars-cover=102A43\n", "--toc-depth=2\n", "--dpi=120\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("args lack %q:\n%s", want, got)
		}
	}
	// a title in the metadata would be printed over the cover
	for _, bad := range []string{"--toc\n", "--table-of-contents", "-N\n", "--number-sections", "--shift-heading-level-by", "--number-offset", "title="} {
		if strings.Contains(got, bad) {
			t.Errorf("args have %q:\n%s", bad, got)
		}
	}

	// with a template of its own the destination keeps the plain text and its
	// arguments: the look is the template's
	writeFile(t, edir, "own.docx", "template", 0o644)
	ex.Template = "own.docx"
	if res, err = r.Run(context.Background(), ex, in); err != nil || !bytes.Contains(res.Data, []byte("<h1>F-001 SQL injection</h1>")) || bytes.Contains(res.Data, []byte("rp-cover")) {
		t.Errorf("with a template: %v\n%.300s", err, res.Data)
	}
	args, _ = os.ReadFile(filepath.Join(pdir, "args.txt"))
	if got := string(args); !strings.Contains(got, "--toc\n") || !strings.Contains(got, "title=ACME Web\n") || strings.Contains(got, "--lua-filter") {
		t.Errorf("args with a template:\n%s", got)
	}
}

// The logo keeps its proportions in 60 by 14 mm, as on the PDF's cover.
func TestLogoSize(t *testing.T) {
	for _, c := range []struct {
		w, h int
		want string
	}{{300, 80, "52.5 14.0"}, {1200, 80, "60.0 4.0"}, {20, 80, "3.5 14.0"}} {
		if got := logoSize(logoPNG(t, c.w, c.h)); got != c.want {
			t.Errorf("%d by %d: %s, want %s", c.w, c.h, got, c.want)
		}
	}
}

// pictureOf is a whole PNG of w by h pixels.
func pictureOf(t *testing.T, w, h int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewGray(image.Rect(0, 0, w, h))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// jfif is a JPEG as Go writes it with the header that gives it n pixels to the
// inch.
func jfif(b []byte, n uint16) []byte {
	head := []byte{0xff, 0xe0, 0, 16, 'J', 'F', 'I', 'F', 0, 1, 1, 1, byte(n >> 8), byte(n), byte(n >> 8), byte(n), 0, 0}
	return slices.Concat(b[:2], head, b[2:])
}

// Word cuts a picture off at the end of the page. Each has its size in the
// report: its own, from its pixels to the inch, or what the page holds of it.
func TestWordPictureSize(t *testing.T) {
	retina := withDensity(pictureOf(t, 1000, 1500), 5669) // 144 to the inch
	jpg := func(w, h int, density uint16) []byte {
		var b bytes.Buffer
		if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)), nil); err != nil {
			t.Fatal(err)
		}
		return jfif(b.Bytes(), density)
	}
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"a phone's screen":   {pictureOf(t, 1080, 2400), `width="96.7mm" height="215.0mm"`},
		"a whole web page":   {pictureOf(t, 1200, 9000), `width="28.7mm" height="215.0mm"`},
		"a screen":           {pictureOf(t, 1920, 1080), `width="162.0mm" height="91.1mm"`},
		"a small one":        {pictureOf(t, 72, 144), `width="25.4mm" height="50.8mm"`},
		"a line":             {pictureOf(t, 3000, 1), `width="162.0mm" height="0.1mm"`},
		"a fine one":         {retina, `width="143.3mm" height="215.0mm"`},
		"a small fine one":   {withDensity(pictureOf(t, 288, 144), 5669), `width="50.8mm" height="25.4mm"`},
		"one of no density":  {withDensity(pictureOf(t, 72, 72), 0), `width="25.4mm" height="25.4mm"`},
		"one of an odd one":  {withDensity(pictureOf(t, 72, 72), 1), `width="25.4mm" height="25.4mm"`},
		"a JPEG":             {jpg(300, 150, 150), `width="50.8mm" height="25.4mm"`},
		"a JPEG without one": {jpg(72, 72, 0), `width="25.4mm" height="25.4mm"`},
	} {
		in := imageInput(t, "http://169.254.169.254/x.png")
		in.Attachment = func(*finding.Finding, string) ([]byte, bool) { return c.data, true }
		in.strictImages, in.word = true, true
		if x := Report(in); !strings.Contains(x, `alt="shot" `+c.want+` />`) {
			_, x, _ = strings.Cut(x, `alt="shot"`)
			t.Errorf("%s: want %s:\n%.80s", name, c.want, x)
		}
		in.word = false
		if x := Report(in); strings.Contains(x, "mm\"") {
			t.Errorf("%s: the PDF's report has a size", name)
		}
	}
}

// A picture is a file beside the report, which has only its name. In the text,
// pandoc would hold its bytes many times over: a few hundred megabytes for a
// screenshot. A destination with a template has no filter to read the files.
func TestPicturesAreFiles(t *testing.T) {
	pb, pdir := fakePandoc(t, `cp picture-* logo.png "$(dirname "$0")" 2>/dev/null
`+recordingPandoc)
	r, edir := runner(t, pb)
	writeFile(t, edir, "own.docx", "template", 0o644)
	in := input(t)
	in.Brand = Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F2C230", Logo: logoPNG(t, 300, 80)}
	in.Findings[1].SetSection("Impact", "![one](attachments/a.png)\n\n![two](attachments/b.png)")
	one, two := pictureOf(t, 40, 30), pictureOf(t, 50, 30)
	in.Attachment = func(_ *finding.Finding, rel string) ([]byte, bool) {
		return map[string][]byte{"attachments/a.png": one, "attachments/b.png": withDensity(two, 1)}[rel], true
	}
	for _, format := range []string{"docx", "pdf"} {
		res, err := r.Run(context.Background(), Exporter{ID: "x", Type: "pandoc", Format: format}, in)
		if err != nil {
			t.Fatal(err)
		}
		if x := string(res.Data); strings.Contains(x, "base64") || !strings.Contains(x, `src="picture-1.png" alt="one"`) || !strings.Contains(x, `src="picture-2.png" alt="two"`) {
			t.Errorf("%s: the pictures are not files:\n%.2000s", format, x)
		}
		for name, want := range map[string][]byte{"picture-1.png": one, "picture-2.png": printable(withDensity(two, 1)), "logo.png": in.Brand.Logo} {
			got, err := os.ReadFile(filepath.Join(pdir, name))
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s: %s has %d bytes, want %d (%v)", format, name, len(got), len(want), err)
			}
			os.Remove(filepath.Join(pdir, name))
		}
	}
	res, err := r.Run(context.Background(), Exporter{ID: "x", Type: "pandoc", Format: "docx", Template: "own.docx"}, in)
	if err != nil || !bytes.Contains(res.Data, []byte(`src="data:image/png;base64,`)) {
		t.Errorf("with a template: %v\n%.2000s", err, res.Data)
	}
}

// xelatex works with a picture's own size first, and stops at one of more than
// 5.7 m: a web page of 20000 pixels at 72 to the inch, or a small picture that
// says it has one to the inch. Such a file says another density; the others
// stay as they are.
func TestPrintable(t *testing.T) {
	jpg := func(w, h int) []byte {
		var b bytes.Buffer
		if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)), nil); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	small, long, camera := pictureOf(t, 30, 20), pictureOf(t, 40, 20000), jpg(20000, 40)
	for name, c := range map[string]struct {
		in   []byte
		want float64 // 0: the same bytes
	}{
		"a small one": {small, 0}, "a fine one": {withDensity(small, 11811), 0}, "a long one": {long, 100}, "a long fine one": {withDensity(long, 5669), 0},
		"1 a metre": {withDensity(small, 1), 72}, "none a metre": {withDensity(small, 0), 72}, "too many": {withDensity(small, 1<<31), 72},
		"two of them": {withDensity(withDensity(small, 5669), 1), 72}, "a JPEG": {jpg(30, 20), 0}, "a long JPEG": {camera, 100},
		"a JPEG of 1 to the inch": {jfif(jpg(30, 20), 1), 72}, "a long JPEG with a header": {jfif(camera, 72), 100}, "a fine JPEG": {jfif(camera, 300), 0},
		"no picture": {[]byte("text"), 0},
	} {
		got := printable(c.in)
		if c.want == 0 {
			if !bytes.Equal(got, c.in) {
				t.Errorf("%s is changed", name)
			}
			continue
		}
		if n := pixelsToInch(got); math.Abs(n-c.want) > 0.1 || !decodes(got) || bytes.Count(got, []byte("pHYs"))+bytes.Count(got, []byte("JFIF")) != 1 {
			t.Errorf("%s has %.1f pixels to the inch, want %.0f", name, n, c.want)
		}
	}
}

// The file gets its title. What pandoc leaves out or gets wrong is written: a
// table of the report is centred and as wide as its columns, in a list it
// stands at the list's text and ends at the margin; its rows stay on one page
// and a picture has no space around it.
func TestFinishWord(t *testing.T) {
	const table = `<w:tbl><w:tblPr><w:tblStyle w:val="Table" /><w:tblW w:type="pct" w:w="2500" /><w:tblLook/></w:tblPr><w:tblGrid><w:gridCol w:w="990" /><w:gridCol w:w="2970" /></w:tblGrid>`
	const centred = `<w:tbl><w:tblPr><w:tblStyle w:val="Table" /><w:tblW w:w="4592" w:type="dxa"/><w:jc w:val="center"/><w:tblLook/></w:tblPr><w:tblGrid><w:gridCol w:w="1148"/><w:gridCol w:w="3444"/></w:tblGrid>`
	const inList = `<w:tbl><w:tblPr><w:tblStyle w:val="Table" /><w:tblW w:type="pct" w:w="5000" /><w:jc w:val="left" /><w:tblInd w:w="1440" w:type="dxa" /></w:tblPr><w:tblGrid><w:gridCol w:w="7920" /></w:tblGrid>`
	const fits = `<w:tbl><w:tblPr><w:tblStyle w:val="Table" /><w:tblW w:w="7744" w:type="dxa"/><w:jc w:val="left" /><w:tblInd w:w="1440" w:type="dxa" /></w:tblPr><w:tblGrid><w:gridCol w:w="7744"/></w:tblGrid>`
	// one of too many columns has no widths
	const auto = `<w:tbl><w:tblPr><w:tblStyle w:val="Table" /><w:tblW w:type="auto" w:w="0" /></w:tblPr><w:tblGrid><w:gridCol /></w:tblGrid>`
	const autoCentred = `<w:tbl><w:tblPr><w:tblStyle w:val="Table" /><w:tblW w:type="auto" w:w="0" /><w:jc w:val="center"/></w:tblPr><w:tblGrid><w:gridCol /></w:tblGrid>`
	const rows = `<w:tr><w:trPr><w:tblHeader w:val="on" /></w:trPr><w:tc/></w:tr><w:tr><w:tc/></w:tr></w:tbl>`
	const whole = `<w:tr><w:trPr><w:cantSplit/><w:tblHeader w:val="on" /></w:trPr><w:tc/></w:tr><w:tr><w:trPr><w:cantSplit/></w:trPr><w:tc/></w:tr></w:tbl>`
	const own = `<w:tbl><w:tblPr><w:tblStyle w:val="TableNormal"/><w:tblW w:w="9184" w:type="dxa"/>`
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range [][2]string{{"docProps/core.xml", "<dc:title></dc:title>"},
		{"word/document.xml", table + rows + inList + rows + auto + rows + own + `<wp:inline><wp:extent/>`}, {"word/styles.xml", table}} {
		w, err := zw.Create(p[0])
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, p[1])
	}
	zw.Close()
	b, err := finishWord(buf.Bytes(), "A & <B>\x07")
	if err != nil {
		t.Fatal(err)
	}
	files := unzip(t, b)
	if want := centred + whole + fits + whole + autoCentred + whole + own + `<wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent/>`; files["word/document.xml"] != want {
		t.Errorf("the document:\n got %s\nwant %s", files["word/document.xml"], want)
	}
	if files["word/styles.xml"] != table || len(files) != 3 {
		t.Errorf("another part was changed: %v", files)
	}
	wellFormed(t, "docProps/core.xml", files["docProps/core.xml"])
	if !strings.Contains(files["docProps/core.xml"], "<dc:title>A &amp; &lt;B&gt;</dc:title>") {
		t.Errorf("the title:\n%s", files["docProps/core.xml"])
	}
	if b, err := finishWord([]byte("no ZIP"), "A"); err != nil || string(b) != "no ZIP" {
		t.Errorf("no ZIP: %q %v", b, err)
	}
}

// wordParts makes the Word report with the real pandoc and returns the file's
// parts, each of them well formed.
func wordParts(t *testing.T, in Input) map[string]string {
	t.Helper()
	p, err := exec.LookPath("pandoc")
	if err != nil {
		t.Skip("pandoc not installed")
	}
	r, _ := runner(t, p)
	r.Timeout = time.Minute
	res, err := r.Run(context.Background(), wordDest, in)
	if err != nil {
		t.Fatal(err)
	}
	files := unzip(t, res.Data)
	for name, part := range files {
		if strings.HasSuffix(name, ".xml") || strings.HasSuffix(name, ".rels") {
			wellFormed(t, name, part)
		}
	}
	return files
}

var (
	wordPar  = regexp.MustCompile(`(?s)<w:p[ >].*?</w:p>`)
	wordText = regexp.MustCompile(`(?s)<w:t(?: [^>]*)?>(.*?)</w:t>`)
)

// styled are the texts of the paragraphs of a style, in order.
func styled(doc, style string) []string {
	var out []string
	for _, p := range wordPar.FindAllString(doc, -1) {
		if !strings.Contains(p, `<w:pStyle w:val="`+style+`"`) {
			continue
		}
		var b strings.Builder
		for _, m := range wordText.FindAllStringSubmatch(strings.ReplaceAll(p, "<w:tab/>", "<w:t>\t</w:t>"), -1) {
			b.WriteString(m[1])
		}
		out = append(out, b.String())
	}
	return out
}

// The Word report has what the PDF has, in Word's own terms: a cover without
// head and foot, the contents, numbered chapters and each finding on its own
// page as headings of level 1 and 2, its sections below. Word's contents and
// navigation are made from them.
func TestWordReal(t *testing.T) {
	in := reportInput(t)
	in.Engagement.Name = `Prüfung <Łódź> & "x"`
	in.Engagement.Start, in.Engagement.End = "2026-11-04", "2026-11-07"
	in.Findings[1].SetMeta("title", `SQL <b>injection</b> & more`)
	files := wordParts(t, in)
	doc := files["word/document.xml"]
	same := func(what string, got []string, want ...string) {
		t.Helper()
		if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", want) {
			t.Errorf("%s:\n got %q\nwant %q", what, got, want)
		}
	}
	const title = `Prüfung &lt;Łódź&gt; &amp; &quot;x&quot;`
	chapters := []string{"1 · Executive summary", "2 · Scope and overview", "3 · Findings"}
	findings := []string{"F-001\tSQL &lt;b&gt;injection&lt;/b&gt; &amp; more", "F-003\tXSS", "F-002\tMissing HSTS"}
	same("the cover's title", styled(doc, "CoverTitle"), title)
	same("the line over it", styled(doc, "CoverKicker"), "Penetration test report")
	same("the line under it", styled(doc, "CoverSubtitle"), "ACME · 2026-11-04 – 2026-11-07")
	same("the chapters", styled(doc, "Heading1"), chapters...)
	same("the findings", styled(doc, "Heading2"), findings...)
	same("the contents' chapters", styled(doc, "TOC1"), chapters...)
	same("the contents' findings", styled(doc, "TOC2"), findings...)
	if got := strings.Join(styled(doc, "Heading3"), ","); got != "Scope,Description,Impact,Impact" {
		t.Errorf("the sections: %s", got)
	}
	same("a heading in a section", styled(doc, "Heading4"), "Detail")
	same("the code", styled(doc, "SourceCode"), "id=1&#39;")

	for what, n := range map[string][2]int{
		// the cover is a section of its own, and only the second has a head
		"sections": {strings.Count(doc, "<w:sectPr"), 2}, "heads": {strings.Count(doc, "<w:headerReference"), 1}, "feet": {strings.Count(doc, "<w:footerReference"), 1},
		"page breaks before a finding": {strings.Count(doc, "<w:pageBreakBefore"), 3},
		"a title over the cover":       {len(styled(doc, "Title")), 0},
		"tables without widths":        {strings.Count(doc, `<w:tblW w:type="auto"`), 0},
	} {
		if n[0] != n[1] {
			t.Errorf("%s: %d, want %d", what, n[0], n[1])
		}
	}
	if !strings.Contains(doc, ` TOC \o `) || strings.Contains(doc, "w:dirty") {
		t.Error("no contents field, or one that Word asks about at every opening")
	}
	if !regexp.MustCompile(`<w:pgNumType [^>]*w:start="1"`).MatchString(doc[strings.LastIndex(doc, "<w:sectPr"):]) {
		t.Error("the page after the cover is not page 1")
	}
	// every place the contents lead to is there, and no number is taken twice
	for _, kind := range []string{`<w:bookmarkStart [^>]*w:id="([^"]*)"`, `<w:bookmarkStart [^>]*w:name="([^"]*)"`, `<wp:docPr [^>]*id="([^"]*)"`} {
		seen := map[string]bool{}
		for _, m := range regexp.MustCompile(kind).FindAllStringSubmatch(doc, -1) {
			if seen[m[1]] {
				t.Errorf("%s twice: %s", kind, m[1])
			}
			seen[m[1]] = true
		}
	}
	links := regexp.MustCompile(`w:anchor="([^"]*)"`).FindAllStringSubmatch(doc, -1)
	if len(links) != len(chapters)+len(findings) {
		t.Errorf("%d links in the contents", len(links))
	}
	for _, m := range links {
		if !strings.Contains(doc, `w:name="`+m[1]+`"`) {
			t.Errorf("a link to %s, which is not there", m[1])
		}
	}
	// the score and the severity of a finding, with the report's colours
	for _, want := range []string{">7.4<", ">CVSS<", `w:fill="C4520F"`, ">CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N<", "param user"} {
		if !strings.Contains(doc, want) {
			t.Errorf("the document lacks %s", want)
		}
	}
	if core := files["docProps/core.xml"]; !strings.Contains(core, "<dc:title>Prüfung &lt;Łódź&gt; &amp; &#34;x&#34;</dc:title>") {
		t.Errorf("the file's title:\n%s", core)
	}
	if s := files["word/settings.xml"]; !strings.Contains(s, "compatibilityMode") {
		t.Errorf("Word opens it as a file of an old version:\n%s", s)
	}
	if !strings.Contains(files["word/header1.xml"]+files["word/header2.xml"], "CONFIDENTIAL") {
		t.Errorf("no head: %v", keys(files))
	}
}

// A list whose points stand close has the space after it that a paragraph has:
// what follows would touch its last point. A heading brings its own.
func TestWordListGap(t *testing.T) {
	in := input(t)
	f := mk(t, "F-001", "Lists", "low", "complete", map[string]string{
		"Description": "- one\n- two\n  - three\n\n| A |\n|---|\n| b |\n",
		"Impact":      "1. four\n2. five\n\nAfter.\n\n- six",
	})
	in.Findings = []*finding.Finding{f}
	doc := wordParts(t, in)["word/document.xml"]
	for _, c := range []struct {
		text string
		want bool
	}{{"one", false}, {"two", false}, {"three", true}, {"four", false}, {"five", true}, {"six", false}} {
		_, after, ok := strings.Cut(doc, ">"+c.text+"</w:t>")
		if !ok {
			t.Fatalf("no %q", c.text)
		}
		_, after, _ = strings.Cut(after, "</w:p>")
		if got := strings.HasPrefix(strings.TrimSpace(after), `<w:p><w:pPr><w:pStyle w:val="ListGap"/>`); got != c.want {
			t.Errorf("a gap after %q: %v, want %v; it goes on with %.120s", c.text, got, c.want, after)
		}
	}
}

// A table has its widths once, as numbers, and stays between the margins, in a
// list too: Word does not open a file whose table is placed twice.
func TestWordTables(t *testing.T) {
	const tbl = "| Host | Answer |\n|---|---|\n| app.example | " + longText + " |\n"
	in := input(t)
	in.Findings = []*finding.Finding{mk(t, "F-001", "Tables", "low", "complete", map[string]string{
		"Description": tbl + "\n- one\n\n  " + strings.ReplaceAll(tbl, "\n", "\n  ") + "\n  - two\n\n    " + strings.ReplaceAll(tbl, "\n", "\n    "),
	})}
	doc := wordParts(t, in)["word/document.xml"]
	var indents, first []int
	for _, m := range regexp.MustCompile(`(?s)<w:tblStyle w:val="Table" ?/>.*?</w:tblGrid>`).FindAllString(doc, -1) {
		number := func(re string) (n int) {
			for _, s := range regexp.MustCompile(re).FindAllStringSubmatch(m, -1) {
				i, _ := strconv.Atoi(s[1])
				n += i
			}
			return n
		}
		width, columns, indent := number(`<w:tblW w:w="(\d+)" w:type="dxa"/>`), number(`<w:gridCol w:w="(\d+)"/>`), number(`<w:tblInd w:w="(\d+)"`)
		if width == 0 || width != columns || indent+width > 9184 || strings.Count(m, "<w:jc ") != 1 {
			t.Errorf("%d wide, its columns %d, %d from the margin:\n%s", width, columns, indent, m)
		}
		indents = append(indents, indent)
		first = append(first, number(`<w:tblGrid><w:gridCol w:w="(\d+)"/>`))
	}
	// the summary of the report, and the finding's
	if n := len(indents); n < 4 || indents[n-3] != 0 || indents[n-2] == 0 || indents[n-1] <= indents[n-2] {
		t.Errorf("the tables' indents: %v", indents)
	} else if first[n-3]-first[n-1] > 2 || first[n-3]-first[n-2] > 2 {
		t.Errorf("the column of short words is narrower in a list, where a word of it breaks: %v", first)
	}
}

// A picture is as wide as the place it stands in at most: the text, a column
// of a table, a point of a list.
func TestWordPictureRoom(t *testing.T) {
	const pic = "![shot](attachments/a.png)"
	in := input(t)
	in.Findings = []*finding.Finding{mk(t, "F-001", "Pictures", "low", "complete", map[string]string{
		"Description": pic + "\n\n| Screen | Text |\n|---|---|\n| " + pic + " | " + longText + " |\n\n- one\n\n  " + pic + "\n\n  - two\n\n    " + pic + "\n\n> " + pic + "\n",
	})}
	in.Attachment = func(*finding.Finding, string) ([]byte, bool) { return pictureOf(t, 1600, 800), true }
	doc := wordParts(t, in)["word/document.xml"]
	var wide []float64
	for _, m := range regexp.MustCompile(`<wp:extent cx="(\d+)" cy="(\d+)" ?/>`).FindAllStringSubmatch(doc, -1) {
		cx, _ := strconv.ParseFloat(m[1], 64)
		cy, _ := strconv.ParseFloat(m[2], 64)
		if strings.Count(m[0], `"`) == 4 && math.Abs(cx/cy-2) < 0.01 { // the cover and the score are no pictures
			wide = append(wide, math.Round(cx/3600)/10)
		}
	}
	if len(wide) != 5 {
		t.Fatalf("%d pictures: %v", len(wide), wide)
	}
	cols := regexp.MustCompile(`<w:gridCol w:w="(\d+)"/><w:gridCol w:w="\d+"/></w:tblGrid>`).FindAllStringSubmatch(doc, -1)
	col, _ := strconv.ParseFloat(cols[len(cols)-1][1], 64)
	for i, most := range []float64{162, col/56.693 - 3, 162 - 12.7, 162 - 25.4, 162 - 16} {
		if wide[i] > most+0.1 || wide[i] < most-1 {
			t.Errorf("picture %d is %.1f mm wide, and has room for %.1f", i+1, wide[i], most)
		}
	}
}

// What a report may be without: no finding, no client, no details, no score,
// no text in the summary. An empty table would be a file Word cannot open.
func TestWordSparse(t *testing.T) {
	in := input(t)
	in.Findings = []*finding.Finding{mk(t, "F-001", "Bare", "", "complete", nil)}
	in.Engagement.Client = ""
	doc := wordParts(t, in)["word/document.xml"]
	if strings.Contains(doc, "</w:tblGrid></w:tbl>") || regexp.MustCompile(`<w:tblGrid ?/>`).MatchString(doc) {
		t.Errorf("an empty table:\n%s", doc)
	}
	if got := styled(doc, "Heading2"); len(got) != 1 || got[0] != "F-001\tBare" {
		t.Errorf("findings: %q", got)
	}
	in.Findings = nil
	if got := styled(wordParts(t, in)["word/document.xml"], "Heading1"); len(got) != 3 {
		t.Errorf("without findings: %q", got)
	}
}

// The brand is on the cover: its logo, or its name without one, and its
// classification. The document control has no number and is in the contents.
func TestWordBrandAndIssue(t *testing.T) {
	in := input(t)
	in.Brand = Brand{ID: "acme", Name: "A&B <Security>", Cover: "#102A43", Accent: "#F2C230", Classification: "NUR A&B"}
	in.Issue = &Issue{Version: "0.2", Status: store.IssueDraft, Rows: []IssueRow{
		{Version: "0.1", Status: store.IssueDraft, Date: "2026-11-10", Author: "dana", Change: "First"},
		{Version: "0.2", Status: store.IssueDraft, Date: "2026-11-12", Author: "dana", Change: "Second & last"},
	}}
	media := func(files map[string]string) int {
		n := 0
		for name := range files {
			if strings.HasPrefix(name, "word/media/") {
				n++
			}
		}
		return n
	}
	files := wordParts(t, in)
	doc := files["word/document.xml"]
	if got := strings.Join(styled(doc, "CoverBrand"), "|"); !strings.Contains(got, "A&amp;B &lt;Security&gt;") || !strings.Contains(doc, "> NUR A&amp;B <") || media(files) != 0 {
		t.Errorf("the brand's name and classification: %q, %d pictures", got, media(files))
	}
	if got := styled(doc, "Heading1"); len(got) != 4 || got[0] != "Document control" || got[1] != "1 · Executive summary" {
		t.Errorf("chapters %q", got)
	}
	if got := styled(doc, "CoverKicker"); len(got) != 1 || got[0] != "Penetration test report · version 0.2 draft" {
		t.Errorf("the line over the title: %q", got)
	}
	if !strings.Contains(doc, "Second &amp; last") {
		t.Error("no document control")
	}
	in.Brand.Logo = logoPNG(t, 300, 80)
	in.Findings[0].SetSection("Impact", "![one](attachments/a.png)\n\n![two](attachments/b.png)")
	in.Attachment = func(_ *finding.Finding, rel string) ([]byte, bool) {
		return pictureOf(t, map[string]int{"attachments/a.png": 40, "attachments/b.png": 50}[rel], 30), true
	}
	files = wordParts(t, in)
	doc = files["word/document.xml"]
	if media(files) != 3 {
		t.Errorf("with a logo: %v", keys(files))
	}
	if got := strings.Join(styled(doc, "CoverBrand"), ""); strings.Contains(got, "Security") || strings.Count(doc, "<wp:inline") != 3 {
		t.Errorf("with a logo: the name is %q, %d pictures are shown", got, strings.Count(doc, "<wp:inline"))
	}
	// pandoc describes a picture with its source: not with all its bytes again
	if strings.Contains(doc, "base64") {
		t.Error("the pictures are in the text too")
	}
}
