package export

import (
	"archive/zip"
	"bytes"
	"embed"
	"fmt"
	"html"
	"image"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The Word theme: the PDF's design in Word's own terms. pandoc gets a reference
// file, made for each report, with the styles, the colours and the head and
// foot of the pages, and a Lua filter that turns the report's marked HTML
// (cover, finding heads, severity tags) into Word's elements.
var (
	//go:embed all:word/reference
	wordFiles embed.FS
	//go:embed word/report.lua
	wordFilter []byte
)

// wordPalette is the brand's colours, with that of the labels on the cover;
// YARS's own without a brand, as pdf/report.latex has them.
func wordPalette(b Brand) (p Palette, label string) {
	if b.ID == "" {
		return Palette{Cover: "13233F", Accent: "F26B1D", Text: "FFFFFF", Faint: "C9D2E3", Rule: "2E4A78", Mark: "F26B1D", Ink: "13233F"}, "8FA3C4"
	}
	p = b.Palette()
	return p, p.Faint
}

// xmlText is s as the text of an XML element.
func xmlText(s string) string { return html.EscapeString(xmlChars(s)) }

// wordReference is the reference file of the report: a Word file without text
// whose styles, colours, page size and page heads pandoc takes over.
func wordReference(in Input) ([]byte, error) {
	var class, foot []string
	if in.Issue != nil {
		class = append(class, in.Issue.head(in.Brand.Words))
	}
	if c := in.Brand.class(); c != "" {
		class = append(class, c)
	}
	if c := in.Engagement.Client; c != "" {
		foot = append(foot, c)
	}
	foot = append(foot, in.Engagement.Name)
	p, label := wordPalette(in.Brand)
	lang := ""
	if l := in.Brand.Language; l != "" {
		lang = `<w:lang w:val="` + xmlText(l) + `"/>`
	}
	fill := strings.NewReplacer("{lang}", lang,
		"{title}", xmlText(in.Engagement.Name), "{class}", xmlText(strings.Join(class, " · ")), "{foot}", xmlText(strings.Join(foot, " · ")),
		"{cover}", p.Cover, "{accent}", p.Accent, "{text}", p.Text, "{head}", p.Faint, "{faint}", label, "{mark}", p.Mark, "{ink}", p.Ink,
		"{muted}", "5B6474", "{line}", "D9DDE3")
	root, err := fs.Sub(wordFiles, "word/reference")
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	err = fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		part, err := fs.ReadFile(root, name)
		if err != nil {
			return err
		}
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = fill.WriteString(w, string(part))
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// wordArgs writes the theme's files and the logo into dir, where pandoc runs,
// and returns the pandoc arguments that use them. The filter reads the
// metadata and takes it out.
func wordArgs(dir string, in Input) ([]string, error) {
	ref, err := wordReference(in)
	if err != nil {
		return nil, err
	}
	refFile, lua := filepath.Join(dir, "reference.docx"), filepath.Join(dir, "report.lua")
	if err := os.WriteFile(refFile, ref, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(lua, slices.Concat(themeCommon, wordFilter), 0o600); err != nil {
		return nil, err
	}
	p, _ := wordPalette(in.Brand)
	args := []string{"--reference-doc=" + refFile, "--lua-filter=" + lua}
	meta := []string{"cover=" + p.Cover, "rule=" + p.Rule, "mark=" + p.Mark, "ink=" + p.Ink, "contents=" + in.t(wContents)}
	if logo := in.Brand.Logo; in.Brand.ID != "" && logo != nil {
		if err := os.WriteFile(filepath.Join(dir, "logo.png"), logo, 0o600); err != nil {
			return nil, err
		}
		meta = append(meta, "logo="+logoSize(logo))
	}
	for _, v := range meta {
		args = append(args, "--metadata", "yars-"+v)
	}
	return args, nil
}

// wordOwn reports an argument of a destination for what the Word theme does
// itself: the contents, the chapters' numbers and the levels of the headings.
func wordOwn(arg string) bool {
	return arg == "--toc" || arg == "--table-of-contents" || arg == "-N" || arg == "--number-sections" ||
		strings.HasPrefix(arg, "--shift-heading-level-by=") || strings.HasPrefix(arg, "--number-offset=")
}

// wordSize is the size of a picture in the Word report as HTML attributes. The
// filter makes it smaller where it has less room. Word cuts off what is below
// the page.
func wordSize(data []byte) string {
	w, h := printSize(data)
	if w == 0 {
		return ""
	}
	return fmt.Sprintf(` width="%.1fmm" height="%.1fmm"`, max(0.1, w), max(0.1, h))
}

// logoSize is the width and the height of a logo on the cover in millimetres:
// as large as 60 by 14 hold, as in the PDF.
func logoSize(logo []byte) string {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(logo))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return "14.0 14.0"
	}
	w, h := float64(cfg.Width), float64(cfg.Height)
	scale := min(60/w, 14/h)
	return fmt.Sprintf("%.1f %.1f", w*scale, h*scale)
}

// What pandoc writes: a table of the report (the style Table) up to its first
// row, that table's width, indent and columns, the start of a row and that of a
// picture.
var (
	wordTable   = regexp.MustCompile(`(?s)<w:tblStyle w:val="Table" ?/>.*?<w:tr>`)
	wordWidth   = regexp.MustCompile(`<w:tblW [^>]*/>`)
	wordIndent  = regexp.MustCompile(`<w:tblInd [^>]*w:w="(\d+)"`)
	wordColumn  = regexp.MustCompile(`<w:gridCol w:w="(\d+)" ?/>`)
	wordRow     = regexp.MustCompile(`<w:tr>(\s*<w:trPr>)?`)
	wordPicture = []byte("<wp:inline>")
)

// wordLine is the width of the text in twips (1/20 pt), and pandocLine what
// pandoc takes it for.
const wordLine, pandocLine = 9184, 7920

// placeTable gives a table of the report (wordTable) its place. pandoc gives
// the columns' widths for a page of its own, and the table's as a share of the
// text, also in a list, where it begins further in; here the columns add up to
// the table, which ends at the margin. In a list it stands left; elsewhere it
// is centred (Word has that from the style, LibreOffice does not). One of very
// many columns, whose letters the filter made small, has the PDF's 0.7 pt on
// both sides of a column.
func placeTable(head []byte) []byte {
	if len(wordColumn.FindAll(head, -1)) > manyColumns {
		head = bytes.Replace(head, []byte("<w:tblLook "), []byte(`<w:tblCellMar><w:left w:w="14" w:type="dxa"/><w:right w:w="14" w:type="dxa"/></w:tblCellMar><w:tblLook `), 1)
	}
	number := func(m [][]byte) int {
		n, _ := strconv.Atoi(string(m[1])) // digits, by the expression
		return n
	}
	indent, sum := 0, 0
	if m := wordIndent.FindSubmatch(head); m != nil {
		indent = number(m)
	}
	for _, m := range wordColumn.FindAllSubmatch(head, -1) {
		sum += number(m)
	}
	centre := ""
	if !bytes.Contains(head, []byte("<w:jc ")) {
		centre = `<w:jc w:val="center"/>`
	}
	if sum == 0 { // no widths: a table of very many columns
		return wordWidth.ReplaceAll(head, []byte("${0}"+centre))
	}
	scale := min(float64(wordLine)/pandocLine, float64(max(wordLine-indent, 720))/float64(sum))
	total := 0
	head = wordColumn.ReplaceAllFunc(head, func(col []byte) []byte {
		w := int(math.Round(float64(number(wordColumn.FindSubmatch(col))) * scale))
		total += w
		return fmt.Appendf(nil, `<w:gridCol w:w="%d"/>`, w)
	})
	return wordWidth.ReplaceAll(head, fmt.Appendf(nil, `<w:tblW w:w="%d" w:type="dxa"/>%s`, total, centre))
}

// finishWord sets the title in a Word file's properties: pandoc would print
// the one it gets over the cover. In the document it writes what pandoc leaves
// to the program: the place of a table (placeTable), that a row stays on one
// page, and that a picture has no space around it (LibreOffice gives it 3 mm).
// A file that is no ZIP stays as it is.
func finishWord(data []byte, title string) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return data, nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	core := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n" +
		`<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<dc:title>` + xmlText(title) + `</dc:title>` +
		`<dcterms:created xsi:type="dcterms:W3CDTF">` + now + `</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">` + now + `</dcterms:modified></cp:coreProperties>`
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		var part []byte
		switch f.Name {
		case "docProps/core.xml":
			part = []byte(core)
		case "word/document.xml":
			if part, err = fs.ReadFile(zr, f.Name); err != nil {
				return nil, err
			}
			part = wordTable.ReplaceAllFunc(part, placeTable)
			part = wordRow.ReplaceAllFunc(part, func(row []byte) []byte {
				if bytes.HasSuffix(row, []byte("<w:trPr>")) {
					return append(row[:len(row):len(row)], "<w:cantSplit/>"...)
				}
				return []byte("<w:tr><w:trPr><w:cantSplit/></w:trPr>")
			})
			part = bytes.ReplaceAll(part, wordPicture, []byte(`<wp:inline distT="0" distB="0" distL="0" distR="0">`))
		default:
			if err := zw.Copy(f); err != nil {
				return nil, err
			}
			continue
		}
		w, err := zw.Create(f.Name)
		if err == nil {
			_, err = w.Write(part)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
