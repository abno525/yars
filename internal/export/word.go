package export

import (
	"archive/zip"
	"bytes"
	"embed"
	"fmt"
	"html"
	"image"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
		class = append(class, in.Issue.head())
	}
	if c := in.Brand.class(); c != "" {
		class = append(class, c)
	}
	if c := in.Engagement.Client; c != "" {
		foot = append(foot, c)
	}
	foot = append(foot, in.Engagement.Name)
	p, label := wordPalette(in.Brand)
	fill := strings.NewReplacer(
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

// wordArgs writes the theme's files into dir and returns the pandoc arguments
// that use them. The classification is a person's text; like the colours it
// goes as metadata, which the filter reads and takes out.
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
	for _, v := range []string{"class=" + in.Brand.class(), "cover=" + p.Cover, "rule=" + p.Rule, "mark=" + p.Mark, "ink=" + p.Ink} {
		args = append(args, "--metadata", "yars-"+v)
	}
	return args, nil
}

// wordOwn reports an argument of a destination for what the Word theme does
// itself: the contents, the chapters' numbers and the levels of the headings.
func wordOwn(arg string) bool {
	return arg == "--toc" || arg == "--table-of-contents" || arg == "-N" || arg == "--number-sections" || strings.HasPrefix(arg, "--shift-heading-level-by=")
}

// The room a picture has in the Word report, in millimetres: the width of the
// text, and a height that leaves a section's name above it on the page.
const wordWide, wordHigh = 162, 215

// wordHeight is the height attribute of a picture that would be higher than
// the page ("" for the others): pandoc makes a picture as wide as the text at
// most, and Word cuts off what is below the page. Without a size of its own a
// picture has 72 pixels to the inch.
func wordHeight(data []byte) string {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Height*wordWide <= cfg.Width*wordHigh || float64(cfg.Height)*25.4/72 <= wordHigh {
		return ""
	}
	return fmt.Sprintf(` height="%dmm"`, wordHigh)
}

// logoSize is the size of a logo on the cover as HTML attributes: as large as
// 60 by 14 mm hold, as in the PDF.
func logoSize(logo []byte) string {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(logo))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 {
		return `height="14.0mm"`
	}
	w, h := float64(cfg.Width), float64(cfg.Height)
	scale := min(60/w, 14/h)
	return fmt.Sprintf(`width="%.1fmm" height="%.1fmm"`, w*scale, h*scale)
}

// The start of a table of the report (the style Table), of a row and of a
// picture as pandoc writes them.
var (
	wordTable   = regexp.MustCompile(`<w:tblStyle w:val="Table" ?/>\s*<w:tblW [^>]*/>`)
	wordRow     = regexp.MustCompile(`<w:tr>(\s*<w:trPr>)?`)
	wordPicture = []byte("<wp:inline>")
)

// finishWord sets the title in a Word file's properties: pandoc would print
// the one it gets over the cover. In the document it writes what pandoc leaves
// to the program: a table is centred (Word has it from the style, LibreOffice
// does not), a row stays on one page, and a picture has no space around it
// (LibreOffice gives it 3 mm). A file that is no ZIP stays as it is.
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
			part = wordTable.ReplaceAll(part, []byte(`$0<w:jc w:val="center"/>`))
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
