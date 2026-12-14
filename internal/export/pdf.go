package export

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
)

// The PDF theme (the Report-PDF design): a LaTeX template for xelatex and a
// Lua filter that turns the report's marked HTML (cover, finding heads,
// severity tags) into the template's commands. themeCommon is what the filter
// shares with Word's (word.go); it stands before each.
var (
	//go:embed pdf/report.latex
	themeTemplate []byte
	//go:embed pdf/report.lua
	themeFilter []byte
	//go:embed theme.lua
	themeCommon []byte
)

// writeTheme puts the theme files into dir for one pandoc run.
func writeTheme(dir string) (tpl, lua string, err error) {
	tpl, lua = filepath.Join(dir, "report.latex"), filepath.Join(dir, "report.lua")
	if err = os.WriteFile(tpl, themeTemplate, 0o600); err == nil {
		err = os.WriteFile(lua, slices.Concat(themeCommon, themeFilter), 0o600)
	}
	return tpl, lua, err
}

// brandArgs are the pandoc arguments that give the theme a brand. A variable
// goes into the LaTeX as it is, so only colours and a fixed file name are
// variables; the classification is a person's text and goes as metadata,
// which pandoc escapes. The logo is written into dir, where pandoc and
// xelatex run.
func brandArgs(dir string, b Brand) ([]string, error) {
	var args []string
	if c := b.class(); c != "" {
		args = append(args, "--metadata", "classification="+c)
	}
	if b.ID == "" { // the theme's own colours
		return args, nil
	}
	p := b.Palette()
	for _, v := range []string{"brandcover=" + p.Cover, "brandaccent=" + p.Accent, "brandtext=" + p.Text, "brandfaint=" + p.Faint,
		"brandrule=" + p.Rule, "brandmark=" + p.Mark, "brandink=" + p.Ink} {
		args = append(args, "--variable", v)
	}
	if b.Logo != nil {
		if err := os.WriteFile(filepath.Join(dir, "logo.png"), noDensity(b.Logo), 0o600); err != nil {
			return nil, err
		}
		args = append(args, "--variable", "logo=logo.png")
	}
	return args, nil
}

// noDensity is the PNG b without its pHYs chunks, the pixels to a metre it was
// saved with: xelatex works out the picture's own size first, and stops at an
// odd value, whatever size the cover gives it.
func noDensity(b []byte) []byte {
	const signature, around = 8, 12 // around a chunk's data: its length, its type and its checksum
	if len(b) < signature {
		return b
	}
	out, rest := bytes.Clone(b[:signature]), b[signature:]
	for len(rest) >= around {
		n := around + int64(binary.BigEndian.Uint32(rest))
		if n > int64(len(rest)) { // no chunk: bytes after the last
			break
		}
		if string(rest[4:8]) != "pHYs" {
			out = append(out, rest[:n]...)
		}
		rest = rest[n:]
	}
	return append(out, rest...)
}

// pdfSlot waits for one of the PDF workers; release gives it back.
func (r *Runner) pdfSlot(ctx context.Context) (release func(), err error) {
	r.pdfOnce.Do(func() { r.pdfSlots = make(chan struct{}, pdfWorkers) })
	select {
	case r.pdfSlots <- struct{}{}:
		return func() { <-r.pdfSlots }, nil
	case <-ctx.Done():
		return nil, notStarted(ctx, "PDF")
	}
}
