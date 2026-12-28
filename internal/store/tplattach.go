package store

import (
	"regexp"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/finding"
)

// An attachment in the text of a section, as the editor writes it: a picture,
// ![name](attachments/file), or a link, [text](attachments/file). The text can
// have brackets in it, one level deep. The address can stand in <> and have a
// title behind it.
const (
	inlineText = `\[((?:[^\[\]\\]|\\.|\[(?:[^\[\]\\]|\\.)*\])*)\]`
	inlineFile = `\([ \t]*<?attachments/((?:\\?[A-Za-z0-9._-])+)>?(?:[ \t]+"[^"\n]*")?[ \t]*\)`
)

var (
	pictureRe  = regexp.MustCompile(`[ \t]?!` + inlineText + inlineFile)
	fileLinkRe = regexp.MustCompile(inlineText + inlineFile)
	fileNameRe = regexp.MustCompile(`\]` + inlineFile)
	// a line without a text: an empty one, or the mark of a list item alone
	noTextRe = regexp.MustCompile(`^\s*(?:[-*+]|[0-9]+[.)])?\s*$`)
)

// LinkedAttachments are the names of the attachments that the sections of f
// show or link to, each once, in the order of the text.
func LinkedAttachments(f *finding.Finding) []string {
	var names []string
	for _, s := range f.Sections {
		for _, m := range fileNameRe.FindAllStringSubmatch(s.Body, -1) {
			if n := strings.ReplaceAll(m[1], `\`, ""); !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	return names
}

// UnlinkAttachments takes what LinkedAttachments finds out of the sections of
// f: a picture goes, a link leaves its text. It is for a copy that has none of
// the files, such as a template.
func UnlinkAttachments(f *finding.Finding) {
	for i, s := range f.Sections {
		f.Sections[i].Body = unlinked(dropPictureLines(s.Body))
	}
}

// unlinked is text without its pictures, and with the text of its links.
func unlinked(text string) string {
	return fileLinkRe.ReplaceAllString(pictureRe.ReplaceAllString(text, ""), "$1")
}

// dropPictureLines takes the lines out of text that hold only pictures, a list
// item of them with its mark. The text around them stays what it was:
//   - the empty line behind them goes only when one stands before them, else
//     two paragraphs would become one;
//   - an item with a text below its picture keeps its mark, now before the
//     text. A mark alone under a paragraph would make a heading of it.
func dropPictureLines(text string) string {
	blank := func(line string) bool { return strings.TrimSpace(line) == "" }
	indent := func(line string) int { return len(line) - len(strings.TrimLeft(line, " \t")) }
	lines := strings.Split(text, "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		rest := unlinked(lines[i])
		if rest == lines[i] || !noTextRe.MatchString(rest) {
			out = append(out, lines[i])
			continue
		}
		next := i + 1 // the next line that is not empty
		for next < len(lines) && blank(lines[next]) {
			next++
		}
		switch {
		case !blank(rest) && next < len(lines) && indent(lines[next]) > indent(rest):
			lines[next] = strings.TrimRight(rest, " \t") + " " + strings.TrimLeft(lines[next], " \t")
			i = next - 1
		case next > i+1 && (len(out) == 0 || blank(out[len(out)-1])):
			i++
		}
	}
	return strings.Join(out, "\n")
}
