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
	// a picture alone on its line goes with the line and the empty one after it
	pictureLineRe = regexp.MustCompile(`(?m)^[ \t]*!` + inlineText + inlineFile + `[ \t]*\n\n?`)
	pictureRe     = regexp.MustCompile(`[ \t]?!` + inlineText + inlineFile)
	fileLinkRe    = regexp.MustCompile(inlineText + inlineFile)
	fileNameRe    = regexp.MustCompile(`\]` + inlineFile)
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
		b := pictureLineRe.ReplaceAllString(s.Body, "")
		b = pictureRe.ReplaceAllString(b, "")
		f.Sections[i].Body = fileLinkRe.ReplaceAllString(b, "$1")
	}
}
