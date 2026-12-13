package index

import (
	"regexp"
	"strings"
)

// The Markdown structure Plain drops: quote markers, headings and code
// fences at the start of a line, and paired emphasis and code marks. Any other
// character is the text's own ("<script>", "C#", "#12", "2*3", "a__b") and
// stays; html/template escapes it.
var (
	exFence  = regexp.MustCompile("^\\s*(```|~~~)\\S*\\s*$")
	exQuote  = regexp.MustCompile(`^\s*(>\s?)+`)
	exHead   = regexp.MustCompile(`^\s*#{1,6}\s+`)
	exStrong = regexp.MustCompile(`(^|[^\w*])\*\*([^*\s](?:[^*]*[^*\s])?)\*\*($|[^\w*])`)
	exUnder  = regexp.MustCompile(`(^|[^\w_])__([^_\s](?:[^_]*[^_\s])?)__($|[^\w_])`)
	exEm     = regexp.MustCompile(`(^|[^\w*])\*([^*\s](?:[^*]*[^*\s])?)\*($|[^\w*])`)
	exCode   = regexp.MustCompile("`([^`]+)`")
)

// Plain turns Markdown into plain text on one line: quote markers, heading
// marks and paired emphasis and code marks are dropped, whitespace
// collapsed. It cuts nothing.
func Plain(md string) string {
	lines := strings.Split(md, "\n")
	for i, l := range lines {
		l = exQuote.ReplaceAllString(l, "")
		l = exFence.ReplaceAllString(l, "")
		l = exHead.ReplaceAllString(l, "")
		if strings.ContainsAny(l, "*_`") { // else no mark below can match
			l = exCode.ReplaceAllString(l, "$1")
			// a match takes the character after it, so neighbours ("**a**
			// **b**") need another pass
			for range 4 {
				before := l
				l = exStrong.ReplaceAllString(l, "$1$2$3")
				l = exUnder.ReplaceAllString(l, "$1$2$3")
				l = exEm.ReplaceAllString(l, "$1$2$3")
				if l == before {
					break
				}
			}
		}
		lines[i] = l
	}
	return flat(strings.Join(lines, "\n"))
}
