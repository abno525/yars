package render

import (
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

// Plain reports whether s, one line, is only text in Markdown wherever it is
// put: no link, no markup, no list, and no "|", which ends a column of a table.
// With address, s may begin with a web address that becomes a link by itself.
func Plain(s string, address bool) bool {
	doc := checkMD.Parser().Parse(text.NewReader([]byte(s)))
	p, ok := doc.FirstChild().(*ast.Paragraph)
	if !ok || p.NextSibling() != nil || strings.Contains(s, "|") {
		return false
	}
	for c := p.FirstChild(); c != nil; c = c.NextSibling() {
		switch c.(type) {
		case *ast.Text:
		case *ast.AutoLink:
			if !address || c != p.FirstChild() {
				return false
			}
		default:
			return false
		}
	}
	return true
}
