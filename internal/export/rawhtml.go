package export

import (
	"bytes"
	"regexp"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/util"
)

// htmlComment is a comment, the short forms <!--> and <!---> too.
var htmlComment = regexp.MustCompile(`(?s)<!--(?:-?>|.*?-->)`)

// rawText writes raw HTML as the text it is, as the finding's page does: a
// placeholder like <tenant> belongs to the sentence. Nothing of it reaches a
// report as HTML. A comment is left out, and only the comment: the text behind
// it is often in the same block. One without its end is no comment.
type rawText struct{}

func (rawText) RegisterFuncs(reg renderer.NodeRendererFuncRegisterer) {
	reg.Register(ast.KindHTMLBlock, rawBlock)
	reg.Register(ast.KindRawHTML, rawInline)
}

func rawBlock(w util.BufWriter, source []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	if !entering {
		return ast.WalkContinue, nil
	}
	n := node.(*ast.HTMLBlock)
	raw := n.Lines().Value(source)
	if n.HasClosure() {
		raw = append(raw, n.ClosureLine.Value(source)...)
	}
	if raw = bytes.TrimSpace(htmlComment.ReplaceAll(raw, nil)); len(raw) > 0 {
		w.WriteString("<p>")
		// the storage format of Confluence is XML: no <br> without its end
		w.Write(bytes.ReplaceAll(util.EscapeHTML(raw), []byte("\n"), []byte("<br />\n")))
		w.WriteString("</p>\n")
	}
	return ast.WalkContinue, nil
}

func rawInline(w util.BufWriter, source []byte, node ast.Node, entering bool) (ast.WalkStatus, error) {
	if entering {
		if raw := node.(*ast.RawHTML).Segments.Value(source); !bytes.HasPrefix(raw, []byte("<!--")) {
			w.Write(util.EscapeHTML(raw))
		}
	}
	return ast.WalkSkipChildren, nil
}
