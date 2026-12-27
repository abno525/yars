package render

import (
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// MaxCells is how many cells the tables of one text have together. The heads
// count, and so do the empty cells that Markdown adds to a row with fewer than
// the head. A longer list belongs in an attached file.
const MaxCells = 50_000

// Tables are the tables of GitHub-flavoured Markdown, up to MaxCells: a table
// that goes past them stays as it was typed. Everything that reads the text of
// a finding uses them, so the page, the exports and the rules see the same
// tables.
var Tables goldmark.Extender = tables{}

// GFM is GitHub-flavoured Markdown (extension.GFM) with Tables.
var GFM goldmark.Extender = gfm{}

type gfm struct{}

func (gfm) Extend(m goldmark.Markdown) {
	for _, e := range []goldmark.Extender{extension.Linkify, Tables, extension.Strikethrough, extension.TaskList} {
		e.Extend(m)
	}
}

type tables struct{}

// Extend is that of extension.Table, but for the count.
func (tables) Extend(m goldmark.Markdown) {
	m.Parser().AddOptions(
		parser.WithParagraphTransformers(util.Prioritized(countedTables{extension.NewTableParagraphTransformer()}, 200)),
		parser.WithASTTransformers(util.Prioritized(extension.NewTableASTTransformer(), 0)))
	m.Renderer().AddOptions(renderer.WithNodeRenderers(util.Prioritized(extension.NewTableHTMLRenderer(), 500)))
}

// cellsKey holds the cells of the tables made so far, in the context of the
// text that is parsed.
var cellsKey = parser.NewContextKey()

// countedTables makes a paragraph a table, as next does, while there are cells
// left.
type countedTables struct{ next parser.ParagraphTransformer }

func (t countedTables) Transform(p *ast.Paragraph, r text.Reader, pc parser.Context) {
	used, _ := pc.Get(cellsKey).(int)
	lines := p.Lines().Len()
	cells := tableCells(p.Lines(), r.Source())
	if used+cells > MaxCells {
		return
	}
	t.next.Transform(p, r, pc)
	if p.Lines().Len() < lines { // the table took its lines out of p
		pc.Set(cellsKey, used+cells)
	}
}

// tableCells is how many cells a table made of the lines has: the columns of
// the line of dashes, for the line above it and for each below. Which line it
// is, only the library knows, so the one with the most cells counts.
func tableCells(lines *text.Segments, source []byte) int {
	most := 0
	for i := 1; i < lines.Len(); i++ {
		seg := lines.At(i)
		most = max(most, dashColumns(seg.Value(source))*(lines.Len()-i))
	}
	return most
}

// dashColumns is how many columns a line of dashes gives a table, 0 when the
// line has anything else in it.
func dashColumns(line []byte) int {
	line = line[util.TrimLeftSpaceLength(line):]
	line = line[:len(line)-util.TrimRightSpaceLength(line)]
	bars := 0
	for _, c := range line {
		if c == '|' {
			bars++
		} else if c != '-' && c != ':' && !util.IsSpace(c) {
			return 0
		}
	}
	if bars > 0 && line[0] == '|' {
		bars--
	}
	if bars > 0 && line[len(line)-1] == '|' {
		bars--
	}
	return bars + 1
}
