package render

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/renderer/html"
)

// Ordinary Markdown gives the HTML of the library's own extensions.
func TestTablesAsTheLibrary(t *testing.T) {
	for _, src := range []string{
		"| a | b |\n|---|:-:|\n| 1 | 2 |\n| 3 |\n",
		"a | b\n:- | -:\n1 | 2 | 3\n\nno | table\n---\n\n```\n| a |\n|---|\n```\n",
		"text\n| a | b |\n|---|---|\n| `x\\|y` | <b> |\nlast",
		"> | a |\n> |---|\n> | 1 |\n\n- [x] done ~~no~~ www.example.com\n\n  | a |\n  |---|\n",
		"| a | b |\n|---|\n| 1 | 2 |\n",
		"||\n|-|\n\n|\n|\n",
		strings.Repeat("|h", 10) + "\n" + strings.Repeat("|-", 10) + "\n" + strings.Repeat("|x|y|z\n", 2000),
	} {
		for name, opts := range map[string][]goldmark.Option{"HTML": nil, "XHTML": {goldmark.WithRendererOptions(html.WithXHTML())}} {
			for ext, pair := range map[string][2]goldmark.Extender{"GFM": {extension.GFM, GFM}, "tables alone": {extension.Table, Tables}} {
				var want, got bytes.Buffer
				if err := goldmark.New(append(opts, goldmark.WithExtensions(pair[0]))...).Convert([]byte(src), &want); err != nil {
					t.Fatal(err)
				}
				if err := goldmark.New(append(opts, goldmark.WithExtensions(pair[1]))...).Convert([]byte(src), &got); err != nil {
					t.Fatal(err)
				}
				if got.String() != want.String() {
					t.Errorf("%s, %s, %.60q:\n got %.400s\nwant %.400s", ext, name, src, got.String(), want.String())
				}
			}
		}
	}
}

// The page, the exports and the rules see the same tables: no file of cmd/ or
// internal/ takes the library's own.
func TestTablesEverywhere(t *testing.T) {
	seen := 0
	for _, top := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(top, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch x, _ := sel.X.(*ast.Ident); {
				case x == nil:
				case x.Name == "goldmark" && sel.Sel.Name == "New":
					seen++
				case x.Name == "extension" && (sel.Sel.Name == "GFM" || sel.Sel.Name == "Table"):
					t.Errorf("%s: extension.%s; use render's", fset.Position(sel.Pos()), sel.Sel.Name)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 5 {
		t.Errorf("%d calls of goldmark.New found, want 5 or more", seen)
	}
}

// shortRows is a table of so many columns and rows, the head counted. Each row
// has one cell written, so the others are those that Markdown adds.
func shortRows(cols, rows int) string {
	return strings.Repeat("|", cols+1) + "\n" + strings.Repeat("-|", cols) + "\n" + strings.Repeat("x\n", rows-1)
}

// The tables of one text have 50,000 cells together. One that goes past them
// stays as it was typed, and the tables behind it are still tables.
func TestTableCells(t *testing.T) {
	small := "\n| a |\n|---|\n| last |\n"
	for _, c := range []struct {
		name, src string
		tables    int
	}{
		{"as many as there may be", shortRows(250, 200), 1},
		{"a row more", shortRows(250, 201), 0},
		{"three tables, two of them within it", strings.Repeat(shortRows(100, 200)+"\n", 3), 2},
		{"a small table behind one past it", shortRows(250, 201) + small, 1},
		{"a small table behind three", strings.Repeat(shortRows(100, 200)+"\n", 3) + small, 3},
		{"behind text and a line that is no line of dashes", "text\n--- -|\n" + shortRows(250, 201), 0},
		{"in a list", "- text\n\n  " + strings.ReplaceAll(shortRows(250, 201), "\n", "\n  "), 0},
	} {
		h := string(New(1).HTML(c.src))
		if n := strings.Count(h, "<table>"); n != c.tables {
			t.Errorf("%s: %d tables, want %d", c.name, n, c.tables)
		}
		if n := strings.Count(h, "<td>") + strings.Count(h, "<th>"); n > 50000 {
			t.Errorf("%s: %d cells", c.name, n)
		}
		if strings.HasSuffix(c.src, small) != strings.Contains(h, "<td>last</td>") {
			t.Errorf("%s: the last table", c.name)
		}
	}
	if h := string(New(1).HTML(shortRows(250, 201))); !strings.HasPrefix(h, "<p>|||") || strings.Count(h, "x\n") != 199 {
		t.Errorf("the table is not as typed: %.80q", h)
	}
}
