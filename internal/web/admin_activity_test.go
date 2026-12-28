package web

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// Every kind of event the program writes is under a choice of the Action
// filter, and every choice has a kind that is written.
func TestActivityFilterHasEveryKind(t *testing.T) {
	e := setup(t)
	d := e.srv.Store.DB()
	if _, err := d.Exec("DELETE FROM audit"); err != nil {
		t.Fatal(err)
	}
	kinds := auditKinds(t)
	for kind := range kinds {
		if err := d.Audit("dora", kind, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	under := map[string]bool{}
	for _, g := range auditGroups {
		l, n, err := d.AuditQuery(db.AuditFilter{Action: g.Value, Limit: len(kinds)})
		if err != nil || n == 0 {
			t.Errorf("%s: %d kinds are written %v", g.Label, n, err)
		}
		for _, a := range l {
			under[a.Action] = true
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		if !under[kind] {
			t.Errorf("%s is under no choice of the filter (%s)", kind, kinds[kind])
		}
	}

	b := e.do(t, "dora", "GET", "/admin/activity?action=attachment", nil, nil).Body.String()
	wantAll(t, "the page", b, `<option value="attachment" selected>Attachments</option>`, `<option value="webhook">Webhooks</option>`,
		`<td class="mono clip">attachment.purge</td>`, ">1–1 of 1<")
}

// auditWriters are the functions that write a line of the audit log, each with
// the place of the action among its arguments.
var auditWriters = map[string]struct{ args, action int }{
	"Audit": {4, 1}, "AuditLogged": {5, 2}, "audit": {4, 1}, "AuditLoginFail": {2, 0},
	"failedRow": {3, 0}, "setSettings": {0, 1}, "cliLine": {3, 0}, // setSettings: any number of rows
}

// auditKinds are the actions the program writes into the audit log, with the
// place of each. One that is put together ("mcp." and the tool) stands there
// with an x for the part that is not known. A place that cannot be read fails
// the test: a kind must not be missed.
func auditKinds(t *testing.T) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	var files []*ast.File
	for _, dir := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, p, nil, 0)
			files = append(files, f)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	consts := map[string]ast.Expr{} // by package and name
	for _, f := range files {
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				if s := s.(*ast.ValueSpec); len(s.Names) == len(s.Values) {
					for i, n := range s.Names {
						consts[f.Name.Name+"."+n.Name] = s.Values[i]
					}
				}
			}
		}
	}

	kinds := map[string]string{}
	for _, f := range files {
		pkg := f.Name.Name
		for _, decl := range f.Decls {
			fn, _ := decl.(*ast.FuncDecl)
			// read adds what the expression x can be
			var read func(x ast.Expr) bool
			read = func(x ast.Expr) bool {
				switch x := x.(type) {
				case *ast.BasicLit:
					s, err := strconv.Unquote(x.Value)
					if err != nil || s == "" {
						return false
					}
					kinds[s] = fset.Position(x.Pos()).String()
					return true
				case *ast.BinaryExpr: // "chat." + what
					lit, ok := x.X.(*ast.BasicLit)
					if !ok {
						return false
					}
					s, err := strconv.Unquote(lit.Value)
					if err != nil || !strings.HasSuffix(s, ".") {
						return false
					}
					kinds[s+"x"] = fset.Position(x.Pos()).String()
					return true
				case *ast.SelectorExpr:
					if x.Sel.Name == "Action" || x.Sel.Name == "action" {
						return true // of a line, which is read where it is made
					}
					of, ok := x.X.(*ast.Ident)
					return ok && consts[of.Name+"."+x.Sel.Name] != nil && read(consts[of.Name+"."+x.Sel.Name])
				case *ast.Ident:
					if fn != nil {
						if _, writes := auditWriters[fn.Name.Name]; writes && isParam(fn, x.Name) {
							return true // read where it is called
						}
						if vals := assigned(fn, x.Name); len(vals) > 0 {
							for _, v := range vals {
								if !read(v) {
									return false
								}
							}
							return true
						}
					}
					c := consts[pkg+"."+x.Name]
					return c != nil && read(c)
				}
				return false
			}
			must := func(x ast.Expr, at ast.Node) {
				if x == nil || !read(x) {
					t.Errorf("%s: the action of this line cannot be read", fset.Position(at.Pos()))
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					name := ""
					switch f := n.Fun.(type) {
					case *ast.Ident:
						name = f.Name
					case *ast.SelectorExpr:
						name = f.Sel.Name
					}
					// the MCP server has an audit of its own, with other arguments
					if w, ok := auditWriters[name]; ok && len(n.Args) > w.action && (w.args == 0 || w.args == len(n.Args)) {
						must(n.Args[w.action], n)
					}
				case *ast.CompositeLit:
					if key := lineKey(pkg, n.Type); key != "" {
						must(litValue(n, key), n)
					}
				case *ast.BasicLit:
					if strings.Contains(n.Value, "INTO audit(") && (fn == nil || auditWriters[fn.Name.Name].args == 0) {
						t.Errorf("%s: a line is written past Audit", fset.Position(n.Pos()))
					}
				}
				return true
			})
		}
	}
	return kinds
}

// lineKey is the name of the action's field in a literal of this type: a line
// for the audit log, or a list of a team, whose changes are one kind. "" is
// any other type.
func lineKey(pkg string, typ ast.Expr) string {
	if x, ok := typ.(*ast.IndexExpr); ok { // TeamList[db.Contact]
		typ = x.X
	}
	switch x := typ.(type) {
	case *ast.Ident:
		switch pkg + "." + x.Name {
		case "db.Line":
			return "Action"
		case "store.TeamList":
			return "action"
		}
	case *ast.SelectorExpr:
		if of, ok := x.X.(*ast.Ident); ok && of.Name == "db" && x.Sel.Name == "Line" {
			return "Action"
		}
	}
	return ""
}

// litValue is the value a literal has under key, nil without one.
func litValue(l *ast.CompositeLit, key string) ast.Expr {
	for _, el := range l.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == key {
				return kv.Value
			}
		}
	}
	return nil
}

func isParam(fn *ast.FuncDecl, name string) bool {
	return slices.ContainsFunc(fn.Type.Params.List, func(f *ast.Field) bool {
		return slices.ContainsFunc(f.Names, func(n *ast.Ident) bool { return n.Name == name })
	})
}

// assigned are the values fn gives the variable name.
func assigned(fn *ast.FuncDecl, name string) (vals []ast.Expr) {
	ast.Inspect(fn, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok {
			for i, l := range a.Lhs {
				if id, ok := l.(*ast.Ident); ok && id.Name == name {
					vals = append(vals, a.Rhs[min(i, len(a.Rhs)-1)]) // one call can give several
				}
			}
		}
		return true
	})
	return vals
}
