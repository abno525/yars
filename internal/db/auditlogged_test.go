package db

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/logs"
)

// AuditLogged writes the line; when it cannot, the service log names the
// action and who did it, and neither the target nor the detail.
func TestAuditLogged(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "yars.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	lg, out := logs.NewRecorder()
	d.AuditLogged(lg, "dora", "user.email", "bob", "bob@example.test")
	if l, err := d.AuditLog(5); err != nil || len(l) != 1 || l[0].Action != "user.email" || l[0].Target != "bob" || len(out.Records()) != 0 {
		t.Fatalf("audit %+v %v, log:\n%s", l, err, out.Text())
	}
	if _, err := d.Exec("CREATE TRIGGER boom BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	d.AuditLogged(lg, "dora", "user.email", "bob", "bob@example.test")
	recs := out.With("a change is not in the audit log")
	if len(recs) != 1 || recs[0].Str("action") != "user.email" || recs[0].Str("user") != "dora" || !strings.Contains(recs[0].Str("err"), "disk full") || strings.Contains(out.Text(), "bob") {
		t.Fatalf("log:\n%s", out.Text())
	}
}

// No code drops the error of Audit: a line that is lost has to be seen.
func TestAuditErrorsAreRead(t *testing.T) {
	for _, dir := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				st, ok := n.(*ast.ExprStmt)
				if !ok {
					return true
				}
				if c, ok := st.X.(*ast.CallExpr); ok {
					if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Audit" {
						t.Errorf("%s: the error of Audit is dropped; use AuditLogged", fset.Position(n.Pos()))
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
