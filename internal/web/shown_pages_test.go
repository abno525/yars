package web

import (
	"net/url"
	"strings"
	"testing"
)

// A signed-off finding shows as signed off on every page that tags its
// state, not only on the findings list: export, merge, duplicates. (The New
// retest page lists complete and reported findings only.)
func TestSignedOffShownOnOtherPages(t *testing.T) {
	e := setup(t)
	e.toVerification(t)
	e.do(t, "bob", "POST", fpath+"/action/clear", url.Values{}, nil)
	f2, err := e.srv.Store.CreateFinding("acme", "SQL injection in search", e.authorOf(wAlice))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ path, id string }{
		"export": {"/e/acme/export", ` id="state-` + fdir + `"`},
		"merge":  {findingURL("acme", f2.Dir) + "/merge", ""},
		"dups":   {findingURL("acme", f2.Dir), ""},
	} {
		b := e.do(t, "dora", "GET", c.path, nil, nil).Body.String()
		if !strings.Contains(b, `<span class="tag status-signed-off"`+c.id+`>signed off</span>`) || strings.Contains(b, `<span class="tag status-verification"`+c.id+`>verification</span>`) {
			t.Errorf("%s page does not show signed off:\n%s", name, b)
		}
	}
}
