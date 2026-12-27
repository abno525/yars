package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Restore takes the sections of the finding and those of the version it
// restores from, one that the finding no longer has too, and no other name.
func TestRestoreKnowsItsSections(t *testing.T) {
	e := setup(t)
	websiteEdit(t, e, "From the website.")
	const extra = "\n## Notes of the lab\n\nThe third host.\n"
	addEdits(t, e,
		func(f string) string { return strings.TrimRight(f, "\n") + "\n" + extra },
		func(f string) string { return strings.Replace(f, extra, "", 1) })
	ref, err := e.srv.Store.Finding("acme", fdir)
	if err != nil {
		t.Fatal(err)
	}
	vs, err := e.srv.versions(ref)
	if err != nil || len(vs) < 3 {
		t.Fatalf("%d versions, %v", len(vs), err)
	}
	has := func(section string) bool {
		t.Helper()
		ref, err := e.srv.Store.Finding("acme", fdir)
		if err != nil {
			t.Fatal(err)
		}
		_, ok := ref.F.Section(section)
		return ok
	}
	if has("Notes of the lab") {
		t.Fatal("the section is still there")
	}
	for _, c := range []struct {
		section string
		code    int
	}{{"No such section", http.StatusNotFound}, {"Notes of the lab", http.StatusSeeOther}, {"Impact", http.StatusSeeOther}} {
		// vs[1] is the version with the notes
		rec := e.do(t, "alice", "POST", fshort+"/history/restore", url.Values{"ev": {vs[1].Hash}, "section": {c.section}}, nil)
		if rec.Code != c.code || has(c.section) != (c.code == http.StatusSeeOther) {
			t.Errorf("%s: %d, the finding has it: %v", c.section, rec.Code, has(c.section))
		}
	}
}
