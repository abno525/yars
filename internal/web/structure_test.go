package web

import (
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/testgit"
	"github.com/abno525/yars/internal/workflow"
)

// structForm is the structure form as the page fills it from cfg.
func (e *env) structForm() url.Values {
	c := e.srv.conf()
	v := url.Values{"section": c.Sections, "detail": c.DetailsRows, "severity": c.Severities, "report": c.ReportSections, "version": {c.CVSS.Version}}
	for _, k := range []string{"section", "detail", "severity", "report"} {
		v["was_"+k] = slices.Clone(v[k]) // each row's original name
	}
	for i, x := range c.ReportSections {
		if c.Appendix(x) {
			v.Add("appendix", strconv.Itoa(i))
		}
	}
	for k, x := range c.CVSS.Standard {
		v.Set("std_"+k, x)
	}
	raw, _ := os.ReadFile(filepath.Join(e.dir, ".yars", "config.yaml"))
	v.Set("base", store.BodyHash(string(raw)))
	return v
}

// The page shows config.yaml as it is on disk (a push included) and a
// save from a page older than the file is a conflict, not an overwrite.
func TestStructureSaveConflict(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	b := e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String()
	if !strings.Contains(b, `name="base" value="`+v.Get("base")+`"`) {
		t.Fatalf("no base:\n%s", b)
	}
	// someone pushes a config.yaml
	os.MkdirAll(filepath.Join(e.dir, ".yars"), 0o755)
	pushed := "sections: [Summary, Fix]\n"
	os.WriteFile(filepath.Join(e.dir, ".yars", "config.yaml"), []byte(pushed), 0o644)
	if b := e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String(); !strings.Contains(b, `name="section" value="Summary"`) || !strings.Contains(b, `name="base" value="`+store.BodyHash(pushed)+`"`) {
		t.Fatalf("page not from disk:\n%s", b)
	}
	// a move keeps the page's base; the save from the old page is refused
	v.Set("op", "up:section:1")
	if b := e.do(t, "dora", "POST", "/admin/structure", v, nil).Body.String(); !strings.Contains(b, `name="base" value="`+v.Get("base")+`"`) {
		t.Fatalf("op changed the base:\n%s", b)
	}
	v.Set("op", "save")
	rec := e.do(t, "dora", "POST", "/admin/structure", v, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "The structure changed since you read it") {
		t.Fatalf("stale save %d:\n%s", rec.Code, rec.Body.String())
	}
	if got, _ := os.ReadFile(filepath.Join(e.dir, ".yars", "config.yaml")); string(got) != pushed {
		t.Fatalf("overwritten:\n%s", got)
	}
	// the conflict page carries the file's base: saving again is deliberate
	if !strings.Contains(rec.Body.String(), `name="base" value="`+store.BodyHash(pushed)+`"`) {
		t.Fatalf("conflict base:\n%s", rec.Body.String())
	}
}

func TestStructurePage(t *testing.T) {
	e := setup(t)
	if rec := e.do(t, "alice", "GET", "/admin/structure", nil, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin %d", rec.Code)
	}
	b := e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String()
	for _, want := range []string{`class="atab on" href="/admin/structure"`, `name="section" value="Description"`, `name="detail" value="Location"`, `name="severity" value="critical"`, `name="report" value="Scope"`, `name="std_AV" value="N" checked`, "<th", `class="btn save w128"`} {
		if !strings.Contains(b, want) {
			t.Fatalf("missing %q:\n%s", want, b)
		}
	}
	noInline(t, "structure", b)
	// rating severities can't be renamed or removed
	if !strings.Contains(b, `name="severity" value="critical" readonly`) {
		t.Fatalf("critical editable:\n%s", b)
	}
}

func TestStructureEditOps(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	v.Set("op", "up:section:1") // Impact above Description
	rec := e.do(t, "dora", "POST", "/admin/structure", v, nil)
	b := rec.Body.String()
	if rec.Code != 200 || strings.Index(b, `value="Impact"`) > strings.Index(b, `value="Description"`) || !strings.Contains(b, "1 change") {
		t.Fatalf("up %d:\n%s", rec.Code, b)
	}
	v = e.structForm()
	v.Set("op", "add:detail")
	v.Set("new_detail", "Affected users")
	if b := e.do(t, "dora", "POST", "/admin/structure", v, nil).Body.String(); !strings.Contains(b, `name="detail" value="Affected users"`) {
		t.Fatalf("add:\n%s", b)
	}
	v = e.structForm()
	v.Set("op", "del:section:4")
	if b := e.do(t, "dora", "POST", "/admin/structure", v, nil).Body.String(); strings.Contains(b, `name="section" value="References"`) {
		t.Fatalf("del:\n%s", b)
	}
	// nothing was written by the edits
	if _, err := os.Stat(filepath.Join(e.dir, ".yars", "config.yaml")); !os.IsNotExist(err) {
		t.Fatal("config written before Save")
	}
}

func TestStructureSave(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	v["section"] = []string{"Description", "Impact", "Steps to reproduce", "Remediation"}
	v["severity"] = append(v["severity"], "note")
	v.Set("std_PR", "L")
	v.Set("std_UI", "-")
	v.Set("op", "save")
	rec := e.do(t, "dora", "POST", "/admin/structure", v, nil)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/admin/structure?saved=") {
		t.Fatalf("save %d %q:\n%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if got := e.mainCommit(t); got != "dora|config: report structure" {
		t.Fatalf("commit %q", got)
	}
	c := e.srv.conf()
	if !slices.Contains(c.Sections, "Steps to reproduce") || !slices.Contains(c.Severities, "note") || c.CVSS.Standard["PR"] != "L" {
		t.Fatalf("not applied: %+v", c)
	}
	if _, ok := c.CVSS.Standard["UI"]; ok {
		t.Fatalf("UI still has a standard: %v", c.CVSS.Standard)
	}
	if !slices.Equal(e.srv.Store.Config().Sections, c.Sections) {
		t.Fatal("store config not applied")
	}
	// the saved state shows the commit
	b := e.do(t, "dora", "GET", rec.Header().Get("Location"), nil, nil).Body.String()
	if !strings.Contains(b, "Saved") || !strings.Contains(b, ".yars/config.yaml") {
		t.Fatalf("saved state:\n%s", b)
	}
	// new findings get the new sections
	e.srv.Store.CreateFinding("acme", "XSS", e.authorOf(wAlice))
	if b := e.do(t, "alice", "GET", "/e/acme/f/002", nil, nil).Body.String(); !strings.Contains(b, "<h2>Steps to reproduce</h2>") {
		t.Fatal("new section not on new finding")
	}
}

// A section added on the page is empty in a finding and in a report made
// before: Save on it as its editor opened writes nothing, so a sign-off stays.
func TestStructureAddedSectionSavedEmpty(t *testing.T) {
	e := setup(t)
	e.toVerification(t)
	if err := e.srv.Store.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	v := e.structForm()
	v["section"] = append(v["section"], "Proof")
	v["report"] = append(v["report"], "Tools")
	e.structSave(t, v)
	head := e.engHead(t)
	for _, p := range []string{fshort + "/s/Proof", "/e/acme/report/s/Tools"} {
		ed := e.do(t, "alice", "GET", p+"/edit", nil, hxReq)
		if rec := e.do(t, "alice", "POST", p, editorForm(ed.Body.String()), hxReq); ed.Code != http.StatusOK || rec.Code != http.StatusOK {
			t.Fatalf("%s: opened %d, saved %d\n%s", p, ed.Code, rec.Code, rec.Body.String())
		}
		if e.engHead(t) != head {
			t.Fatalf("%s made the commit %q", p, e.lastCommit(t))
		}
	}
	if ref, err := e.srv.Store.Finding("acme", fdir); err != nil || !slices.Equal(ref.F.Meta.ClearedBy, []string{"bob"}) {
		t.Errorf("signed off by %q, %v", ref.F.Meta.ClearedBy, err)
	}
}

// Save with nothing changed is no commit and no error (before: git's
// "nothing to commit" in the error slot), also pressed again.
func TestStructureSaveUnchanged(t *testing.T) {
	e := setup(t)
	save := func() {
		t.Helper()
		v := e.structForm()
		v.Set("op", "save")
		if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("save %d:\n%s", rec.Code, between(rec.Body.String(), `class="pstate error"`, "</span>"))
		}
	}
	save() // writes config.yaml
	head, _ := gitrepo.ReadHead(e.dir)
	for range 2 {
		save()
		if now, _ := gitrepo.ReadHead(e.dir); now != head {
			t.Fatal("a save with nothing changed made a commit")
		}
	}
}

// replaced is list with old swapped for new, in place.
func replaced(list []string, old, new string) []string {
	out := slices.Clone(list)
	if i := slices.Index(out, old); i >= 0 {
		out[i] = new
	}
	return out
}

// Q10: a section renamed in Admin › Structure is renamed inside every
// finding, which keeps showing its text.
func TestStructureRenameRewritesFindings(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "Data loss.", "", wAlice); err != nil {
		t.Fatal(err)
	}
	v := e.structForm()
	v["section"] = replaced(v["section"], "Impact", "Business impact")
	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
	}
	b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	if !strings.Contains(b, "<h2>Business impact</h2>") || strings.Contains(b, "<h2>Impact</h2>") || !strings.Contains(b, "Data loss.") {
		t.Fatalf("finding after the rename:\n%s", between(b, "<main>", "</main>"))
	}
}

// Q10: a rename that would stop at a finding (text under both names, as a
// push can write) is refused before the save: nothing is saved or renamed,
// so no finding is left under a name the page no longer shows.
func TestStructureRenameConflictRefused(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	if err := st.UpdateSection("acme", fdir, "Impact", "Data loss.", "", wAlice); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", fdir, "Business impact", "Fines.", "", wAlice); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "finding.md"))
	v := e.structForm()
	v["section"] = replaced(v["section"], "Impact", "Business impact")
	v.Set("op", "save")
	rec := e.do(t, "dora", "POST", "/admin/structure", v, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "F-001") || !strings.Contains(rec.Body.String(), "text under both Impact and Business impact") {
		t.Fatalf("rename conflict %d:\n%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(e.dir, ".yars", "config.yaml")); !os.IsNotExist(err) {
		t.Fatal("config.yaml written")
	}
	if after, _ := os.ReadFile(filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "finding.md")); string(after) != string(before) {
		t.Fatalf("finding changed:\n%s", after)
	}
}

// Q10: a name findings still use cannot be removed: the page says which,
// as a push does, and nothing is saved.
func TestStructureRemoveInUseRefused(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "Data loss.", "", wAlice); err != nil {
		t.Fatal(err)
	}
	v := e.structForm()
	v["section"] = slices.DeleteFunc(slices.Clone(v["section"]), func(x string) bool { return x == "Impact" })
	v.Set("op", "save")
	rec := e.do(t, "dora", "POST", "/admin/structure", v, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Impact") || !strings.Contains(rec.Body.String(), "is still used by: acme/F-001") {
		t.Fatalf("remove in use %d:\n%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(e.dir, ".yars", "config.yaml")); !os.IsNotExist(err) {
		t.Fatal("config.yaml written")
	}
}

// engHead is the last commit of the acme engagement repository.
func (e *env) engHead(t *testing.T) string {
	t.Helper()
	return testgit.Run(t, filepath.Join(e.dir, "engagements", "acme"), "rev-parse", "HEAD")
}

// swapRow is the form with the row named old removed and a new row named
// name, whose original is was ("" = an added row), at the end.
func swapRow(v url.Values, field, old, name, was string) {
	i := slices.Index(v[field], old)
	v[field] = append(slices.Delete(slices.Clone(v[field]), i, i+1), name)
	v["was_"+field] = append(slices.Delete(slices.Clone(v["was_"+field]), i, i+1), was)
}

// A removed name and an added one are not a rename: the row carries the name
// it had, and only a row that kept it is renamed. Removing a name in use is
// refused, whatever is added beside it.
func TestStructureRemoveAndAddIsNoRename(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "Data loss.", "", wAlice); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "finding.md")
	before, _ := os.ReadFile(file)
	for _, was := range []string{"", "Ghost"} { // an added row; a forged original
		v := e.structForm()
		swapRow(v, "section", "Impact", "Notes", was)
		v.Set("op", "save")
		rec := e.do(t, "dora", "POST", "/admin/structure", v, nil)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "is still used by: acme/F-001") {
			t.Fatalf("was %q: %d:\n%s", was, rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(filepath.Join(e.dir, ".yars", "config.yaml")); !os.IsNotExist(err) {
			t.Fatal("config.yaml written")
		}
		if after, _ := os.ReadFile(file); string(after) != string(before) {
			t.Fatalf("finding changed:\n%s", after)
		}
	}
	// an unused name leaves and another joins: saved, no finding is rewritten
	head := e.engHead(t)
	v := e.structForm()
	swapRow(v, "section", "References", "Notes", "")
	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("unused %d:\n%s", rec.Code, rec.Body.String())
	}
	if now := e.engHead(t); now != head {
		t.Fatalf("findings rewritten: %s, was %s", now, head)
	}
	// an original another row still holds is no rename either
	v = e.structForm()
	v["section"] = append(v["section"], "Extra")
	v["was_section"] = append(v["was_section"], "Description")
	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("claimed twice %d:\n%s", rec.Code, rec.Body.String())
	}
	if now := e.engHead(t); now != head {
		t.Fatalf("findings rewritten: %s, was %s", now, head)
	}
}

// A row keeps its original name through a move, so a rename made before the
// move still reaches the findings.
func TestStructureRenameKeptThroughMove(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "Data loss.", "", wAlice); err != nil {
		t.Fatal(err)
	}
	v := e.structForm()
	i := slices.Index(v["section"], "Impact")
	v["section"] = replaced(v["section"], "Impact", "Business impact")
	v.Set("op", "up:section:"+strconv.Itoa(i))
	b := e.do(t, "dora", "POST", "/admin/structure", v, nil).Body.String()
	row := `name="section" value="Business impact" aria-label="Sections Business impact"><input type="hidden" name="was_section" value="Impact">`
	if !strings.Contains(b, row) {
		t.Fatalf("the moved row lost its original:\n%s", between(b, "<main>", "</main>"))
	}
	// the form as the page now holds it
	v["section"][i-1], v["section"][i] = v["section"][i], v["section"][i-1]
	v["was_section"][i-1], v["was_section"][i] = v["was_section"][i], v["was_section"][i-1]
	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
	}
	b = e.do(t, "alice", "GET", fpath, nil, nil).Body.String()
	if !strings.Contains(b, "<h2>Business impact</h2>") || !strings.Contains(b, "Data loss.") {
		t.Fatalf("finding after the rename:\n%s", between(b, "<main>", "</main>"))
	}
	// an added row has no original
	v = e.structForm()
	v.Set("op", "add:detail")
	v.Set("new_detail", "Affected users")
	if b := e.do(t, "dora", "POST", "/admin/structure", v, nil).Body.String(); !strings.Contains(b, `name="detail" value="Affected users" aria-label="Details rows Affected users"><input type="hidden" name="was_detail" value="">`) {
		t.Fatalf("added row:\n%s", between(b, "<main>", "</main>"))
	}
}

// A report section that has text in an engagement is not removed, also beside one
// that is added: the page says which engagement, and keeps the rows. Emptied, it
// goes.
func TestStructureReportRemoveInUseRefused(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	if err := st.UpdateReportSection("acme", "Scope", "The web portal.", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	for what, edit := range map[string]func(url.Values){
		"removed":               func(v url.Values) { dropRow(v, "report", "Scope") },
		"removed, one is added": func(v url.Values) { swapRow(v, "report", "Scope", "Tools", "") },
	} {
		v := e.structForm()
		edit(v)
		code, b := e.structPost(t, v, "save")
		if got := between(b, `<span class="pstate error" title="`, "</span>"); code != http.StatusBadRequest || !strings.Contains(got, "report section &#34;Scope&#34; is still used by: engagement acme. Change those engagements first, then remove the name.") {
			t.Errorf("%s: %d %s", what, code, got)
		}
		if got := drawnStruct(t, b)["report"]; !slices.Equal(got, v["report"]) {
			t.Errorf("%s: the page has the rows %q", what, got)
		}
	}
	if b := e.do(t, "alice", "GET", "/e/acme/report", nil, nil).Body.String(); !strings.Contains(b, "The web portal.") {
		t.Errorf("the Report tab:\n%s", between(b, `<div class="finding-main">`, "<aside"))
	}
	if err := st.UpdateReportSection("acme", "Scope", "", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	v := e.structForm()
	dropRow(v, "report", "Scope")
	e.structSave(t, v)
}

// retype types name into the row of field that is called old.
func retype(v url.Values, field, old, name string) { v[field] = replaced(v[field], old, name) }

// dropRow is the form without the row of field that is called name.
func dropRow(v url.Values, field, name string) {
	i := slices.Index(v[field], name)
	for _, k := range []string{field, "was_" + field} {
		v[k] = slices.Delete(slices.Clone(v[k]), i, i+1)
	}
}

// A name goes from one row to another over two saves, never in one: with the
// text of the findings and the report under the names, one save could not tell
// whose it is. That holds for every list, whether the first row is renamed or
// removed, and the page keeps the rows as they were, so Save again is refused
// again.
func TestStructureNameOfAnotherRow(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	for _, x := range []string{"note", "hint"} {
		v["severity"], v["was_severity"] = append(v["severity"], x), append(v["was_severity"], "")
	}
	e.structSave(t, v)
	st, u := e.srv.Store, wAlice
	if err := errors.Join(st.UpdateReportSection("acme", "Scope", "The web portal.", "", u),
		st.UpdateReportSection("acme", "Methodology", "Two weeks, grey box.", "", u)); err != nil {
		t.Fatal(err)
	}
	head := e.engHead(t)
	main, _ := gitrepo.ReadHead(e.dir)
	for _, l := range []struct{ field, title, a, b, fresh string }{
		{"section", "Sections", "Impact", "Remediation", "Fix"},
		{"detail", "Details rows", "Location", "Cause", "Reason"},
		{"severity", "Severities", "note", "hint", "remark"},
		{"report", "Report sections", "Scope", "Methodology", "Approach"},
	} {
		for what, edit := range map[string]func(url.Values){
			"both renamed": func(v url.Values) { retype(v, l.field, l.b, l.fresh); retype(v, l.field, l.a, l.b) },
			"one removed":  func(v url.Values) { dropRow(v, l.field, l.b); retype(v, l.field, l.a, l.b) },
			"one emptied":  func(v url.Values) { retype(v, l.field, l.b, ""); retype(v, l.field, l.a, l.b) },
			"swapped": func(v url.Values) {
				retype(v, l.field, l.b, "-")
				retype(v, l.field, l.a, l.b)
				retype(v, l.field, "-", l.a)
			},
			"renamed, then added": func(v url.Values) { retype(v, l.field, l.b, l.fresh); v.Set("new_"+l.field, l.b) },
		} {
			v := e.structForm()
			edit(v)
			for _, press := range []string{"Save", "Save again"} {
				code, b := e.structPost(t, v, "save")
				slot := between(b, `<span class="pstate error" title="`, "</span>")
				if code != http.StatusBadRequest || !strings.Contains(slot, l.title+": &#34;") || !strings.Contains(slot, "&#34; is still another row&#39;s name; save that change first") {
					t.Fatalf("%s, %s, %s: %d %s", l.title, what, press, code, slot)
				}
				v = drawnStruct(t, b)
			}
		}
	}
	if now, _ := gitrepo.ReadHead(e.dir); now != main || e.engHead(t) != head {
		t.Error("a refused save made a commit")
	}
}

// The rows keep their names while the page is worked on: a name typed over and
// the row that had it taken out with its button, or any other button pressed
// between, are the same save.
func TestStructureNameOfAnotherRowByButtons(t *testing.T) {
	e := setup(t)
	for what, c := range map[string]struct {
		edit func(url.Values)
		op   string
	}{
		"typed over, then removed": {func(v url.Values) { retype(v, "report", "Scope", "Methodology") }, "del:report:2"},
		"both typed, then a move": {func(v url.Values) {
			retype(v, "report", "Methodology", "Approach")
			retype(v, "report", "Scope", "Methodology")
		}, "up:section:1"},
		"renamed, then added": {func(v url.Values) {
			retype(v, "report", "Methodology", "Approach")
			v.Set("new_report", "Methodology")
		}, "add:report"},
	} {
		v := e.structForm()
		if v["report"][2] != "Methodology" {
			t.Fatalf("the report sections are %q", v["report"])
		}
		c.edit(v)
		_, b := e.structPost(t, v, c.op)
		if code, b := e.structPost(t, drawnStruct(t, b), "save"); code != http.StatusBadRequest || !strings.Contains(b, "is still another row&#39;s name") {
			t.Errorf("%s: %d %s", what, code, between(b, `class="pstate error"`, "</span>"))
		}
	}
	// a row taken out by mistake and typed in again is the same one
	v := e.structForm()
	dropRow(v, "report", "Scope")
	v.Set("new_report", "Scope")
	e.structSave(t, v)
}

// Over two saves the renamed row keeps its text under the name of the removed
// one, which was emptied first.
func TestStructureReportNameUsedAgain(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	if err := errors.Join(st.UpdateReportSection("acme", "Scope", "The web portal.", "", wAlice),
		st.UpdateReportSection("acme", "Methodology", "Two weeks, grey box.", "", wAlice),
		st.UpdateReportSection("acme", "Methodology", "", "", wAlice)); err != nil {
		t.Fatal(err)
	}
	v := e.structForm()
	dropRow(v, "report", "Methodology")
	e.structSave(t, v)
	v = e.structForm()
	retype(v, "report", "Scope", "Methodology")
	e.structSave(t, v)
	b := e.do(t, "alice", "GET", "/e/acme/report", nil, nil).Body.String()
	if !strings.Contains(b, "The web portal.") || strings.Contains(b, "grey box") {
		t.Errorf("the Report tab:\n%s", between(b, `<div class="finding-main">`, "<aside"))
	}
}

// A row that has text is not taken out in the save that renames another either,
// also with a name in between, as the page's first refusal can lead to.
func TestStructureReportNameTakenOffBesideARename(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.UpdateReportSection("acme", "Methodology", "Two weeks, grey box.", "", wAlice); err != nil {
		t.Fatal(err)
	}
	v := e.structForm()
	dropRow(v, "report", "Methodology")
	retype(v, "report", "Scope", "Methodology")
	code, b := e.structPost(t, v, "save")
	if code != http.StatusBadRequest || !strings.Contains(b, "is still another row&#39;s name") {
		t.Fatalf("the name of the row taken out: %d", code)
	}
	v = drawnStruct(t, b)
	retype(v, "report", "Methodology", "Reach")
	code, b = e.structPost(t, v, "save")
	if got := between(b, `<span class="pstate error" title="`, "</span>"); code != http.StatusBadRequest || !strings.Contains(got, "report section &#34;Methodology&#34; is still used by: engagement acme.") {
		t.Errorf("with a name in between: %d %s", code, got)
	}
	if b := e.do(t, "alice", "GET", "/e/acme/report", nil, nil).Body.String(); !strings.Contains(b, "grey box") {
		t.Errorf("the Report tab:\n%s", between(b, `<div class="finding-main">`, "<aside"))
	}
}

// A report section that cannot be renamed in an engagement is said on the page,
// which does not say Saved, and an admin who does not see that engagement is
// not told which it is.
func TestStructureReportRenameStops(t *testing.T) {
	e, _ := sightEnv(t, setup(t))
	st, both := e.srv.Store, []string{"acme", "secret-client"}
	for _, eng := range both {
		for _, name := range []string{"Scope", "Methodology", "Limitations"} {
			if err := st.UpdateReportSection(eng, name, "The text of "+name+".", "", wDora); err != nil {
				t.Fatal(err)
			}
		}
	}
	setAdminSight(t, e, "off")
	rename := func(user, old, name string, stuck ...string) string {
		t.Helper()
		for _, eng := range stuck { // as a git that was cut off leaves it
			lock := filepath.Join(e.dir, "engagements", eng, ".git", "index.lock")
			if err := os.WriteFile(lock, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(lock)
		}
		v := e.structForm()
		retype(v, "report", old, name)
		v.Set("op", "save")
		rec := e.do(t, user, "POST", "/admin/structure", v, nil)
		b := rec.Body.String()
		if rec.Code != http.StatusInternalServerError || strings.Contains(b, "<strong>Saved</strong>") {
			t.Fatalf("%s renames %s: %d\n%s", user, old, rec.Code, between(b, `<form class="structform"`, `<div class="structgrid">`))
		}
		return between(b, `<span class="pstate error" title="`, "</span>")
	}
	const elsewhere = "in another engagement: see the server log"
	if got := rename("ann", "Scope", "Reach", "secret-client"); !strings.Contains(got, elsewhere) || strings.Contains(got, "engagements/") || strings.Contains(got, "secret-client") {
		t.Errorf("ann reads %s", got)
	}
	if got, _ := st.ReportSection("acme", "Reach"); got != "The text of Scope.\n" {
		t.Errorf("the engagement that does not stop has %q", got)
	}
	if got := rename("ann", "Methodology", "Approach", both...); !strings.Contains(got, "engagements/acme: report sections: ") || !strings.Contains(got, elsewhere) || strings.Contains(got, "secret-client") {
		t.Errorf("both stop, ann reads %s", got)
	}
	if got := rename("dora", "Limitations", "Limits", both...); !strings.Contains(got, "engagements/acme: report sections: ") || !strings.Contains(got, "engagements/secret-client: report sections: ") {
		t.Errorf("both stop, dora reads %s", got)
	}

	// the names they left cannot go to another row while the text is there
	head := e.engHead(t)
	for user, at := range map[string]string{"ann": "in another engagement: ", "dora": "engagements/secret-client: "} {
		v := e.structForm()
		retype(v, "report", "Executive summary", "Scope")
		v.Set("op", "save")
		rec := e.do(t, user, "POST", "/admin/structure", v, nil)
		b := rec.Body.String()
		got := between(b, `<span class="pstate error" title="`, "</span>")
		if rec.Code != http.StatusBadRequest || !strings.Contains(got, at+"report sections: invalid value: Scope still has text; add it as a row first") || user == "ann" && strings.Contains(b, "secret-client") {
			t.Errorf("%s gives Scope to another row: %d %s", user, rec.Code, got)
		}
	}
	if e.engHead(t) != head {
		t.Error("the refused save made a commit")
	}
	// as the message says: seen on the Report tab, emptied there and taken off, the
	// name is free
	v := e.structForm()
	v.Set("new_report", "Scope")
	e.structSave(t, v)
	if b := e.do(t, "dora", "GET", "/e/secret-client/report", nil, nil).Body.String(); !strings.Contains(b, "The text of Scope.") {
		t.Errorf("the Report tab:\n%s", between(b, `<div class="finding-main">`, "<aside"))
	}
	for user, where := range map[string]string{"ann": "1 in other engagements", "dora": "engagement secret-client"} {
		v := e.structForm()
		dropRow(v, "report", "Scope")
		v.Set("op", "save")
		rec := e.do(t, user, "POST", "/admin/structure", v, nil)
		b := rec.Body.String()
		got := between(b, `<span class="pstate error" title="`, "</span>")
		if rec.Code != http.StatusBadRequest || !strings.Contains(got, "report section &#34;Scope&#34; is still used by: "+where+". Change those engagements first, then remove the name.") || user == "ann" && strings.Contains(b, "secret-client") {
			t.Errorf("%s takes Scope off: %d %s", user, rec.Code, got)
		}
	}
	if err := st.UpdateReportSection("secret-client", "Scope", "", "", wDora); err != nil {
		t.Fatal(err)
	}
	v = e.structForm()
	dropRow(v, "report", "Scope")
	e.structSave(t, v)
	v = e.structForm()
	retype(v, "report", "Executive summary", "Scope")
	e.structSave(t, v)
}

// A posted CVSS version that this server does not have is not saved, and the
// page is drawn with the version on disk and the posted usual values: the next
// Save of that page loses none.
func TestStructureVersionUnknown(t *testing.T) {
	e := setup(t)
	var page string // the last refused one
	for _, ver := range []string{"2.0", "9.9"} {
		v := e.structForm()
		v.Set("version", ver)
		v.Set("std_AV", "A")
		drawn := func(what string, rec *httptest.ResponseRecorder, code int) {
			t.Helper()
			page = rec.Body.String()
			if rec.Code != code || !strings.Contains(page, `name="std_AV" value="A" checked`) || !strings.Contains(page, `<option value="3.1" selected>`) || !strings.Contains(page, "1 change<") {
				t.Fatalf("%s %s: %d\n%s", ver, what, rec.Code, between(page, "<main>", "</main>"))
			}
		}
		drawn("drawn", e.do(t, "dora", "POST", "/admin/structure", v, nil), http.StatusOK)
		v.Set("op", "save")
		drawn("saved", e.do(t, "dora", "POST", "/admin/structure", v, nil), http.StatusBadRequest)
		if want := `cvss.version &#34;` + ver + `&#34; is not supported (`; !strings.Contains(page, want) {
			t.Errorf("%s: no %q\n%s", ver, want, between(page, "<main>", "</main>"))
		}
		if _, err := os.Stat(filepath.Join(e.dir, ".yars", "config.yaml")); !os.IsNotExist(err) {
			t.Fatal("config.yaml written")
		}
		if got := e.srv.conf().CVSS.Version; got != "3.1" {
			t.Fatalf("the server scores in %s", got)
		}
	}
	// Save on the refused page, with the usual values as it holds them
	want := maps.Clone(e.srv.conf().CVSS.Standard)
	want["AV"] = "A"
	v := e.structForm()
	for k := range v {
		if strings.HasPrefix(k, "std_") {
			v.Del(k)
		}
	}
	for _, m := range regexp.MustCompile(`name="(std_\w+)" value="([^"]+)" checked`).FindAllStringSubmatch(page, -1) {
		v.Set(m[1], m[2])
	}
	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("the next Save: %d\n%s", rec.Code, between(rec.Body.String(), "<main>", "</main>"))
	}
	if got := e.srv.conf().CVSS.Standard; !maps.Equal(got, want) {
		t.Fatalf("usual values %v, want %v", got, want)
	}
}

func TestStructureSaveInvalid(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	v["severity"] = []string{"critical", "high", "medium", "low"} // info missing
	v.Set("op", "save")
	rec := e.do(t, "dora", "POST", "/admin/structure", v, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "info") {
		t.Fatalf("invalid %d:\n%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(e.dir, ".yars", "config.yaml")); !os.IsNotExist(err) {
		t.Fatal("invalid config kept")
	}
	v = e.structForm()
	v["section"] = []string{"A", "A"}
	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate %d", rec.Code)
	}
	// two report sections that would share a file
	v = e.structForm()
	v["report"] = []string{"Scope", "Scope."}
	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "share a file") {
		t.Fatalf("report slug collision %d", rec.Code)
	}
	v = e.structForm()
	v.Set("std_AV", "Q")
	v.Set("op", "save")
	if rec := e.do(t, "dora", "POST", "/admin/structure", v, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad standard %d", rec.Code)
	}
}
