package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// appendixRow is a row of Report sections as the page has it.
var appendixRow = regexp.MustCompile(`<input name="report" value="([^"]*)"[^>]*><input type="hidden" name="was_report" value="([^"]*)">\s*<label class="sapp"><input type="checkbox" name="appendix" value="(\d+)"( checked)? aria-label="Appendix ([^"]*)">Appendix</label>`)

// structPost sends the structure form and returns the answer.
func (e *env) structPost(t *testing.T, v url.Values, op string) (int, string) {
	t.Helper()
	v.Set("op", op)
	rec := e.do(t, "dora", "POST", "/admin/structure", v, nil)
	return rec.Code, rec.Body.String()
}

// structSave saves the structure form.
func (e *env) structSave(t *testing.T, v url.Values) {
	t.Helper()
	if code, b := e.structPost(t, v, "save"); code != http.StatusSeeOther {
		t.Fatalf("save %d: %s", code, between(b, `class="pstate error"`, "</span>"))
	}
}

// reportRows reads the rows of Report sections off the page into the form v,
// as a browser sends them back, and returns their names, "+" before one that
// is ticked.
func reportRows(t *testing.T, b string, v url.Values) []string {
	t.Helper()
	v["report"], v["was_report"], v["appendix"] = nil, nil, nil
	v.Set("new_report", editorForm(between(b, `<input class="grow" name="new_report"`, "</div>")).Get("new_report"))
	var out []string
	for i, m := range appendixRow.FindAllStringSubmatch(b, -1) {
		if m[3] != string(rune('0'+i)) {
			t.Fatalf("row %d has the number %s", i, m[3])
		}
		v.Add("report", m[1])
		v.Add("was_report", m[2])
		if m[4] != "" {
			v.Add("appendix", m[3])
			m[1] = "+" + m[1]
		}
		out = append(out, m[1])
	}
	if len(out) == 0 {
		t.Fatalf("no rows with a box:\n%s", between(b, "Report sections", "</section>"))
	}
	return out
}

func sameRows(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// changes is the page's count of what is not saved.
func changes(b string) string {
	const slot = `<span class="mono chgslot" id="struct-changes">`
	return strings.TrimPrefix(between(b, slot, "</span>"), slot)
}

// A ticked report section is an appendix in config.yaml; unticked, the key is
// gone again. Only the report sections have the box.
func TestStructureAppendixTick(t *testing.T) {
	e := setup(t)
	file := func() string {
		b, err := os.ReadFile(filepath.Join(e.dir, ".yars", "config.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	v := e.structForm()
	v["appendix"] = []string{"2"}
	e.structSave(t, v)
	if c := e.srv.conf(); !slices.Equal(c.Appendices, []string{"Methodology"}) || !strings.Contains(file(), "\nappendices:\n    - Methodology\n") {
		t.Errorf("ticked: %q\n%s", c.Appendices, file())
	}
	b := e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String()
	sameRows(t, "the page", reportRows(t, b, v), "Executive summary", "Scope", "+Methodology", "Limitations")
	if n := strings.Count(b, `class="sapp"`); n != 4 {
		t.Errorf("%d boxes, want one for each report section", n)
	}
	noInline(t, "structure", b)

	v = e.structForm()
	v.Del("appendix")
	e.structSave(t, v)
	if c := e.srv.conf(); len(c.Appendices) != 0 || strings.Contains(file(), "appendices") {
		t.Errorf("unticked: %q\n%s", c.Appendices, file())
	}
}

// The tick belongs to its row: it goes with it when the row is moved, another
// is taken out or the row is named anew, and leaves with it.
func TestStructureAppendixMoves(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	v["appendix"] = []string{"1"}
	step := func(op string, want ...string) {
		t.Helper()
		code, b := e.structPost(t, v, op)
		if code != 200 {
			t.Fatalf("%s: %d", op, code)
		}
		sameRows(t, op, reportRows(t, b, v), want...)
	}
	step("up:report:1", "+Scope", "Executive summary", "Methodology", "Limitations")
	step("down:report:0", "Executive summary", "+Scope", "Methodology", "Limitations")
	step("del:report:0", "+Scope", "Methodology", "Limitations")
	v.Set("new_report", "Tools")
	step("add:report", "+Scope", "Methodology", "Limitations", "Tools")
	v["report"][0] = " Hosts " // typed over, not saved yet
	step("down:report:0", "Methodology", "+Hosts", "Limitations", "Tools")
	// an emptied row above leaves the list and takes no tick
	v["report"][0] = ""
	step("up:section:1", "+Hosts", "Limitations", "Tools")
	if got := v["was_report"]; !slices.Equal(got, []string{"Scope", "Limitations", ""}) {
		t.Errorf("the rows' original names: %q", got)
	}
	e.structSave(t, v)
	if c := e.srv.conf(); !slices.Equal(c.ReportSections, []string{"Hosts", "Limitations", "Tools"}) || !slices.Equal(c.Appendices, []string{"Hosts"}) {
		t.Errorf("saved %q, appendices %q", c.ReportSections, c.Appendices)
	}
	// a row taken out takes its tick along: added again it is not ticked
	v = e.structForm()
	step("del:report:0", "Limitations", "Tools")
	v.Set("new_report", "Hosts")
	step("add:report", "Limitations", "Tools", "Hosts")
}

// Two rows can have one name until it is put right. Each keeps its own tick
// then, and none is saved that nobody made.
func TestStructureAppendixSameName(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	v["report"][2] = "Scope" // typed over Methodology
	v["appendix"] = []string{"1"}
	code, b := e.structPost(t, v, "save")
	if code != http.StatusBadRequest {
		t.Fatalf("a name twice: %d", code)
	}
	sameRows(t, "refused", reportRows(t, b, v), "Executive summary", "+Scope", "Scope", "Limitations")
	_, b = e.structPost(t, v, "down:report:1")
	sameRows(t, "moved", reportRows(t, b, v), "Executive summary", "Scope", "+Scope", "Limitations")
	_, b = e.structPost(t, v, "del:report:2")
	sameRows(t, "the ticked one out", reportRows(t, b, v), "Executive summary", "Scope", "Limitations")

	v = e.structForm()
	v["report"][2] = "Scope"
	v["appendix"] = []string{"1"}
	_, b = e.structPost(t, v, "save")
	reportRows(t, b, v)
	v["report"][2] = "Methodology"
	e.structSave(t, v)
	if c := e.srv.conf(); !slices.Equal(c.Appendices, []string{"Scope"}) {
		t.Errorf("saved appendices %q", c.Appendices)
	}

	// an added row is not ticked, whatever its name
	v = e.structForm()
	v.Set("new_report", "Scope")
	_, b = e.structPost(t, v, "add:report")
	sameRows(t, "added", reportRows(t, b, v), "Executive summary", "+Scope", "Methodology", "Limitations", "Scope")
}

// All sections ticked is refused, and the form keeps what was typed.
func TestStructureAppendixAll(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	v["report"] = []string{"Summary", "Scope", "Methodology"}
	v["appendix"] = []string{"0", "1", "2"}
	code, b := e.structPost(t, v, "save")
	if code != http.StatusBadRequest || !strings.Contains(b, ">Appendices: at least one report section must not be one</span>") {
		t.Fatalf("%d: %s", code, between(b, `class="pstate error"`, "</span>"))
	}
	sameRows(t, "the form", reportRows(t, b, v), "+Summary", "+Scope", "+Methodology")
	if _, err := os.Stat(filepath.Join(e.dir, ".yars", "config.yaml")); !os.IsNotExist(err) {
		t.Error("config.yaml written")
	}
}

// A tick is one change. Moving or renaming a ticked row counts as it does for
// another row.
func TestStructureAppendixCount(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	v["appendix"] = []string{"1", "2"}
	e.structSave(t, v)
	for _, c := range []struct {
		what, op string
		edit     func(v url.Values)
		want     string
	}{
		{"nothing", "up:report:0", func(url.Values) {}, ""},
		{"an untick", "up:report:0", func(v url.Values) { v["appendix"] = []string{"1"} }, "1 change"},
		{"a tick and an untick", "up:report:0", func(v url.Values) { v["appendix"] = []string{"0", "1"} }, "2 changes"},
		{"a move of ticked rows", "up:report:2", func(url.Values) {}, "1 change"},
		{"a ticked row renamed", "up:report:0", func(v url.Values) { v["report"] = replaced(v["report"], "Scope", "Hosts") }, "1 change"},
		{"renamed and unticked", "up:report:0", func(v url.Values) {
			v["report"], v["appendix"] = replaced(v["report"], "Scope", "Hosts"), []string{"2"}
		}, "2 changes"},
		{"a ticked row taken out", "del:report:1", func(url.Values) {}, "1 change"},
	} {
		v := e.structForm()
		c.edit(v)
		if _, b := e.structPost(t, v, c.op); changes(b) != c.want {
			t.Errorf("%s: %q, want %q", c.what, changes(b), c.want)
		}
	}
}

// A pushed config.yaml is what the page shows, its appendices too.
func TestStructureAppendixFromDisk(t *testing.T) {
	e := setup(t)
	if err := os.MkdirAll(filepath.Join(e.dir, ".yars"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, ".yars", "config.yaml"), []byte("report_sections: [Summary, Tools]\nappendices: [Tools]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "dora", "GET", "/admin/structure", nil, nil).Body.String()
	sameRows(t, "the page", reportRows(t, b, url.Values{}), "Summary", "+Tools")
	if got := changes(b); got != "" {
		t.Errorf("%q on a page nobody edited", got)
	}
}

// The box is as large as any other and has a slot of one width in each row; Add
// is as wide as what stands behind a name in this list: 6 + 96 for the slot,
// 3 x (6 + 32) for the buttons, less the 8 before Add.
func TestStructureAppendixSlot(t *testing.T) {
	css := stylesheet(t)
	for _, want := range []string{
		".sapp { width: 96px; flex: none; display: flex; align-items: center; gap: 8px; }",
		".sitem .sapp input { flex: none; height: 16px; }",
		`.sadd .btn[value="add:report"] { width: 208px; }`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("style.css lacks %s", want)
		}
	}
}

// The Report tab names an appendix in its panel's head, in the editor's too, so
// nothing moves between them. It stands behind the name and not in it: a long
// name is cut, the tag never. Another section and a finding's have no tag.
func TestReportTabAppendix(t *testing.T) {
	e := setup(t)
	v := e.structForm()
	v["appendix"] = []string{"1"}
	e.structSave(t, v)
	const tag = `<span class="tag off">Appendix</span>`
	b := e.do(t, "alice", "GET", "/e/acme/report", nil, nil).Body.String()
	if !strings.Contains(b, `<div class="panelname" title="Scope"><h2>Scope</h2>`+tag+"</div>") || strings.Count(b, tag) != 1 {
		t.Errorf("the panels:\n%s", between(b, `<div class="finding-main">`, "<aside"))
	}
	for name, want := range map[string]int{"Scope": 1, "Methodology": 0} {
		for _, path := range []string{"", "/edit"} {
			b := e.do(t, "alice", "GET", "/e/acme/report/s/"+name+path, nil, nil).Body.String()
			if n := strings.Count(b, ">"+name+"</h2>"+tag); n != want || strings.Count(b, tag) != want {
				t.Errorf("%s%s has %d tags, want %d:\n%s", name, path, n, want, b)
			}
		}
	}
	if b := e.do(t, "alice", "GET", fpath, nil, nil).Body.String(); strings.Contains(b, tag) || !strings.Contains(b, "<h2>Impact</h2>") {
		t.Error("a finding's panels changed")
	}
}

// The preview's contents name the appendices under the findings, only when the
// report has any, and each link has its place in the report.
func TestPreviewAppendices(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	toc := func() (string, string) {
		t.Helper()
		b := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil).Body.String()
		return between(b, `<nav class="panel compact toc"`, "</nav>"), b
	}
	v := e.structForm()
	v["appendix"] = []string{"1", "2"}
	e.structSave(t, v)
	if side, b := toc(); strings.Contains(side, "Appendices") || strings.Contains(b, "rp-appendix") {
		t.Errorf("empty appendices are in the contents:\n%s", side)
	}
	if err := e.srv.Store.UpdateReportSection("acme", "Methodology", "OWASP <WSTG>.", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	side, b := toc()
	const want = `<div class="tsub flush">Appendices · 1</div>` + "\n" + `    <a class="flush" href="#rp-appendix-a"><span class="mono tocn">A</span><span class="clip" title="Methodology">Methodology</span></a>`
	if !strings.Contains(side, want) || strings.Index(side, "Appendices") < strings.Index(side, `href="#rp-F-001"`) {
		t.Errorf("the contents:\n%s", side)
	}
	if !strings.Contains(b, `<h1 id="rp-appendix-a" class="unnumbered">Appendix A · Methodology</h1>`) {
		t.Error("the link leads nowhere")
	}
}
