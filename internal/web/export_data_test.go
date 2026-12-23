package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// dataFiles are the Data downloads, each with its content type.
var dataFiles = [][2]string{{"csv", "text/csv; charset=utf-8"}, {"json", "application/json"}, {"sarif", "application/sarif+json"}}

// The Export page has the data files in a group of their own under the
// downloads. They need no pandoc.
func TestExportPageDataGroup(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	group := func(b, label string) string {
		return between(b, `<span class="dlabel">`+label+`</span>`, "</div>")
	}
	cards := func(g string) string {
		var out []string
		for _, m := range regexp.MustCompile(`name="download" value="(\w+)"( disabled)?`).FindAllStringSubmatch(g, -1) {
			out = append(out, m[1]+m[2])
		}
		return strings.Join(out, " ")
	}
	b := e.onExport(t, "alice")
	inOrder(t, "the groups", b, ">Send to</span>", ">Download</span>", ">Data</span>")
	if got := cards(group(b, "Download")); got != "pdf docx zip full" {
		t.Errorf("Download: %s", got)
	}
	data := group(b, "Data")
	if got := cards(data); got != "csv json sarif" {
		t.Errorf("Data: %s", got)
	}
	wantAll(t, "the Data group", data, ">CSV</span>", ">csv · summary</span>", ">JSON</span>", ">json · full</span>", ">SARIF</span>", ">sarif · 2.1.0</span>")
	e.srv.Export.PandocPath = ""
	b = e.onExport(t, "alice")
	if got := cards(group(b, "Download")) + " " + cards(group(b, "Data")); got != "pdf disabled docx disabled zip full csv json sarif" {
		t.Errorf("without pandoc: %s", got)
	}
	e.srv.Export = nil
	if got := cards(group(e.onExport(t, "alice"), "Data")); got != "csv disabled json disabled sarif disabled" {
		t.Errorf("without exports: %s", got)
	}
	if rec := e.pressWith(t, "alice", "download", "csv"); rec.Code != http.StatusBadRequest {
		t.Errorf("a press without exports: %d", rec.Code)
	}
}

// The data files are the team's, as the other downloads: they mark nothing, and
// the history and Activity have them. An archived engagement has them too.
func TestDataDownloads(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	for _, f := range dataFiles {
		rec := e.pressWith(t, "alice", "download", f[0])
		h := rec.Header()
		if rec.Code != 200 || h.Get("Content-Disposition") != `attachment; filename="acme.`+f[0]+`"` || h.Get("Content-Type") != f[1] || !strings.Contains(rec.Body.String(), "SQL injection") {
			t.Errorf("%s: %d %v\n%s", f[0], rec.Code, h, rec.Body.String())
		}
		if !strings.HasPrefix(h.Get("Content-Security-Policy"), "sandbox;") || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s runs as YARS: %v", f[0], h)
		}
	}
	if e.status(t) != "complete" {
		t.Error("a download marked the finding")
	}
	recs, _ := e.srv.Store.DB().Exports("acme", 10)
	var dests []string
	for _, r := range recs {
		dests = append(dests, r.Destination)
		if !r.OK || r.By != "alice" || r.SentAs != "" {
			t.Errorf("history %+v", r)
		}
	}
	if strings.Join(dests, " ") != "download:sarif download:json download:csv" {
		t.Errorf("history %v", dests)
	}
	if b := e.onExport(t, "alice"); !strings.Contains(between(b, `id="history"`, "</section>"), `title="SARIF">SARIF</td>`) {
		t.Error("the History panel does not name the file")
	}
	if l, _ := e.srv.Store.DB().AuditLog(1); len(l) != 1 || l[0].Action != "export" || l[0].Detail != "sarif, 1 findings" {
		t.Errorf("activity %+v", l)
	}
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"})
	if rec := e.pressWith(t, "pen2", "download", "csv"); rec.Code != http.StatusNotFound {
		t.Errorf("off the team: %d", rec.Code)
	}
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	if rec := e.pressWith(t, "alice", "download", "csv"); rec.Code != 200 {
		t.Errorf("archived: %d", rec.Code)
	}
}

// A data file counts among the exports running at once, as TestZipWaitsForWorker.
func TestDataDownloadWaitsForWorker(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	defer e.busyWorkers(t)()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, "POST", "/e/acme/export", strings.NewReader(url.Values{"download": {"csv"}, "finding": {fdir}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["alice"]})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "export not started") {
		t.Fatalf("a CSV with every worker busy: %d %v", rec.Code, rec.Header())
	}
}

// A draft leaves in no data file, and a withdrawn finding has no place in one:
// the press is refused, not made without it.
func TestDataDownloadRefuses(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	draft := e.second(t, "alice")
	rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"csv"}, "finding": {fdir, draft}}, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "F-002 is draft") {
		t.Errorf("a draft: %d", rec.Code)
	}
	wd := e.gone(t, "Verbose banner", store.WithdrawAs{Type: "other"})
	e.destFile(t, "data.yaml", "name: Findings\ntype: data\nformat: json\n")
	for kind, c := range map[string][2]string{"download": {"csv", "CSV"}, "dest": {"data", "Findings"}} {
		rec := e.pressWith(t, "dora", kind, c[0], wd)
		if b := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(b, c[1]+" takes no withdrawn findings") || !strings.Contains(b, `id="wd-`+wd+`" checked`) {
			t.Errorf("a withdrawn finding, %s: %d", kind, rec.Code)
		}
	}
	if e.history(t) != 0 {
		t.Errorf("%d history rows", e.history(t))
	}
}

func TestDataDownloadSimple(t *testing.T) {
	e := setupSimpleSerial(t)
	e.exporters(t, fakePandoc)
	e.completeAs(t, fdir, sAnna)
	if rec := e.pressWith(t, "ben", "download", "json"); rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" || e.status(t) != "complete" {
		t.Errorf("ben's download: %d, the finding is %s", rec.Code, e.status(t))
	}
}

// The destination editor makes data destinations. Its format list is its own:
// pandoc's keeps the formats pandoc writes.
func TestDestFormDataFormat(t *testing.T) {
	e := setupSerial(t)
	e.exporters(t, fakePandoc)
	e.addUser(t, config.User{Username: "dir2", Role: "director"}) // no admin: nothing is sent anywhere
	formats := func(b, list string) string {
		var out []string
		for _, m := range regexp.MustCompile(`<option( selected)?>(\w+)<`).FindAllStringSubmatch(between(b, `<select name="`+list+`">`, "</select>"), -1) {
			out = append(out, m[2]+m[1])
		}
		return strings.Join(out, " ")
	}
	b := e.do(t, "dir2", "GET", "/e/acme/export/setup", nil, nil).Body.String()
	if got := formats(b, "data_format"); got != "csv json sarif" {
		t.Errorf("a new destination's data formats: %s", got)
	}
	form := url.Values{"new": {"1"}, "id": {"tracker"}, "name": {"Tracker"}, "type": {"data"}, "format": {"pdf"}, "data_format": {"sarif"},
		"template": {"x.docx"}, "script": {"x.sh"}, "extension": {"txt"}, "status": {"complete"}, "mark_for": {"file"}}
	rec := e.do(t, "dir2", "POST", "/e/acme/export/setup", form, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("saved: %d %s", rec.Code, between(rec.Body.String(), `class="pstate error"`, "</span>"))
	}
	es, _ := e.srv.exporters()
	ex, ok := findExporter(es, "tracker")
	if !ok || ex.Type != "data" || ex.Format != "sarif" || ex.Template+ex.Script+ex.Extension != "" || ex.Marks() {
		t.Fatalf("%v %+v", ok, ex)
	}
	b = e.follow(t, "dir2", rec)
	if data, pandoc := formats(b, "data_format"), formats(b, "format"); data != "csv json sarif selected" || pandoc != "pdf docx odt html markdown" {
		t.Errorf("open again: data %s, pandoc %s", data, pandoc)
	}
	wantAll(t, "the editor", b, `<option value="data" selected>data</option>`, "tracker.yaml · data · sarif")
	// a format it does not know is refused with the file's own reason
	form.Set("id", "other")
	form.Set("data_format", "xml")
	if rec := e.do(t, "dir2", "POST", "/e/acme/export/setup", form, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown data format") {
		t.Errorf("xml: %d", rec.Code)
	}
	// its fields are shown for the type, in a block as high as the others'
	css := e.do(t, "dir2", "GET", "/static/style.css", nil, nil).Body.String()
	wantAll(t, "style.css", css, ".destform:has(select[name=type] option[value=data]:checked) .t-data,", ".destform .t { display: none; flex-direction: column; gap: 12px; height: 224px; }")
}

// A data destination sends one file. It marks what it sent only when told, and
// needs no pandoc.
func TestDataDestinationSends(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.srv.Export.PandocPath = ""
	e.destFile(t, "tracker.yaml", "name: Tracker\ntype: data\nformat: csv\n")
	rec := e.pressWith(t, "alice", "dest", "tracker")
	b := e.follow(t, "alice", rec)
	file := regexp.MustCompile(`/e/acme/export/download/\w+`).FindString(b)
	if file == "" || e.status(t) != "complete" {
		t.Fatalf("sent: %d, file %q, the finding is %s", rec.Code, file, e.status(t))
	}
	rec = e.do(t, "alice", "GET", file, nil, nil)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "text/csv; charset=utf-8" || !strings.Contains(rec.Body.String(), "acme,F-001,SQL injection,complete,") {
		t.Errorf("the file: %d %v\n%s", rec.Code, rec.Header(), rec.Body.String())
	}
	if recs, _ := e.srv.Store.DB().Exports("acme", 10); len(recs) != 1 || recs[0].Destination != "tracker" || !recs[0].OK || recs[0].SentAs != "" {
		t.Errorf("history %+v", recs)
	}
	e.destFile(t, "tracker.yaml", "name: Tracker\ntype: data\nformat: csv\nmark_reported: true\n")
	if rec := e.pressWith(t, "bob", "dest", "tracker"); rec.Code != http.StatusForbidden || e.status(t) != "complete" {
		t.Errorf("a colleague's finding sent: %d", rec.Code)
	}
	if e.pressWith(t, "alice", "dest", "tracker"); e.status(t) != "reported" {
		t.Errorf("told to mark: the finding is %s", e.status(t))
	}
}

// A brand that is missing or broken refuses the reports, not the data files:
// they carry nothing of it.
func TestDataWithoutItsBrand(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.destFile(t, "tracker.yaml", "name: Tracker\ntype: data\nformat: csv\n")
	e.brands(t, map[string]string{"broken.yaml": "name: [\n"})
	for _, id := range []string{"gone", "broken"} {
		e.useBrand(t, id)
		if rec := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil); rec.Code != http.StatusConflict {
			t.Fatalf("the brand %s: the preview is not refused: %d", id, rec.Code)
		}
		for _, f := range dataFiles {
			if rec := e.pressWith(t, "alice", "download", f[0]); rec.Code != 200 || rec.Header().Get("Content-Type") != f[1] {
				t.Errorf("the brand %s: %s: %d", id, f[0], rec.Code)
			}
		}
		b := e.follow(t, "alice", e.pressWith(t, "alice", "dest", "tracker"))
		if !regexp.MustCompile(`/e/acme/export/download/\w+`).MatchString(b) {
			t.Errorf("the brand %s: the destination made no file", id)
		}
	}
}

func TestDataDestinationSendsSimple(t *testing.T) {
	e := setupSimpleSerial(t)
	e.exporters(t, fakePandoc)
	e.completeAs(t, fdir, sAnna)
	e.destFile(t, "tracker.yaml", "name: Tracker\ntype: data\nformat: sarif\nmark_reported: true\n")
	if rec := e.pressWith(t, "ben", "dest", "tracker"); rec.Code != http.StatusSeeOther || e.status(t) != "reported" {
		t.Errorf("ben sends: %d, the finding is %s", rec.Code, e.status(t))
	}
}

// destFile writes a destination's file.
func (e *env) destFile(t *testing.T, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.srv.Export.Dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
