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

// destFile writes a destination's file.
func (e *env) destFile(t *testing.T, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.srv.Export.Dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
