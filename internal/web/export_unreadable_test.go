package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/mcp"
)

// unreadable makes the file of acme's finding in the folder dir one that does
// not parse; mend puts it back as it was. Neither makes a commit.
func (e *env) unreadable(t *testing.T, dir string) (mend func()) {
	t.Helper()
	file := filepath.Join(e.srv.Store.Repo().Dir, "engagements", "acme", "findings", dir, "finding.md")
	was, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	write := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(file, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write([]byte("---\n: [\n---\n"))
	return func() { t.Helper(); write(was) }
}

// A finding whose file cannot be read has its row on Export, where one without
// a severity stands, and cannot be ticked. Once the file is mended the row is
// as it was.
func TestExportShowsUnreadableFinding(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	draft, err := e.srv.Store.CreateFinding("acme", "Draft", e.authorOf(wAlice)) // no severity
	if err != nil {
		t.Fatal(err)
	}
	e.exporters(t, fakePandoc)
	mend := e.unreadable(t, f2)
	panel := func() string { return between(e.onExport(t, "dora"), "<h2>Findings</h2>", "</section>") }
	b := panel()
	inOrder(t, "the panel", b, `data-of="1">1 of 1</span>`, `id="pick-`+fdir+`" checked`,
		`id="pick-`+f2+`" disabled aria-label="F-002">`, "F-002</label>", `title="`+f2+`"`, `<span class="tag bad" id="state-`+f2+`">Unreadable</span>`, "<span>—</span>",
		`id="pick-`+draft.Dir+`" disabled`)

	mend()
	b = panel()
	inOrder(t, "the mended panel", b, `data-of="2">2 of 2</span>`, `id="pick-`+fdir+`" checked`, `id="pick-`+f2+`" checked`, `<span class="tag status-complete" id="state-`+f2+`">`, `id="pick-`+draft.Dir+`" disabled`)
	if strings.Contains(b, "Unreadable") {
		t.Error("the mended finding is still unreadable")
	}
}

// A document of every finding that can be ticked lacks one whose file cannot be
// read: it is refused and names it, as one with nothing ticked is. With a
// finished finding left out by hand too the file is made, but a report is never
// issued beside such a finding. A service gets each finding alone, and the
// result names the one it did not get.
func TestDocumentNamesUnreadableFinding(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	f3 := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	e.destFile(t, "open.yaml", "name: Open\ntype: data\nformat: csv\nstatuses: [complete]\n")
	jira := e.jira(t, true)
	mend := e.unreadable(t, f2)
	const why = "F-002 cannot be read"
	press := func(kind, id string, dirs ...string) *httptest.ResponseRecorder {
		return e.do(t, "dora", "POST", "/e/acme/export", url.Values{kind: {id}, "finding": dirs}, nil)
	}
	refused := func(what string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `title="`+why+`">`) {
			t.Errorf("%s: %d, want %q", what, rec.Code, why)
		}
	}
	made := func(what string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Disposition") == "" {
			t.Errorf("%s: %d", what, rec.Code)
		}
	}
	all := []string{fdir, f3}
	q := "?" + url.Values{"finding": all}.Encode()
	refused("the preview", e.do(t, "dora", "GET", "/e/acme/export/preview"+q, nil, nil))
	for _, d := range downloads {
		refused(d.ID, press("download", d.ID, all...))
	}
	for _, id := range []string{"docx", "confluence", "open"} {
		refused("the destination "+id, press("dest", id, all...))
	}
	for _, dest := range []string{"download:csv", "download:docx", "docx", "confluence"} {
		if _, err := e.srv.MCPExports().Start(wDora, "acme", dest, all); err != mcp.Refuse("invalid", why) {
			t.Errorf("%s over MCP: %v", dest, err)
		}
	}
	refused("the Issue page", e.do(t, "dora", "GET", issuePath+q, nil, nil))
	refused("an issue", e.pressIssue(t, "dora", "0.1 draft", issueNote, all...))
	refused("an issue of one of them", e.pressIssue(t, "dora", "0.1 draft", issueNote, fdir))
	refused("the finding itself", press("download", "csv", fdir, f2))
	if n := e.history(t); n != 0 {
		t.Errorf("%d history rows", n)
	}

	made("a CSV of one of them", press("download", "csv", fdir))
	b := e.follow(t, "dora", press("dest", "jira", f3))
	if !strings.Contains(b, "1 of 1 · 1 reported") || !strings.Contains(b, `role="alert" title="`+why+`">`) || jira.n != 1 {
		t.Errorf("a send to Jira: %d issues\n%s", jira.n, between(b, `<div class="errslot">`, "</section>"))
	}
	refused("the one that the destination takes", press("dest", "open", fdir)) // F-003 is reported now
	job := e.mcpStart(t, wDora, "jira", fdir)
	if j := e.mcpEnded(t, wDora, job); j.State != jobReady || len(j.Sent) != 1 || !j.Sent[0].OK || !slices.Equal(j.Unreadable, []string{"F-002"}) || jira.n != 2 {
		t.Errorf("a send to Jira over MCP: %d issues, %+v", jira.n, j)
	}
	mend()
	if j := e.mcpEnded(t, wDora, job); j.Unreadable != nil {
		t.Errorf("the send once it is mended: %+v", j)
	}
	made("a CSV once it is mended", press("download", "csv", fdir, f2, f3))
}

// A finding whose folder cannot be entered, or whose file is a link that leads out
// of the data folder, is one that cannot be read too: it has its row on Export,
// and what would lack it is refused and names it.
func TestExportNamesFindingOutOfReach(t *testing.T) {
	for name, hide := range map[string]func(t *testing.T, folder string){
		"a closed folder": func(t *testing.T, folder string) {
			if os.Geteuid() == 0 {
				t.Skip("root enters every folder")
			}
			if err := os.Chmod(folder, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(folder, 0o755) })
		},
		"a link that leads out": func(t *testing.T, folder string) {
			file, out := filepath.Join(folder, "finding.md"), filepath.Join(t.TempDir(), "finding.md")
			if err := os.Rename(file, out); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(out, file); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setupSerial(t)
			e.toComplete(t)
			f2 := e.secondComplete(t)
			e.exporters(t, fakePandoc)
			hide(t, filepath.Join(e.srv.Store.Repo().Dir, "engagements", "acme", "findings", f2))
			if _, err := e.srv.Index.Rebuild(); err != nil { // no commit tells of it
				t.Fatal(err)
			}
			panel := between(e.onExport(t, "dora"), "<h2>Findings</h2>", "</section>")
			inOrder(t, "the panel", panel, `data-of="1">1 of 1</span>`, `id="pick-`+f2+`" disabled aria-label="F-002">`, `id="state-`+f2+`">Unreadable</span>`)
			const why = "F-002 cannot be read"
			for what, rec := range map[string]*httptest.ResponseRecorder{
				"the preview": e.do(t, "dora", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil),
				"the CSV":     e.do(t, "dora", "POST", "/e/acme/export", url.Values{"download": {"csv"}, "finding": {fdir}}, nil),
				"an issue":    e.pressIssue(t, "dora", "0.1 draft", issueNote, fdir),
			} {
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `title="`+why+`">`) {
					t.Errorf("%s: %d, want %q", what, rec.Code, why)
				}
			}
			if _, err := e.srv.MCPExports().Start(wDora, "acme", "download:csv", []string{fdir}); err != mcp.Refuse("invalid", why) {
				t.Errorf("over MCP: %v", err)
			}
		})
	}
}

// A finding whose file breaks while its report waits in the queue refuses the
// report, and the job says which.
func TestJobNamesUnreadableFinding(t *testing.T) {
	for _, dest := range []string{"download:docx", "docx"} {
		t.Run(dest, func(t *testing.T) {
			e := setupSerial(t)
			e.toComplete(t)
			f2 := e.secondComplete(t)
			e.exporters(t, fakePandoc)
			free := e.busyWorkers(t)
			job := e.mcpStart(t, wDora, dest, fdir, f2)
			time.Sleep(50 * time.Millisecond) // the job waits for a worker
			e.unreadable(t, f2)
			free()
			if j := e.mcpEnded(t, wDora, job); j.State != jobFailed || j.Reason != "F-002 cannot be read" {
				t.Errorf("the job: %+v", j)
			}
			if e.status(t) != "complete" || e.history(t) != 0 {
				t.Errorf("F-001 is %s; %d history rows", e.status(t), e.history(t))
			}
		})
	}
}
