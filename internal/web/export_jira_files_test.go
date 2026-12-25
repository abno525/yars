package web

import (
	"image/color"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
)

// jiraFiles is jira with attachments on. It marks nothing.
func (e *env) jiraFiles(t *testing.T) *jiraStub {
	t.Helper()
	j := e.jira(t, false)
	file := filepath.Join(e.srv.Export.Dir, "jira.yaml")
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), "project: PEN,", "project: PEN, attachments: true,", 1))
	if err := os.WriteFile(file, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return j
}

// shot adds shot.png to acme's finding dir, and shows it in the text.
func (e *env) shot(t *testing.T, dir string, u config.User) {
	t.Helper()
	st := e.srv.Store
	if _, err := st.AddAttachment("acme", dir, "shot.png", testPNG(t, color.White), u); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", dir, "Impact", "![shot](attachments/shot.png)", "", u); err != nil {
		t.Fatal(err)
	}
}

// sendJira sends acme's findings dirs as user and gives the page after it.
func (e *env) sendJira(t *testing.T, user string, dirs ...string) string {
	t.Helper()
	return e.follow(t, user, e.do(t, user, "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": dirs}, nil))
}

// sentFiles are the remembered uploads of a finding to the destination jira.
func (e *env) sentFiles(t *testing.T, eng, id string) []db.SentFile {
	t.Helper()
	es, errs := export.Load(e.srv.Export.Dir)
	ex, ok := findExporter(es, "jira")
	if !ok {
		t.Fatalf("no destination jira: %v", errs)
	}
	l, err := e.srv.Store.DB().ExportFiles("jira", ex.Target(), eng).List(id)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// setStatus gives a finding its status past the workflow.
func (e *env) setStatus(t *testing.T, eng, id, status string) {
	t.Helper()
	if err := e.srv.Store.DB().TxFor(eng, func(tx *db.Tx) error { return tx.PutState(eng, id, db.State{Status: status}) }); err != nil {
		t.Fatal(err)
	}
	e.srv.Store.Invalidate(eng)
}

// A send uploads the pictures the text shows and remembers them; the next one
// sends the same bytes no more, and one after a redaction replaces the copy.
func TestJiraSendStoresFiles(t *testing.T) {
	e := setupSerial(t)
	e.shot(t, fdir, wAlice)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jiraFiles(t)
	if page := e.sendJira(t, "dora", fdir); !strings.Contains(page, ">created</span>") {
		t.Fatalf("first send:\n%s", page)
	}
	l := e.sentFiles(t, "acme", "F-001")
	if len(l) != 1 || l[0].Name != "F-001-shot.png" || l[0].RemoteID != "101" || !strings.Contains(j.texts[0], "!F-001-shot.png!") {
		t.Fatalf("remembered %+v, text\n%s", l, j.texts[0])
	}
	e.sendJira(t, "dora", fdir)
	if !slices.Equal(j.uploads, []string{"PEN-1 F-001-shot.png"}) || len(j.deletes) != 0 {
		t.Fatalf("second send: uploads %v, deletes %v", j.uploads, j.deletes)
	}
	if err := e.srv.Store.ReplaceAttachment("acme", fdir, "shot.png", testPNG(t, color.Black), wDora); err != nil {
		t.Fatal(err)
	}
	e.setStatus(t, "acme", "F-001", "complete")
	e.sendJira(t, "dora", fdir)
	if len(j.uploads) != 2 || !slices.Equal(j.deletes, []string{"101"}) {
		t.Fatalf("after a redaction: uploads %v, deletes %v", j.uploads, j.deletes)
	}
	if l := e.sentFiles(t, "acme", "F-001"); len(l) != 1 || l[0].RemoteID != "102" {
		t.Fatalf("remembered %+v", l)
	}
}

// A failed upload fails the finding with the file's name, and is not marked;
// Retry updates the issue and adds the file.
func TestJiraRetryFillsFiles(t *testing.T) {
	e := setupSerial(t)
	e.shot(t, fdir, wAlice)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jiraFiles(t)
	j.failUpload = true
	if page := e.sendJira(t, "alice", fdir); !strings.Contains(page, "upload of F-001-shot.png failed: HTTP 403 no permission") {
		t.Fatalf("a failed upload:\n%s", page)
	}
	h, _ := e.srv.Store.DB().Exports("acme", 1)
	j.failUpload = false
	page := e.follow(t, "alice", e.do(t, "alice", "POST", "/e/acme/export/history/"+itoa(h[0].ID)+"/retry", url.Values{}, nil))
	if !strings.Contains(page, ">updated</span>") || strings.Join(j.writes, " ") != "POST PUT PEN-1" || len(j.uploads) != 1 {
		t.Fatalf("retry: %v, uploads %v\n%s", j.writes, j.uploads, page)
	}
	if l := e.sentFiles(t, "acme", "F-001"); len(l) != 1 {
		t.Fatalf("remembered %+v", l)
	}
}

// A destination without the key sends no file, and its text says so as before.
func TestJiraSendWithoutAttachmentsKeepsText(t *testing.T) {
	e := setupSerial(t)
	e.shot(t, fdir, wAlice)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, false)
	e.sendJira(t, "dora", fdir)
	if len(j.uploads) != 0 || len(e.sentFiles(t, "acme", "F-001")) != 0 || len(j.texts) != 1 || !strings.Contains(j.texts[0], `\[image: shot\]`) {
		t.Fatalf("uploads %v, text %v", j.uploads, j.texts)
	}
}

// In the simple workflow anybody sends, and the files go the same way.
func TestJiraFilesSimple(t *testing.T) {
	e := setupSimpleSerial(t)
	e.shot(t, fdir, sAnna)
	e.completeAs(t, fdir, sAnna)
	e.exporters(t, fakePandoc)
	j := e.jiraFiles(t)
	e.sendJira(t, "ben", fdir)
	if !slices.Equal(j.uploads, []string{"PEN-1 F-001-shot.png"}) || len(e.sentFiles(t, "acme", "F-001")) != 1 {
		t.Fatalf("uploads %v", j.uploads)
	}
}

// A send to a service takes as long as its findings and files do: the answer
// has no deadline, of a send and of a retry.
func TestServiceSendHasNoAnswerDeadline(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, false)
	post := func(path string, f url.Values) *deadlineRecorder {
		t.Helper()
		req := httptest.NewRequest("POST", path, strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["alice"]})
		rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		e.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d\n%s", path, rec.Code, rec.Body.String())
		}
		return rec
	}
	last := func(what string, rec *deadlineRecorder) {
		t.Helper()
		if n := len(rec.deadlines); n == 0 || !rec.deadlines[n-1].IsZero() {
			t.Errorf("%s: write deadlines %v", what, rec.deadlines)
		}
	}
	j.fail = true
	last("a send", post("/e/acme/export", url.Values{"dest": {"jira"}, "finding": {fdir}}))
	h, _ := e.srv.Store.DB().Exports("acme", 1)
	j.fail = false
	last("a retry", post("/e/acme/export/history/"+itoa(h[0].ID)+"/retry", url.Values{}))
}

// A Jira that asks for a pause gets no more requests of this send: the other
// findings wait for Retry.
func TestJiraSendStopsAtTooManyRequests(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	other := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, false)
	j.busy = true
	page := e.follow(t, "dora", e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {fdir, other}}, nil))
	if j.refused != 1 || !strings.Contains(page, "HTTP 429 (too many requests: wait 30 s)") || !strings.Contains(page, "not sent: the service asked for a pause") {
		t.Fatalf("%d requests\n%s", j.refused, page)
	}
	j.busy = false
	h, _ := e.srv.Store.DB().Exports("acme", 1)
	e.follow(t, "dora", e.do(t, "dora", "POST", "/e/acme/export/history/"+itoa(h[0].ID)+"/retry", url.Values{}, nil))
	if !slices.Equal(j.writes, []string{"POST", "POST"}) {
		t.Fatalf("retry: %v", j.writes)
	}
}

// What was uploaded stays with the number it was sent under, as its issue
// does: a moved finding gets an issue of its own with files of its own, and
// nothing is deleted in the old one. With the engagement the rows go.
func TestJiraFilesOfAMovedFinding(t *testing.T) {
	e := setupSerial(t)
	e.shot(t, fdir, wAlice)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jiraFiles(t)
	e.sendJira(t, "dora", fdir)
	e.newEng(t, "beta", "alice", "bob")
	e.setStatus(t, "acme", "F-001", "draft") // only a draft moves
	ref, err := e.srv.Store.MoveFinding("acme", fdir, "beta", false, wDora)
	if err != nil {
		t.Fatal(err)
	}
	if l := e.sentFiles(t, "beta", "F-001"); len(l) != 0 {
		t.Fatalf("the moved finding has uploads: %+v", l)
	}
	if l := e.sentFiles(t, "acme", "F-001"); len(l) != 1 {
		t.Fatalf("the old number: %+v", l)
	}
	e.setStatus(t, "beta", "F-001", "complete")
	e.follow(t, "dora", e.do(t, "dora", "POST", "/e/beta/export", url.Values{"dest": {"jira"}, "finding": {ref.Dir}}, nil))
	if !slices.Equal(j.uploads, []string{"PEN-1 F-001-shot.png", "PEN-2 F-001-shot.png"}) || len(j.deletes) != 0 {
		t.Fatalf("uploads %v, deletes %v", j.uploads, j.deletes)
	}
	e.deleteEng(t, "beta")
	if a, b := e.sentFiles(t, "acme", "F-001"), e.sentFiles(t, "beta", "F-001"); len(a) != 1 || len(b) != 0 {
		t.Fatalf("after beta's deletion: acme %+v, beta %+v", a, b)
	}
}

// A merged finding's issue keeps its files; the finding it went into sends
// the copy it took over to its own issue.
func TestJiraFilesOfAMergedFinding(t *testing.T) {
	e := setupSerial(t)
	st := e.srv.Store
	e.shot(t, fdir, wAlice)
	e.toComplete(t)
	other := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jiraFiles(t)
	e.sendJira(t, "dora", fdir)
	e.sendJira(t, "dora", other)
	if err := st.Merge("acme", fdir, other, wDora); err != nil {
		t.Fatal(err)
	}
	e.setStatus(t, "acme", "F-002", "complete")
	e.sendJira(t, "dora", other)
	if !slices.Equal(j.uploads, []string{"PEN-1 F-001-shot.png", "PEN-2 F-002-shot.png"}) || len(j.deletes) != 0 {
		t.Fatalf("uploads %v, deletes %v", j.uploads, j.deletes)
	}
	if a, b := e.sentFiles(t, "acme", "F-001"), e.sentFiles(t, "acme", "F-002"); len(a) != 1 || len(b) != 1 {
		t.Fatalf("remembered %+v and %+v", a, b)
	}
}
