package web

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"image/color"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/testgit"
	"github.com/abno525/yars/internal/workflow"
)

const fakePandoc = `#!/bin/sh
out=""
while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; fi; shift; done
cat > "$out"
`

func (e *env) exporters(t *testing.T, pandocBody string) {
	t.Helper()
	e.serialOnly(t, "a fake pandoc is written and run")
	dir := filepath.Join(e.dir, ".yars", "exporters")
	os.MkdirAll(dir, 0o755)
	// a file destination marks reported only when its file says so (Q7)
	os.WriteFile(filepath.Join(dir, "docx.yaml"), []byte("name: Client report (DOCX)\ntype: pandoc\nformat: docx\nmark_reported: true\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "confluence.yaml"), []byte("name: Confluence HTML\ntype: confluence\nmark_reported: false\n"), 0o644)
	bin := filepath.Join(t.TempDir(), "pandoc")
	os.WriteFile(bin, []byte(pandocBody), 0o755)
	e.srv.Export = &export.Runner{Dir: dir, PandocPath: bin, HTTP: http.DefaultClient, Getenv: func(string) string { return "" }, Timeout: 5 * time.Second}
}

// jiraStub is a Jira that keeps issues with their labels and records who
// created or updated which issue.
type jiraStub struct {
	srv    *httptest.Server
	mu     sync.Mutex
	users  []string            // login per issue created or updated
	fail   bool                // answer 500
	reject string              // a login answered 401
	issues map[string][]string // key → labels
	writes []string            // "POST" or "PUT PEN-1"
	n      int

	files      map[string][]map[string]string // key → its files: id and filename
	uploads    []string                       // "PEN-1 F-001-shot.png"
	deletes    []string                       // ids
	failUpload bool
	texts      []string // the description of every write

	busy    bool   // answer 429
	refused int    // how often it did
	after   string // its Retry-After

	statuses map[string][2]string // key → its status's name and category (default To Do, new)
	codes    map[string]int       // key → the code a read of its status is answered with
	header   [2]string            // a header of those answers: its name and value
	stall    bool                 // the answer to a read of a status begins and does not end
	reads    []string             // every read of a status alone: "login key"
	onRead   func(*http.Request)  // called before a read of a status is answered
}

// status answers a read of an issue's status alone and says whether the
// request was one.
func (j *jiraStub) status(w http.ResponseWriter, r *http.Request) bool {
	key, ok := strings.CutPrefix(r.URL.Path, "/rest/api/2/issue/")
	if !ok || r.Method != "GET" || r.URL.Query().Get("fields") != "status" {
		return false
	}
	_, there := j.statuses[key]
	if j.stall {
		io.WriteString(w, `{"fields":`)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	} else if _, made := j.issues[key]; !there && !made {
		w.WriteHeader(404)
		io.WriteString(w, `{"errorMessages":["Issue Does Not Exist"]}`)
	} else if c := j.codes[key]; c != 0 {
		if j.header[0] != "" {
			w.Header().Set(j.header[0], j.header[1])
		}
		w.WriteHeader(c)
		io.WriteString(w, `{"errorMessages":["Secret words of Jira"]}`)
	} else {
		json.NewEncoder(w).Encode(map[string]any{"key": key, "fields": map[string]any{"status": j.statusOf(key)}})
	}
	return true
}

func (j *jiraStub) statusOf(key string) map[string]any {
	s, ok := j.statuses[key]
	if !ok {
		s = [2]string{"To Do", "new"}
	}
	return map[string]any{"name": s[0], "statusCategory": map[string]any{"id": 2, "key": s[1]}}
}

// attachments answers what is under an issue's files and says whether the
// request was one of those.
func (j *jiraStub) attachments(w http.ResponseWriter, r *http.Request) bool {
	if id, ok := strings.CutPrefix(r.URL.Path, "/rest/api/2/attachment/"); ok && r.Method == "DELETE" {
		j.deletes = append(j.deletes, id)
		for k, l := range j.files {
			j.files[k] = slices.DeleteFunc(l, func(f map[string]string) bool { return f["id"] == id })
		}
		w.WriteHeader(204)
		return true
	}
	key, ok := strings.CutPrefix(r.URL.Path, "/rest/api/2/issue/")
	if !ok || r.Method == "PUT" {
		return false
	}
	key, up := strings.CutSuffix(key, "/attachments")
	if !up {
		json.NewEncoder(w).Encode(map[string]any{"key": key, "fields": map[string]any{"attachment": append([]map[string]string{}, j.files[key]...), "status": j.statusOf(key)}})
		return true
	}
	_, fh, err := r.FormFile("file")
	if err != nil || j.failUpload {
		w.WriteHeader(403)
		io.WriteString(w, `{"errorMessages":["no permission to create attachments"]}`)
		return true
	}
	j.uploads = append(j.uploads, key+" "+fh.Filename)
	f := map[string]string{"id": strconv.Itoa(100 + len(j.uploads)), "filename": fh.Filename}
	j.files[key] = append(j.files[key], f)
	json.NewEncoder(w).Encode([]map[string]string{f})
	return true
}

func (e *env) jira(t *testing.T, marks bool) *jiraStub {
	t.Helper()
	j := &jiraStub{issues: map[string][]string{}, files: map[string][]map[string]string{}, after: "30"}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		if r.URL.Query().Get("fields") == "status" {
			j.mu.Lock()
			j.reads = append(j.reads, u+":"+p+" "+strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/"))
			on := j.onRead
			j.mu.Unlock()
			if on != nil {
				on(r)
			}
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		if j.fail {
			w.WriteHeader(500)
			io.WriteString(w, `{"errorMessages":["jira is down"]}`)
			return
		}
		if j.busy {
			j.refused++
			w.Header().Set("Retry-After", j.after)
			w.WriteHeader(429)
			return
		}
		if j.reject != "" && u+":"+p == j.reject {
			w.WriteHeader(401)
			io.WriteString(w, `{"errorMessages":["key expired"]}`)
			return
		}
		if j.status(w, r) || j.attachments(w, r) {
			return
		}
		var body struct {
			Fields struct {
				Labels      []string
				Description string
			}
		}
		if r.Method != "GET" {
			json.NewDecoder(r.Body).Decode(&body)
			j.texts = append(j.texts, body.Fields.Description)
		}
		switch r.Method {
		case "GET": // search by label
			q := r.URL.Query().Get("jql")
			found := []map[string]string{}
			for k, ls := range j.issues {
				for _, l := range ls {
					if strings.Contains(q, `labels = "`+l+`"`) {
						found = append(found, map[string]string{"key": k})
					}
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"issues": found})
		case "PUT":
			k := strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/")
			if _, ok := j.issues[k]; !ok {
				w.WriteHeader(404)
				return
			}
			j.users = append(j.users, u+":"+p)
			j.writes = append(j.writes, "PUT "+k)
			w.WriteHeader(204)
		default:
			j.users = append(j.users, u+":"+p)
			j.writes = append(j.writes, "POST")
			j.n++
			k := "PEN-" + string(rune('0'+j.n))
			j.issues[k] = body.Fields.Labels
			w.WriteHeader(201)
			io.WriteString(w, `{"key":"`+k+`"}`)
		}
	}))
	t.Cleanup(j.srv.Close)
	base := strings.Replace(j.srv.URL, "127.0.0.1", "localhost", 1)
	m := ""
	if !marks {
		m = "mark_reported: false\n"
	}
	os.WriteFile(filepath.Join(e.srv.Export.Dir, "jira.yaml"), []byte("name: Jira\ntype: jira\n"+m+"jira: {base_url: "+base+", project: PEN, user_env: JIRA_USER, token_env: JIRA_TOKEN}\n"), 0o644)
	e.srv.Export.Getenv = func(k string) string { return map[string]string{"JIRA_USER": "bot", "JIRA_TOKEN": "srvkey5c2e"}[k] }
	return j
}

// secondComplete adds F-002 by bob and brings it to complete.
func (e *env) secondComplete(t *testing.T) string {
	t.Helper()
	st := e.srv.Store
	ref, err := st.CreateFinding("acme", "Missing HSTS", gitrepo.Author{Name: "bob", Email: "bob@yars.local"})
	if err != nil {
		t.Fatal(err)
	}
	wCarol := config.User{Username: "carol", Role: "reviewer"}
	if err := st.SetReviewers("acme", ref.Dir, []string{"carol"}, wBob); err != nil {
		t.Fatal(err)
	}
	st.UpdateSeverity("acme", ref.Dir, "low", "", e.authorOf(wBob))
	for _, step := range []struct {
		a workflow.Action
		u config.User
	}{{workflow.Submit, wBob}, {workflow.Clear, wCarol}, {workflow.Approve, wDora}} {
		if err := st.Transition("acme", ref.Dir, step.a, "", step.u); err != nil {
			t.Fatal(err)
		}
	}
	return ref.Dir
}

// follow returns the page a send redirected to.
func (e *env) follow(t *testing.T, user string, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("send code %d:\n%s", rec.Code, rec.Body.String())
	}
	loc, _, _ := strings.Cut(rec.Header().Get("Location"), "#") // a browser keeps the fragment to itself
	return e.do(t, user, "GET", loc, nil, nil).Body.String()
}

func TestExportPage(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.srv.Store.CreateFinding("acme", "Draft one", gitrepo.Author{Name: "alice"})
	b := e.do(t, "dora", "GET", "/e/acme/export", nil, nil).Body.String()
	for _, want := range []string{
		`name="download" value="pdf"`, `name="download" value="docx"`, `name="download" value="zip"`, `name="download" value="full"`,
		`name="dest" value="docx"`, `name="dest" value="confluence"`, "Client report (DOCX)",
		"<th class=\"c-pick\">", ">ID</th>", ">Title</th>", ">Status</th>", ">Sent as</th>",
		`id="pick-F-001-sql-injection" checked`, `href="/e/acme/export/setup"`, ">History</h2>",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// a draft can't be picked
	if !regexp.MustCompile(`id="pick-F-002-draft-one" disabled`).MatchString(b) {
		t.Error("draft pickable")
	}
	// pentesters may send; the head has no empty place for what a director has
	b = e.do(t, "alice", "GET", "/e/acme/export", nil, nil).Body.String()
	if strings.Contains(b, `href="/e/acme/export/setup"`) || regexp.MustCompile(`value="docx"[^>]*disabled`).MatchString(b) {
		t.Fatalf("pentester page:\n%s", b)
	}
	if head := between(b, `<div class="actions">`, "</div>"); strings.Count(head, "w128") != 1 || !strings.Contains(head, ">Preview</button>") {
		t.Errorf("a pentester's buttons:\n%s", head)
	}
	if strings.Contains(b, "style=") {
		t.Fatal("inline style")
	}
}

// A ZIP counts among the exports running at once: with every export
// worker busy it waits, and gives up when the request goes away.
func TestZipWaitsForWorker(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	for i := 0; i < 4; i++ {
		release, err := e.srv.Export.Slot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, "POST", "/e/acme/export", strings.NewReader(url.Values{"download": {"zip"}, "finding": {fdir}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["alice"]})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "export not started") {
		t.Fatalf("zip with every worker busy: %d %v", rec.Code, rec.Header())
	}
}

// Downloads are files of complete findings; they never mark anything.
func TestExportDownloads(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	// the PDF and the Word report are made in the background: the press sends to
	// the page, whose slot gives the file once it is ready. Both are the report
	// with its cover
	for _, id := range []string{"pdf", "docx"} {
		rec := e.do(t, "alice", "GET", jobDownload(t, e.made(t, "alice", "download", id)), nil, nil)
		if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Disposition"), `filename="acme.`+id+`"`) || !strings.Contains(rec.Body.String(), `<div class="rp-cover">`) {
			t.Fatalf("%s %d %v", id, rec.Code, rec.Header())
		}
		if e.status(t) != "complete" {
			t.Fatal("download marked reported")
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.HasPrefix(csp, "sandbox;") || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("a file opened in the browser runs as YARS: %q", csp)
		}
	}
	rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"zip"}, "finding": {fdir}}, nil)
	if files := zipList(t, rec.Body.Bytes()); rec.Code != 200 || !strings.Contains(files, "acme/index.html") {
		t.Fatalf("zip %d %s", rec.Code, files)
	}
	rec = e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"full"}, "finding": {fdir}}, nil)
	if files := zipList(t, rec.Body.Bytes()); rec.Code != 200 || !strings.Contains(files, "acme/.git/HEAD") || !strings.Contains(files, "acme/findings/F-001-sql-injection/finding.md") || !strings.Contains(files, "acme/report.html") {
		t.Fatalf("full %d %s", rec.Code, files)
	}
	h, _ := e.srv.Store.DB().Exports("acme", 10)
	if len(h) != 4 || h[0].Destination != "download:full" || !h[0].OK || h[0].By != "alice" || h[0].SentAs != "" {
		t.Fatalf("history %+v", h)
	}
	l, _ := e.srv.Store.DB().AuditLog(1)
	if len(l) != 1 || l[0].Action != "export" || l[0].Detail != "full, 1 findings" {
		t.Fatalf("audit %+v", l)
	}
	if e.status(t) != "complete" {
		t.Fatal("download marked reported")
	}
}

// The Full ZIP copies the engagement's repository under its lock: it waits for
// a save or a push under way, so what it holds is of one moment.
func TestFullZipWaitsForTheEngagementsLock(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	unlock := sync.OnceFunc(e.srv.Store.LockEngagement("acme"))
	defer unlock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"full"}, "finding": {fdir}}, nil)
	}()
	e.waitsForAcme(t, done)
	unlock()
	rec := <-done
	if files := zipList(t, rec.Body.Bytes()); rec.Code != 200 || !strings.Contains(files, "acme/.git/HEAD") {
		t.Fatalf("full %d %s", rec.Code, files)
	}
	if l := e.srv.Store.LockStates(); len(l) != 0 {
		t.Fatalf("the ZIP left a lock held: %+v", l)
	}
}

// waitsForAcme returns once a request waits for acme's lock. done gives its
// answer: one that comes before that fails the test.
func (e *env) waitsForAcme(t *testing.T, done <-chan *httptest.ResponseRecorder) {
	t.Helper()
	waits := func() bool {
		for _, l := range e.srv.Store.LockStates() {
			if l.Eng == "acme" && l.Waiting == 1 {
				return true
			}
		}
		return false
	}
	for deadline := time.Now().Add(10 * time.Second); !waits(); time.Sleep(time.Millisecond) {
		select {
		case rec := <-done:
			t.Fatalf("the ZIP was made while the lock was held: %d", rec.Code)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the ZIP does not wait for the lock")
		}
	}
}

// fullZip is alice's press of Full ZIP on acme.
func (e *env) fullZip(ctx context.Context) *http.Request {
	req := httptest.NewRequestWithContext(ctx, "POST", "/e/acme/export", strings.NewReader(url.Values{"download": {"full"}, "finding": {fdir}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["alice"]})
	return req
}

// A Full ZIP whose request goes away while it waits for the lock (the page is
// loaded again during a long purge) ends at once: it makes no ZIP and gives
// its export worker back, so other exports go on.
func TestFullZipGivesUpWithItsRequest(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.srv.Export.Timeout = time.Minute
	unlock := sync.OnceFunc(e.srv.Store.LockEngagement("acme"))
	defer unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, e.fullZip(ctx))
		done <- rec
	}()
	e.waitsForAcme(t, done)
	cancel()
	select {
	case rec := <-done:
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "export not started: cancelled") {
			t.Errorf("the answer: %d %v", rec.Code, rec.Header())
		}
	case <-time.After(10 * time.Second):
		unlock()
		<-done
		t.Fatal("the request is gone, and its ZIP still waits for the lock")
	}
	for range 4 { // every export worker is free
		sctx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		release, err := e.srv.Export.Slot(sctx)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}
	if h, _ := e.srv.Store.DB().Exports("acme", 1); len(h) != 1 || h[0].OK {
		t.Errorf("history %+v", h)
	}
	if l := e.srv.Store.LockStates(); len(l) != 1 || l[0].Waiting != 0 {
		t.Errorf("still waited for: %+v", l)
	}
}

// The wait for the lock has the time limit of an export: past it the answer
// could not be sent any more, and the history would call it done.
func TestFullZipWaitIsBounded(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.srv.Export.Timeout = 200 * time.Millisecond
	unlock := sync.OnceFunc(e.srv.Store.LockEngagement("acme"))
	defer unlock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, e.fullZip(context.Background()))
		done <- rec
	}()
	select {
	case rec := <-done:
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "export not started: the engagement is busy") {
			t.Errorf("the answer: %d %v", rec.Code, rec.Header())
		}
	case <-time.After(10 * time.Second):
		unlock()
		<-done
		t.Fatal("the ZIP waits for the lock without a limit")
	}
	if h, _ := e.srv.Store.DB().Exports("acme", 1); len(h) != 1 || h[0].OK || !strings.Contains(h[0].Error, "the engagement is busy") {
		t.Errorf("history %+v", h)
	}
}

// After the wait the answer has its whole time again: the deadline set at the
// start of the request may be nearly over by then. While the ZIP is built there
// is none, as gigabytes of evidence take their time.
func TestFullZipDeadlineStartsAfterTheWait(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	e.srv.Export.Timeout = time.Minute
	unlock := sync.OnceFunc(e.srv.Store.LockEngagement("acme"))
	defer unlock()
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		e.h.ServeHTTP(rec, e.fullZip(context.Background()))
		done <- rec.ResponseRecorder
	}()
	e.waitsForAcme(t, done)
	free := time.Now()
	unlock()
	if r := <-done; r.Code != 200 {
		t.Fatalf("full %d", r.Code)
	}
	if n := len(rec.deadlines); n < 3 || !rec.deadlines[1].IsZero() || rec.deadlines[n-1].Before(free.Add(90*time.Second)) {
		t.Fatalf("the lock was free at %s, the deadlines are %v", free, rec.deadlines)
	}
}

// onDeadline is a response that calls itself at each write deadline set on it.
type onDeadline struct {
	*httptest.ResponseRecorder
	call func()
}

func (o *onDeadline) SetWriteDeadline(time.Time) error { o.call(); return nil }

// The lock is held until the copy is made: a save that comes meanwhile waits,
// and is not in the ZIP.
func TestFullZipKeepsTheLockWhileItCopies(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	repo, err := e.srv.Store.EngRepo("acme")
	if err != nil {
		t.Fatal(err)
	}
	// .git is copied before the findings: a large file there gives a save time
	pad := make([]byte, 8<<20)
	rand.Read(pad)
	if err := os.WriteFile(filepath.Join(repo.Dir, ".git", "pad"), pad, 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(repo.Dir, "findings", fdir, "finding.md")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// the request sets one deadline as it starts and lifts it after its wait:
	// the save comes then, right before the copy. Others come as it is sent
	saved, calls, held := make(chan error, 1), 0, false
	rec := &onDeadline{httptest.NewRecorder(), func() {
		if calls++; calls != 2 {
			return
		}
		for _, l := range e.srv.Store.LockStates() {
			held = held || l.Eng == "acme" && l.Held > 0
		}
		go func() {
			defer e.srv.Store.LockEngagement("acme")()
			saved <- os.WriteFile(file, []byte("saved meanwhile"), 0o600)
		}()
	}}
	e.h.ServeHTTP(rec, e.fullZip(context.Background()))
	if rec.Code != 200 || calls < 2 || !held {
		t.Fatalf("full %d, %d deadlines, the lock was held before the copy: %v", rec.Code, calls, held)
	}
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	f, err := zr.Open("acme/findings/" + fdir + "/finding.md")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, before) {
		t.Fatalf("the finding in the ZIP: %v\n%s", err, got)
	}
}

// A copy that fails gives the lock back: saves in the engagement go on.
func TestFullZipThatFailsGivesTheLockBack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("no file is closed to this account")
	}
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	repo, err := e.srv.Store.EngRepo("acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo.Dir, "closed.txt"), []byte("x"), 0); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"download": {"full"}, "finding": {fdir}}, nil)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "export failed: ") {
		t.Fatalf("a ZIP of a file it cannot read: %d", rec.Code)
	}
	if l := e.srv.Store.LockStates(); len(l) != 0 {
		t.Fatalf("the failed ZIP left a lock held: %+v", l)
	}
}

func zipList(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("not a zip: %v", err)
	}
	var out []string
	for _, f := range zr.File {
		out = append(out, f.Name)
	}
	return strings.Join(out, " ")
}

// Only complete and reported findings are exported, never withdrawn ones.
func TestExportPicksComplete(t *testing.T) {
	e := setupSerial(t)
	e.exporters(t, fakePandoc)
	rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"download": {"docx"}, "finding": {fdir}}, nil)
	if rec.Code != http.StatusBadRequest || rec.Header().Get("Content-Disposition") != "" || !strings.Contains(rec.Body.String(), "F-001 is draft") {
		t.Fatalf("draft exported: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", fpath+"/action/withdraw", url.Values{"reason": {"duplicate"}, "wtype": {"other"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("withdraw code %d", rec.Code)
	}
	if b := e.do(t, "dora", "GET", "/e/acme/export", nil, nil).Body.String(); strings.Contains(b, "pick-F-001-sql-injection") {
		t.Fatal("withdrawn finding offered for export")
	}
	rec = e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"docx"}, "finding": {fdir}}, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("withdrawn export code %d", rec.Code)
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"docx"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("a send of nothing: %d", rec.Code)
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"nope"}, "finding": {fdir}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown destination: %d", rec.Code)
	}
}

// Every finished finding is ticked at first, also one that is reported and a
// colleague's: a report made with the page as it opens lacks none.
func TestExportTicksEveryFinished(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	if err := e.srv.Store.Transition("acme", f2, workflow.Report, "", wDora); err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{"dora", "alice"} {
		b := e.do(t, user, "GET", "/e/acme/export", nil, nil).Body.String()
		wantAll(t, user, b, `id="pick-`+fdir+`" checked`, `id="pick-`+f2+`" checked`, `data-of="2">2 of 2</span>`)
	}
	// a box in the head ticks them all; the withdrawn ones have none
	b := e.do(t, "dora", "GET", "/e/acme/export", nil, nil).Body.String()
	const every = `<th class="c-pick"><input type="checkbox" data-pick-every aria-label="Select all"`
	wantAll(t, "all ticked", b, every+" checked>")
	if strings.Contains(withdrawnPanel(t, b), "data-pick-every") {
		t.Error("the withdrawn findings can be ticked all at once")
	}
	b = e.do(t, "dora", "GET", "/e/acme/export?finding="+fdir, nil, nil).Body.String()
	wantAll(t, "one ticked", b, every+">", ">1 of 2</span>")
	js := e.do(t, "dora", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", js, "querySelectorAll('tbody input[type=checkbox]:not(:disabled)').forEach(function (c) { c.checked = to; });")
	// the Issue page says of how many
	b = e.do(t, "dora", "GET", "/e/acme/export/issue?finding="+fdir, nil, nil).Body.String()
	wantAll(t, "the Issue page", b, `<span class="flabel">Findings</span><span class="fvalue mono">1 of 2</span>`)
}

// With everything ticked a service gets what it takes and the sender may
// send, and the result lists it. With other ticks, and for a file, which
// would lack a finding without a word, the finding that does not fit is named.
func TestExportSendWithAllTicked(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t) // bob's
	e.exporters(t, fakePandoc)
	j := e.jira(t, true)
	all := []string{fdir, f2}
	if rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"dest": {"docx"}, "finding": all}, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "F-002: only") {
		t.Fatalf("a file without a colleague's finding: %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {f2}}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("a colleague's finding, ticked alone: %d", rec.Code)
	}
	page := e.follow(t, "alice", e.do(t, "alice", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": all}, nil))
	if !strings.Contains(page, "1 of 1 · 1 reported") || strings.Join(j.writes, " ") != "POST" {
		t.Fatalf("alice's send wrote %v", j.writes)
	}
	if e.status(t) != "reported" || e.statusOf(t, "acme", f2) != "complete" {
		t.Fatal("not alice's finding alone was sent")
	}
	// one that went back since the page was opened is named, not left out
	back, err := e.srv.Store.CreateFinding("acme", "Draft one", gitrepo.Author{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {back.Dir, fdir, f2}}, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "F-003 is draft") || len(j.writes) != 1 {
		t.Fatalf("a send with a draft: %d, wrote %v", rec.Code, j.writes)
	}
	// F-001 is reported now, and this Jira takes complete ones
	page = e.follow(t, "dora", e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": all}, nil))
	if !strings.Contains(page, "1 of 1 · 1 reported") || strings.Join(j.writes, " ") != "POST POST" {
		t.Fatalf("dora's send wrote %v", j.writes)
	}
	// nothing is left that fits: refused by name, with what this one takes, and
	// nothing sent
	rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": all}, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "F-001 is reported; the destination takes complete</p>") || len(j.writes) != 2 {
		t.Fatalf("a send of nothing: %d, wrote %v", rec.Code, j.writes)
	}
}

// A file destination: the sender (a pentester here) gets the file, and the
// findings sent are marked reported because the destination says so.
func TestExportSendFile(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	link := jobDownload(t, e.made(t, "alice", "dest", "docx"))
	if e.status(t) != "reported" || !strings.Contains(e.events(t), "alice:report") {
		t.Fatalf("not reported: %s / %s", e.status(t), e.events(t))
	}
	// only what was sent
	if e.statusOf(t, "acme", f2) != "complete" {
		t.Fatal("unsent finding marked")
	}
	if rec := e.do(t, "bob", "GET", link, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("other user downloaded: %d", rec.Code)
	}
	dl := e.do(t, "alice", "GET", link, nil, nil)
	if dl.Code != 200 || !strings.Contains(dl.Header().Get("Content-Disposition"), `filename="acme.docx"`) || !strings.Contains(dl.Body.String(), `<span class="rp-fid">1</span> <span class="rp-ftitle">SQL injection</span>`) {
		t.Fatalf("download code %d headers %v\n%s", dl.Code, dl.Header(), dl.Body.String())
	}
	// a file pandoc does not make is there at once, on the result page;
	// mark_reported: false marks nothing
	page := e.follow(t, "dora", e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"confluence"}, "finding": {f2}}, nil))
	if !strings.Contains(page, "1 of 1 · 0 reported") || !strings.Contains(between(page, `class="panel compact result`, "</section>"), "acme.html") {
		t.Fatalf("result page:\n%s", between(page, `class="panel compact result`, "</section>"))
	}
	if rec := e.do(t, "dora", "GET", jobDownload(t, page), nil, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Missing HSTS") {
		t.Fatalf("the result page's file: %d", rec.Code)
	}
	if e.statusOf(t, "acme", f2) != "complete" {
		t.Fatal("mark_reported false marked")
	}
}

// Each finding goes to Jira with its author's own key when there is one,
// otherwise the server's; the history says which.
func TestExportSendAsAuthor(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	f2 := e.secondComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, true)
	if rec := e.do(t, "alice", "POST", "/settings/connections", url.Values{"service": {"jira@" + j.host()}, "key": {"alice@acme:ownkey"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("key %d", rec.Code)
	}
	b := e.do(t, "dora", "GET", "/e/acme/export", nil, nil).Body.String()
	if !strings.Contains(b, `name="dest" value="jira"`) || !strings.Contains(b, "own key") || !strings.Contains(b, "server key") {
		t.Fatalf("page:\n%s", b)
	}
	page := e.follow(t, "dora", e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {fdir, f2}}, nil))
	if strings.Join(j.users, " ") != "alice@acme:ownkey bot:srvkey5c2e" {
		t.Fatalf("logins %v", j.users)
	}
	if !strings.Contains(page, "/browse/PEN-1") || !strings.Contains(page, "own key") || !strings.Contains(page, "server key") {
		t.Fatalf("result:\n%s", page)
	}
	h, _ := e.srv.Store.DB().Exports("acme", 1)
	if len(h) != 1 || !h[0].OK || h[0].Destination != "jira" || h[0].SentAs != "alice, server" || !strings.HasSuffix(h[0].URL, "/browse/PEN-1") {
		t.Fatalf("history %+v", h)
	}
	items := itemsOf(h[0])
	if len(items) != 2 || items[0].SentAs != "alice" || items[1].SentAs != "server" || !items[0].Marked || !items[1].Marked {
		t.Fatalf("items %+v", items)
	}
	if e.status(t) != "reported" || e.statusOf(t, "acme", f2) != "reported" {
		t.Fatal("not marked")
	}
	// the setup table shows the server key by its ending only
	b = e.do(t, "dora", "GET", "/e/acme/export/setup", nil, nil).Body.String()
	if !strings.Contains(b, "…5c2e") || strings.Contains(b, "srvkey") {
		t.Fatalf("setup:\n%s", b)
	}
}

// A failed send is recorded with its error, marks nothing and can be
// retried from the history.
func TestExportRetry(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, true)
	j.fail = true
	page := e.follow(t, "alice", e.do(t, "alice", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {fdir}}, nil))
	if !strings.Contains(page, "jira is down") || !strings.Contains(page, `tag bad`) {
		t.Fatalf("failure not shown:\n%s", page)
	}
	if e.status(t) != "complete" {
		t.Fatal("marked after failure")
	}
	h, _ := e.srv.Store.DB().Exports("acme", 1)
	if len(h) != 1 || h[0].OK || !strings.Contains(h[0].Error, "jira is down") {
		t.Fatalf("history %+v", h)
	}
	retry := "/e/acme/export/history/" + itoa(h[0].ID) + "/retry"
	if !strings.Contains(page, `action="`+retry+`"`) {
		t.Fatalf("no retry:\n%s", page)
	}
	// someone else's engagement history can't be retried from here
	if rec := e.do(t, "alice", "POST", "/e/other/export/history/"+itoa(h[0].ID)+"/retry", url.Values{}, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("other engagement: %d", rec.Code)
	}
	j.fail = false
	page = e.follow(t, "alice", e.do(t, "alice", "POST", retry, url.Values{}, nil))
	if !strings.Contains(page, "/browse/PEN-1") || e.status(t) != "reported" {
		t.Fatalf("retry:\n%s", page)
	}
	if h, _ := e.srv.Store.DB().Exports("acme", 5); len(h) != 2 || !h[0].OK {
		t.Fatalf("history %+v", h)
	}
	// a successful send has nothing to retry
	h, _ = e.srv.Store.DB().Exports("acme", 1)
	if rec := e.do(t, "alice", "POST", "/e/acme/export/history/"+itoa(h[0].ID)+"/retry", url.Values{}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("retry of a success: %d", rec.Code)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// An archived engagement can't send (the slot stays), downloads still work.
func TestExportArchived(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "dora", "GET", "/e/acme/export", nil, nil).Body.String()
	if !regexp.MustCompile(`name="dest" value="docx" disabled`).MatchString(b) {
		t.Fatalf("send enabled:\n%s", b)
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"docx"}, "finding": {fdir}}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("archived send %d", rec.Code)
	}
	jobDownload(t, e.made(t, "dora", "download", "docx"))
	if rec := e.do(t, "dora", "POST", "/e/acme/export", url.Values{"download": {"zip"}, "finding": {fdir}}, nil); rec.Code != 200 {
		t.Fatalf("archived download %d", rec.Code)
	}
}

// Every button on the export pages has a fixed width.
func TestExportFixedWidths(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, true)
	j.fail = true
	e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {fdir}}, nil)
	h, _ := e.srv.Store.DB().Exports("acme", 1)
	e.brands(t, map[string]string{"acme.yaml": acmeBrand})
	e.destFile(t, "data.yaml", "name: Data\ntype: data\nformat: csv\n")
	btn := regexp.MustCompile(`class="btn ([^"]*)"`)
	width := regexp.MustCompile(`\b(w\d+|icon)\b`)
	for _, path := range []string{"/e/acme/export?sent=" + itoa(h[0].ID), "/e/acme/export/preview?finding=" + fdir, "/e/acme/export/setup", "/e/acme/export/setup?edit=jira", "/e/acme/export/setup?edit=data",
		"/e/acme/export/brands", "/e/acme/export/brands?edit=acme", "/e/acme/export/issue?finding=" + fdir} {
		b := e.do(t, "dora", "GET", path, nil, nil).Body.String()
		b = regexp.MustCompile(`(?s)<noscript>.*?</noscript>`).ReplaceAllString(b, "") // the layout's no-JS fallback
		ms := btn.FindAllStringSubmatch(b, -1)
		if len(ms) < 3 {
			t.Fatalf("%s: %d buttons", path, len(ms))
		}
		for _, m := range ms {
			if !width.MatchString(m[1]) {
				t.Errorf("%s: button without a fixed width: %q", path, m[0])
			}
		}
		if strings.Contains(b, "style=") || strings.Contains(b, "min-width") {
			t.Errorf("%s: inline style", path)
		}
	}
	// no pandoc: the PDF button stays, disabled
	e.srv.Export.PandocPath = ""
	b := e.do(t, "dora", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil).Body.String()
	if !strings.Contains(b, `name="download" value="pdf" disabled`) {
		t.Fatal("PDF without pandoc")
	}
}

func TestExportPreview(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	b := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil).Body.String()
	for _, want := range []string{`<div class="rp-cover">`, "SQL injection", `href="#rp-summary"`, `href="#rp-F-001"`, `name="download" value="pdf"`, `<h2>Contents</h2><span class="badge">1</span>`} {
		if !strings.Contains(b, want) {
			t.Errorf("preview lacks %q", want)
		}
	}
	// the list beside the report tells which finding the client's number is
	f2 := e.secondComplete(t)
	b = e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+f2+"&finding="+fdir, nil, nil).Body.String()
	wantAll(t, "the contents beside the report", between(b, `aria-label="Report contents"`, "</nav>"),
		`href="#rp-F-001"><span class="mono tocn">1</span><span class="clip" title="SQL injection">SQL injection</span><span class="tocid">F-001</span></a>`,
		`href="#rp-F-002"><span class="mono tocn">2</span><span class="clip" title="Missing HSTS">Missing HSTS</span><span class="tocid">F-002</span></a>`)
	if strings.Contains(b, "style=") {
		t.Fatal("inline style")
	}
	if rec := e.do(t, "alice", "GET", "/e/acme/export/preview", nil, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty preview %d", rec.Code)
	}
}

// A finding named twice in the request (by folder or by ID) is in the
// report once (backlog, M8).
func TestExportPickedOnce(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	b := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir+"&finding="+fdir+"&finding=F-001", nil, nil).Body.String()
	if n := strings.Count(b, `id="rp-F-001"`); n != 1 || !strings.Contains(b, `<h2>Contents</h2><span class="badge">1</span>`) {
		t.Fatalf("the finding is in the report %d times", n)
	}
}

// The preview shows the report as it is exported, so it is light whatever
// the user's theme is: its container sets the light tokens for its subtree.
func TestExportPreviewIsLight(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	for _, theme := range []string{"", "light", "dark"} {
		if err := e.srv.Store.DB().SetTheme("alice", theme); err != nil {
			t.Fatal(err)
		}
		b := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil).Body.String()
		page := `<html lang="en" data-theme="` + theme + `"`
		if theme == "" {
			page = `<html lang="en" data-theme=`
		}
		if strings.Contains(b, page) != (theme != "") {
			t.Errorf("theme %q: the page does not have the user's theme", theme)
		}
		if !strings.Contains(b, `<div class="paper preview-doc" data-theme="light">`) {
			t.Errorf("theme %q: the preview's container is not light", theme)
		}
	}
	// The preview has every light token with its value, and the subtree's text
	// colour is computed again from the light token (body's is inherited
	// already computed, in the user's theme).
	css := styleSheet(t)
	css.want(t, ":root", "color-scheme: light")
	for _, r := range css.rules {
		if r.at != "" || !slices.Contains(r.sels, ":root") {
			continue
		}
		for _, d := range r.decls {
			light, _ := css.decl(":root", d.prop)
			css.want(t, `.preview-doc[data-theme="light"]`, d.prop+": "+light)
		}
	}
	css.want(t, ".preview-doc", "color: var(--text)")
}

// The report's colours (PDF and Word) are the preview's light ones: each
// severity's tag (fill and text), cover bar segment and finding-head bar
// (from export.StyleOf), and every colour the PDF template defines. Of a
// selector's rules the last value is compared, and no shorthand or longhand
// after it may change the colour.
func TestReportSeveritiesMatchPreview(t *testing.T) {
	css := styleSheet(t)
	light := func(token string) string {
		v, _ := css.decl(":root", token)
		return v
	}
	same := func(token, hex string) bool { return strings.EqualFold(light(token), "#"+hex) }
	// token is the token sel's prop is set to: before and var(…), no more.
	token := func(sel, prop, before string) string {
		t.Helper()
		v := css.value(t, sel, prop)
		m := regexp.MustCompile(`^` + regexp.QuoteMeta(before) + `var\((--[\w-]+)\)$`).FindStringSubmatch(v)
		if m == nil {
			t.Fatalf("%s has %s: %q, want %svar(…)", sel, prop, v, before)
		}
		return m[1]
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		want := export.StyleOf(sev)
		if bg, fg := token(".tag.sev-"+sev, "background", ""), token(".tag.sev-"+sev, "color", ""); !same(bg, want.BG) || !same(fg, want.FG) {
			t.Errorf("%s tag: the preview has %s on %s, the report #%s on #%s", sev, fg, bg, want.FG, want.BG)
		}
		if fill, bg := token(".seg-"+sev, "fill", ""), token(".seg-"+sev, "background", ""); !same(fill, want.BG) || !same(bg, want.BG) {
			t.Errorf("%s cover bar: the preview has %s and %s, the report #%s", sev, fill, bg, want.BG)
		}
		var bar string
		if sev == "info" { // the head's own border, no rule of its own
			bar = token(".rp-fhead", "border-left", "calc(2 * var(--mm)) solid ")
		} else {
			bar = token(".rp-fhead.sevbar-"+sev, "border-left-color", "")
		}
		if !same(bar, want.BG) {
			t.Errorf("%s finding head: the preview has %s, the report #%s", sev, bar, want.BG)
		}
	}
	latex, err := os.ReadFile(filepath.Join("..", "export", "pdf", "report.latex"))
	if err != nil {
		t.Fatal(err)
	}
	pdf := map[string]string{"yarsnavy": "--navy", "yarsorange": "--accent", "yarsmuted": "--muted", "yarsline": "--line",
		"yarspanel": "--panel", "yarshead": "--head-text", "yarsfaint": "--cover-faint", "yarsrule": "--head-field-line"}
	defs := regexp.MustCompile(`\\definecolor\{(\w+)\}\{HTML\}\{([0-9A-Fa-f]{6})\}`).FindAllStringSubmatch(string(latex), -1)
	if len(defs) != len(pdf) {
		t.Errorf("the PDF template defines %d colours, the test knows %d", len(defs), len(pdf))
	}
	for _, d := range defs {
		if token, ok := pdf[d[1]]; !ok || !same(token, d[2]) {
			t.Errorf("PDF colour %s is #%s; the preview's %s is %s", d[1], d[2], token, light(token))
		}
	}
}

// Destinations are edited by directors, written to .yars/exporters and
// committed to the main repository; a file export.Load refuses is not saved.
func TestExportSetup(t *testing.T) {
	e := setupSerial(t)
	e.exporters(t, fakePandoc)
	if rec := e.do(t, "alice", "GET", "/e/acme/export/setup", nil, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("pentester setup %d", rec.Code)
	}
	if rec := e.do(t, "alice", "POST", "/e/acme/export/setup", url.Values{"id": {"x"}, "type": {"pandoc"}, "format": {"docx"}}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("pentester save %d", rec.Code)
	}
	b := e.do(t, "dora", "GET", "/e/acme/export/setup", nil, nil).Body.String()
	for _, want := range []string{">Destination</th>", ">Kind</th>", ">Server key</th>", ">Marks reported</th>", "Client report (DOCX)", `href="/e/acme/export/setup?edit=docx"`, `<td class="mono">—</td>`} {
		if !strings.Contains(b, want) {
			t.Errorf("setup lacks %q", want)
		}
	}
	form := url.Values{"new": {"1"}, "id": {"jira"}, "name": {"Jira PEN"}, "type": {"jira"}, "base_url": {"https://jira.acme.com"}, "project": {"PEN"},
		"issue_type": {"Task"}, "user_env": {"JIRA_USER"}, "token_env": {"JIRA_TOKEN"}, "status": {"complete"}, "mark_reported": {"1"}}
	bad := url.Values{}
	for k, v := range form {
		bad[k] = v
	}
	bad.Del("project")
	if rec := e.do(t, "dora", "POST", "/e/acme/export/setup", bad, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "project") {
		t.Fatalf("invalid saved: %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(e.srv.Export.Dir, "jira.yaml")); err == nil {
		t.Fatal("invalid file left")
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/export/setup", form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("save %d:\n%s", rec.Code, rec.Body.String())
	}
	es, errs := export.Load(e.srv.Export.Dir)
	var j *export.Exporter
	for i := range es {
		if es[i].ID == "jira" {
			j = &es[i]
		}
	}
	if len(errs) != 0 || j == nil || j.Name != "Jira PEN" || j.Jira.Project != "PEN" || j.Jira.IssueType != "Task" || !j.Marks() {
		t.Fatalf("saved %+v %v", j, errs)
	}
	out := testgit.Run(t, e.dir, "log", "-1", "--format=%an|%s", "--", ".yars/exporters/jira.yaml")
	if !strings.HasPrefix(out, "dora|exporters: save jira") {
		t.Fatalf("commit %q", out)
	}
	// a new destination can't take an existing id
	if rec := e.do(t, "dora", "POST", "/e/acme/export/setup", form, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate id: %d", rec.Code)
	}
	// edit: no longer marks reported
	form.Del("new")
	form.Del("mark_reported")
	if rec := e.do(t, "dora", "POST", "/e/acme/export/setup", form, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("edit %d", rec.Code)
	}
	es, _ = export.Load(e.srv.Export.Dir)
	for _, x := range es {
		if x.ID == "jira" && x.Marks() {
			t.Fatal("mark_reported not cleared")
		}
	}
	if b := e.do(t, "dora", "GET", "/e/acme/export/setup?edit=jira", nil, nil).Body.String(); !strings.Contains(b, `value="https://jira.acme.com"`) || !strings.Contains(b, ">Delete</button>") {
		t.Fatalf("editor:\n%s", b)
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/export/setup/delete", url.Values{"id": {"jira"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(e.srv.Export.Dir, "jira.yaml")); err == nil {
		t.Fatal("not deleted")
	}
	if rec := e.do(t, "dora", "POST", "/e/acme/export/setup", url.Values{"new": {"1"}, "id": {"../x"}, "name": {"x"}, "type": {"pandoc"}, "format": {"docx"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad id: %d", rec.Code)
	}
}

func TestExportEmbedsOnlyAttachments(t *testing.T) {
	e := setupSerial(t)
	e.exporters(t, fakePandoc)
	att := filepath.Join(e.dir, "engagements", "acme", "findings", fdir, "attachments")
	os.MkdirAll(att, 0o755)
	shot := testPNG(t, color.White)
	os.WriteFile(filepath.Join(att, "shot.png"), shot, 0o644)
	e.srv.Store.UpdateSection("acme", fdir, "Impact", "![s](attachments/shot.png) ![x](/etc/hostname)", "", e.authorOf(wAlice))
	e.toComplete(t)
	page := e.follow(t, "alice", e.do(t, "alice", "POST", "/e/acme/export", url.Values{"dest": {"confluence"}, "finding": {fdir}}, nil))
	rec := e.do(t, "alice", "GET", jobDownload(t, page), nil, nil)
	if b := rec.Body.String(); rec.Code != 200 || !strings.Contains(b, "data:image/png;base64,"+base64.StdEncoding.EncodeToString(shot)) || strings.Contains(b, "/etc/hostname\"") {
		t.Fatalf("report %d:\n%s", rec.Code, b)
	}
}

// An export made in its request (a service, a script) may run longer than the
// server's write timeout (the exporter's own limit is longer): the export
// request lifts it, so its answer arrives.
func TestExportOutlivesWriteTimeout(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	os.WriteFile(filepath.Join(e.srv.Export.Dir, "slow.sh"), []byte("#!/bin/sh\nsleep 1\ncat\n"), 0o755)
	os.WriteFile(filepath.Join(e.srv.Export.Dir, "slow.yaml"), []byte("name: Slow\ntype: script\nscript: slow.sh\nextension: txt\n"), 0o644)
	hs := e.srv.HTTPServer("127.0.0.1:0")
	hs.WriteTimeout = 300 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	req, _ := http.NewRequest("POST", "http://"+ln.Addr().String()+"/e/acme/export",
		strings.NewReader(url.Values{"dest": {"slow"}, "finding": {fdir}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["alice"]})
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if to := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || !strings.Contains(to, "&dl=") {
		t.Fatalf("code %d, to %q", resp.StatusCode, to)
	}
	// other requests keep the timeout
	if hs.WriteTimeout != 300*time.Millisecond {
		t.Fatal("server timeout changed")
	}
}

func TestExportFailureMarksNothing(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, "#!/bin/sh\necho 'pandoc: boom' >&2\nexit 1\n")
	// the job fails with pandoc's words, in its slot
	for _, c := range [][2]string{{"dest", "docx"}, {"download", "pdf"}} {
		if slot := e.made(t, "dora", c[0], c[1]); !strings.Contains(slot, ">failed</span>") || !strings.Contains(slot, "boom") || strings.Contains(slot, "/export/download/") {
			t.Fatalf("the slot of %s:\n%s", c[1], slot)
		}
		if e.status(t) != "complete" {
			t.Fatal("marked after failure")
		}
	}
	h, _ := e.srv.Store.DB().Exports("acme", 1)
	if len(h) != 1 || h[0].OK || h[0].Destination != "download:pdf" {
		t.Fatalf("history %+v", h)
	}
}

// host is the stub's host as its destination names it.
func (j *jiraStub) host() string {
	u, _ := url.Parse(strings.Replace(j.srv.URL, "127.0.0.1", "localhost", 1))
	return u.Host
}

func (j *jiraStub) lastUser() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.users) == 0 {
		return ""
	}
	return j.users[len(j.users)-1]
}

// A personal key is kept for one service host and sent only there: another
// destination of the same service gets the server's key, and a key bound to
// no host (stored before keys had hosts) is never sent.
func TestExportKeyBoundToHost(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	client := e.jira(t, false)
	if err := os.Rename(filepath.Join(e.srv.Export.Dir, "jira.yaml"), filepath.Join(e.srv.Export.Dir, "client.yaml")); err != nil {
		t.Fatal(err)
	}
	firm := e.jira(t, false)
	send := func(dest string) {
		t.Helper()
		e.follow(t, "dora", e.do(t, "dora", "POST", "/e/acme/export", url.Values{"dest": {dest}, "finding": {fdir}}, nil))
	}
	// a key stored for the service alone
	box, err := e.srv.secrets()
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := box.Encrypt("alice@acme:legacy")
	if err := e.srv.Store.DB().SetConnection("alice", "jira", enc); err != nil {
		t.Fatal(err)
	}
	send("jira")
	if u := firm.lastUser(); u != "bot:srvkey5c2e" {
		t.Fatalf("unbound key sent: %s", u)
	}
	// a key for the firm's Jira
	svc := "jira@" + firm.host()
	if rec := e.do(t, "alice", "POST", "/settings/connections", url.Values{"service": {svc}, "key": {"alice@acme:ownkey"}}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("key %d:\n%s", rec.Code, rec.Body.String())
	}
	if b := e.do(t, "alice", "GET", "/settings", nil, nil).Body.String(); !strings.Contains(b, `id="conn-`+svc+`"`) || !strings.Contains(b, firm.host()) || !strings.Contains(b, client.host()) {
		t.Fatalf("settings:\n%s", b)
	}
	send("client")
	if u := client.lastUser(); u != "bot:srvkey5c2e" {
		t.Fatalf("firm key sent to the client's Jira: %s", u)
	}
	send("jira")
	if u := firm.lastUser(); u != "alice@acme:ownkey" {
		t.Fatalf("own key not used at its host: %s", u)
	}
	// keys only for the hosts of destinations
	if rec := e.do(t, "alice", "POST", "/settings/connections", url.Values{"service": {"jira@evil.example"}, "key": {"x"}}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown host %d", rec.Code)
	}
	// the unbound key can still be removed
	if rec := e.do(t, "alice", "POST", "/settings/connections/jira/remove", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("remove %d", rec.Code)
	}
	if _, ok, _ := e.srv.Store.DB().Connection("alice", "jira"); ok {
		t.Fatal("unbound key not removed")
	}
}

// A failed send is retried once: after its retry the old row offers no
// Retry and refuses one, so its findings are never sent twice.
func TestExportRetryOnce(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	j := e.jira(t, false)
	j.fail = true
	e.follow(t, "alice", e.do(t, "alice", "POST", "/e/acme/export", url.Values{"dest": {"jira"}, "finding": {fdir}}, nil))
	h, _ := e.srv.Store.DB().Exports("acme", 1)
	first := itoa(h[0].ID)
	retry := "/e/acme/export/history/" + first + "/retry"
	j.fail = false
	e.follow(t, "alice", e.do(t, "alice", "POST", retry, url.Values{}, nil))
	if rec := e.do(t, "alice", "POST", retry, url.Values{}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("second retry %d", rec.Code)
	}
	if strings.Join(j.writes, " ") != "POST" {
		t.Fatalf("sent again: %v", j.writes)
	}
	b := e.do(t, "alice", "GET", "/e/acme/export?sent="+first, nil, nil).Body.String()
	if strings.Contains(b, `action="`+retry+`"`) || strings.Contains(b, `formaction="`+retry+`"`) {
		t.Fatalf("old row still retries:\n%s", b)
	}
}

// What the team wrote in the Report tab is in the exported report.
func TestExportIncludesReportTab(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	if err := e.srv.Store.UpdateReportSection("acme", "Executive summary", "Two **critical** issues.", "", e.authorOf(wAlice)); err != nil {
		t.Fatal(err)
	}
	b := e.do(t, "alice", "GET", "/e/acme/export/preview?finding="+fdir, nil, nil).Body.String()
	if !strings.Contains(b, "Two <strong>critical</strong> issues.") {
		t.Fatalf("preview lacks the executive summary:\n%s", b)
	}
}

// The export Findings panel has its head before its table (reading and
// keyboard order), with the ticked count rendered by the server.
func TestExportPickHeadFirst(t *testing.T) {
	e := setup(t)
	b := e.do(t, "dora", "GET", "/e/acme/export", nil, nil).Body.String()
	panel := between(b, `<section class="panel compact pickpanel">`, "</section>")
	head, table := strings.Index(panel, `class="panelhead"`), strings.Index(panel, "<table")
	if head < 0 || table < 0 || head > table {
		t.Fatalf("pick panel order:\n%s", panel)
	}
	if !regexp.MustCompile(`class="mono selof" data-of="\d+">\d+ of \d+</span>`).MatchString(panel) {
		t.Fatalf("no count in the head:\n%s", panel)
	}
	// the head is not moved by CSS order
	css := styleSheet(t)
	for _, sel := range css.selectorsWith(".pickpanel > .panelhead") {
		css.never(t, sel, "order")
	}
	// boxes restored by the browser (reload, back/forward) are recounted
	js := e.do(t, "dora", "GET", staticPrefix()+"/app.js", nil, nil).Body.String()
	for _, want := range []string{"addEventListener('DOMContentLoaded', yarsPickCountAll)", "addEventListener('pageshow', yarsPickCountAll)", "addEventListener('htmx:afterSettle', yarsPickCountAll)"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
}
