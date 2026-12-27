package main

import (
	"bytes"
	"encoding/json"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/store"
)

// wiki is a Confluence that, as the real one, takes one page of a title and
// has no search: a push must know its page.
type wiki struct {
	mu     sync.Mutex
	titles map[string]string // page id → title
	vers   map[string]int
	calls  []string
	// failUpload: an attachment upload is answered 502
	failUpload bool
}

func (w *wiki) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls = append(w.calls, r.Method+" "+r.URL.Path)
	id := strings.TrimPrefix(r.URL.Path, "/rest/api/content/")
	answer := func(id string) {
		json.NewEncoder(rw).Encode(map[string]any{"id": id, "version": map[string]int{"number": w.vers[id]}, "space": map[string]string{"key": "S"},
			"_links": map[string]string{"base": "https://w", "webui": "/p/" + id}})
	}
	var body struct{ Title string }
	json.NewDecoder(r.Body).Decode(&body)
	switch {
	case strings.HasSuffix(id, "/child/attachment"):
		if r.Method == "POST" && w.failUpload {
			rw.WriteHeader(502)
			return
		}
		io.WriteString(rw, `{"results":[]}`)
	case r.Method == "POST" && r.URL.Path == "/rest/api/content":
		for _, t := range w.titles {
			if t == body.Title {
				rw.WriteHeader(400)
				io.WriteString(rw, `{"message":"A page with this title already exists"}`)
				return
			}
		}
		id := strconv.Itoa(len(w.titles) + 1)
		w.titles[id], w.vers[id] = body.Title, 1
		answer(id)
	case r.Method == "GET" && w.titles[id] != "":
		answer(id)
	case r.Method == "PUT" && w.titles[id] != "":
		w.titles[id] = body.Title
		w.vers[id]++
		answer(id)
	default: // a search by title among them
		rw.WriteHeader(404)
		io.WriteString(rw, `{"message":"No content found"}`)
	}
}

// A first push of a finding with a picture makes the page, then the upload
// fails. The page is remembered all the same: the next run fills it, where a
// second page of the title would be refused.
func TestExportCLIRemembersThePageOfAFailedPush(t *testing.T) {
	dir := exportFixture(t)
	d := openDB(t, dir)
	repo, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(repo, config.Default(), d)
	dora := config.User{Username: "dora", Role: "director"}
	var shot bytes.Buffer
	if err := png.Encode(&shot, image.NewRGBA(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatal(err)
	}
	const fdir = "F-002-open-redirect"
	if _, err := st.AddAttachment("acme", fdir, "shot.png", shot.Bytes(), dora); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", fdir, "Impact", "![shot](attachments/shot.png)", "", dora); err != nil {
		t.Fatal(err)
	}
	if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-002", db.State{Status: "complete"}) }); err != nil {
		t.Fatal(err)
	}
	w := &wiki{titles: map[string]string{}, vers: map[string]int{}, failUpload: true}
	srv := httptest.NewServer(w)
	defer srv.Close()
	base := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	yaml := "name: Wiki\ntype: confluence\nconfluence:\n    base_url: " + base + "\n    space: S\n    user_env: CONFLUENCE_U\n    token_env: CONFLUENCE_T\n"
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "wiki.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFLUENCE_U", "bot")
	t.Setenv("CONFLUENCE_T", "tok")
	args := []string{"--data", dir, "--exporter", "wiki", "acme", "F-002"}
	var log bytes.Buffer
	if code, err := cmdExport(args, &log); code != 1 || err == nil || !strings.Contains(err.Error(), "upload") {
		t.Fatalf("the failed push: code %d, %v\n%s\ncalls %v", code, err, log.String(), w.calls)
	}
	if rm, ok, err := d.ExportRemote("wiki", "acme", "F-002"); err != nil || !ok || rm.RemoteID != "1" || rm.Target != base+" S" {
		t.Fatalf("the page the failed push made is not remembered: %+v %v %v", rm, ok, err)
	}
	w.failUpload = false
	log.Reset()
	if code, err := cmdExport(args, &log); code != 0 || err != nil || !strings.Contains(log.String(), "published: https://w/p/1") {
		t.Fatalf("the next run: code %d, %v\n%s\ncalls %v", code, err, log.String(), w.calls)
	}
	if len(w.titles) != 1 || w.vers["1"] != 2 {
		t.Fatalf("pages %v versions %v calls %v", w.titles, w.vers, w.calls)
	}
}

// tracker is a Jira of the project PEN: its issues, by label, and their files.
type tracker struct {
	mu         sync.Mutex
	keys       []string // "PEN-1" at 0
	labels     []string
	files      map[string][]string // "id name" of an issue
	calls      []string
	n          int
	failUpload string // the file name whose upload is answered 403
	onUpload   func()
}

func (k *tracker) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, r.Method+" "+strings.TrimPrefix(r.URL.Path, "/rest/api/2/"))
	key := strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/")
	switch {
	case r.URL.Path == "/rest/api/2/search":
		found := []map[string]string{}
		for i, l := range k.labels {
			if strings.Contains(r.URL.Query().Get("jql"), `"`+l+`"`) {
				found = append(found, map[string]string{"key": k.keys[i]})
			}
		}
		json.NewEncoder(rw).Encode(map[string]any{"issues": found})
	case r.Method == "POST" && r.URL.Path == "/rest/api/2/issue":
		var body struct{ Fields struct{ Labels []string } }
		json.NewDecoder(r.Body).Decode(&body)
		k.keys, k.labels = append(k.keys, "PEN-"+strconv.Itoa(len(k.keys)+1)), append(k.labels, body.Fields.Labels[0])
		json.NewEncoder(rw).Encode(map[string]string{"key": k.keys[len(k.keys)-1]})
	case r.Method == "PUT":
		rw.WriteHeader(204)
	case r.Method == "GET":
		l := []map[string]string{}
		for _, f := range k.files[key] {
			id, name, _ := strings.Cut(f, " ")
			l = append(l, map[string]string{"id": id, "filename": name})
		}
		status := map[string]any{"name": "In Progress", "statusCategory": map[string]string{"key": "indeterminate"}}
		json.NewEncoder(rw).Encode(map[string]any{"fields": map[string]any{"attachment": l, "status": status}})
	case r.Method == "POST":
		key = strings.TrimSuffix(key, "/attachments")
		_, fh, err := r.FormFile("file")
		if k.onUpload != nil {
			k.onUpload()
		}
		if err != nil || fh.Filename == k.failUpload {
			rw.WriteHeader(403)
			return
		}
		k.n++
		id := strconv.Itoa(k.n)
		k.files[key] = append(k.files[key], id+" "+fh.Filename)
		json.NewEncoder(rw).Encode([]map[string]string{{"id": id, "filename": fh.Filename}})
	default:
		rw.WriteHeader(404)
	}
}

// yars export to a Jira destination keeps what it uploaded where the website
// looks: a second run uploads nothing. Its findings go one by one, so the
// issue of one that arrived is remembered when a later one fails.
func TestCLIJiraStoresFiles(t *testing.T) {
	dir := exportFixture(t)
	d := openDB(t, dir)
	repo, err := gitrepo.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(repo, config.Default(), d)
	dora := config.User{Username: "dora", Role: "director"}
	var shot bytes.Buffer
	if err := png.Encode(&shot, image.NewRGBA(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatal(err)
	}
	const fdir = "F-002-open-redirect"
	if _, err := st.AddAttachment("acme", fdir, "shot.png", shot.Bytes(), dora); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSection("acme", fdir, "Impact", "![shot](attachments/shot.png)", "", dora); err != nil {
		t.Fatal(err)
	}
	if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-002", db.State{Status: "complete"}) }); err != nil {
		t.Fatal(err)
	}
	k := &tracker{files: map[string][]string{}}
	srv := httptest.NewServer(k)
	defer srv.Close()
	base := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	yaml := "name: Jira\ntype: jira\njira:\n    base_url: " + base + "\n    project: PEN\n    user_env: JIRA_U\n    token_env: JIRA_T\n    attachments: true\n"
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "jira.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JIRA_U", "bot")
	t.Setenv("JIRA_T", "tok")
	run := func(findings ...string) (int, string, error) {
		k.calls = nil
		var log bytes.Buffer
		code, err := cmdExport(append([]string{"--data", dir, "--exporter", "jira", "acme"}, findings...), &log)
		return code, log.String(), err
	}
	uploads := func() (n int) {
		for _, c := range k.calls {
			if strings.HasSuffix(c, "/attachments") {
				n++
			}
		}
		return n
	}
	// F-001 arrives, F-002's picture does not
	k.failUpload = "F-002-shot.png"
	stored := false // while F-002 is sent
	k.onUpload = func() { _, stored, _ = d.ExportRemote("jira", "acme", "F-001") }
	if code, log, err := run(); code != 1 || err == nil || !strings.Contains(err.Error(), "jira F-002 upload of F-002-shot.png failed") {
		t.Fatalf("a failing upload: code %d, %v\n%s\ncalls %v", code, err, log, k.calls)
	}
	for _, id := range []string{"F-001", "F-002"} {
		if rm, ok, err := d.ExportRemote("jira", "acme", id); err != nil || !ok || !strings.HasPrefix(rm.RemoteID, "PEN-") {
			t.Errorf("the issue of %s is not remembered: %+v %v %v", id, rm, ok, err)
		}
	}
	if !stored {
		t.Error("the issue of F-001 is not remembered before F-002 is sent")
	}
	files := d.ExportFiles("jira", base+" PEN", "acme")
	k.failUpload, k.onUpload = "", nil
	for i, want := range []int{1, 0} {
		code, log, err := run("F-002")
		if code != 0 || err != nil || !strings.HasPrefix(log, "published: "+base+"/browse/PEN-") || uploads() != want {
			t.Fatalf("run %d: code %d, %v\n%s\ncalls %v", i+1, code, err, log, k.calls)
		}
		if l, err := files.List("F-002"); err != nil || len(l) != 1 || l[0].Name != "F-002-shot.png" || l[0].RemoteID != "1" {
			t.Fatalf("run %d: remembered %+v %v", i+1, l, err)
		}
	}
	// both: a line with the address of each issue
	if code, log, err := run(); code != 0 || err != nil || len(k.keys) != 2 || log != "published: "+base+"/browse/"+k.keys[0]+"\npublished: "+base+"/browse/"+k.keys[1]+"\n" {
		t.Fatalf("both: code %d, %v\n%s\nissues %v", code, err, log, k.keys)
	}
}

// yars export to a Jira destination stores the status of the issue it sent,
// where the finding page reads it.
func TestCLIJiraStoresStatus(t *testing.T) {
	dir := exportFixture(t)
	d := openDB(t, dir)
	srv := httptest.NewServer(&tracker{files: map[string][]string{}})
	defer srv.Close()
	yaml := "name: Jira\ntype: jira\njira:\n    base_url: " + strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "\n    project: PEN\n    user_env: JIRA_U\n    token_env: JIRA_T\n"
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "jira.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JIRA_U", "bot")
	t.Setenv("JIRA_T", "tok")
	var log bytes.Buffer
	if code, err := cmdExport([]string{"--data", dir, "--exporter", "jira", "acme", "F-001"}, &log); code != 0 || err != nil {
		t.Fatalf("code %d, %v\n%s", code, err, log.String())
	}
	rm, ok, err := d.ExportRemote("jira", "acme", "F-001")
	if err != nil || !ok || rm.RemoteID != "PEN-1" || rm.Status != "In Progress" || rm.StatusCat != "indeterminate" || rm.StatusRead == "" {
		t.Fatalf("%+v %v %v", rm, ok, err)
	}
}

// An issue that Jira does not find any more, or not with this key, is made again,
// and the command says so.
func TestCLIJiraSaysIssueIsNotFound(t *testing.T) {
	dir := exportFixture(t)
	k := &tracker{files: map[string][]string{}}
	gone := false
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if gone && r.Method == "PUT" {
			rw.WriteHeader(404)
			return
		}
		k.ServeHTTP(rw, r)
	}))
	defer srv.Close()
	base := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	yaml := "name: Jira\ntype: jira\njira:\n    base_url: " + base + "\n    project: PEN\n    user_env: JIRA_U\n    token_env: JIRA_T\n"
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "jira.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JIRA_U", "bot")
	t.Setenv("JIRA_T", "tok")
	for _, want := range []string{"published: " + base + "/browse/PEN-1\n", "published: " + base + "/browse/PEN-2\nF-001: PEN-1 was not found, a new issue was made\n"} {
		var log bytes.Buffer
		if code, err := cmdExport([]string{"--data", dir, "--exporter", "jira", "acme", "F-001"}, &log); code != 0 || err != nil || log.String() != want {
			t.Errorf("code %d, %v\n%s\nwant\n%s", code, err, log.String(), want)
		}
		gone, k.labels[0] = true, "" // nor does the search find it
	}
}

// yars export asks a Jira that gives no status for one once, and remembers the
// issue before it asks: a run stopped meanwhile leaves none that the next one
// would make again.
func TestCLIJiraAsksStatusOnce(t *testing.T) {
	dir := exportFixture(t)
	d := openDB(t, dir)
	if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-002", db.State{Status: "complete"}) }); err != nil {
		t.Fatal(err)
	}
	k := &tracker{files: map[string][]string{}}
	asked, known := 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("fields") == "status" {
			if asked++; asked == 1 {
				_, known, _ = d.ExportRemote("jira", "acme", "F-001")
			}
			rw.WriteHeader(500)
			return
		}
		k.ServeHTTP(rw, r)
	}))
	defer srv.Close()
	yaml := "name: Jira\ntype: jira\njira:\n    base_url: " + strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "\n    project: PEN\n    user_env: JIRA_U\n    token_env: JIRA_T\n"
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "jira.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JIRA_U", "bot")
	t.Setenv("JIRA_T", "tok")
	var log bytes.Buffer
	if code, err := cmdExport([]string{"--data", dir, "--exporter", "jira", "acme"}, &log); code != 0 || err != nil {
		t.Fatalf("code %d, %v\n%s", code, err, log.String())
	}
	if len(k.keys) != 2 || asked != 1 || !known {
		t.Errorf("%d issues, asked %d times, F-001 known then: %v", len(k.keys), asked, known)
	}
}

// yars export to a Confluence destination remembers its page as the website
// does: a second run updates the page the first one made, for the page of
// several findings and for one finding's own page, which is the row the
// website reads.
func TestExportCLIUpdatesItsConfluencePage(t *testing.T) {
	dir := exportFixture(t)
	d := openDB(t, dir)
	if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-002", db.State{Status: "complete"}) }); err != nil {
		t.Fatal(err)
	}
	w := &wiki{titles: map[string]string{}, vers: map[string]int{}}
	srv := httptest.NewServer(w)
	defer srv.Close()
	base := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	yaml := "name: Wiki\ntype: confluence\nconfluence:\n    base_url: " + base + "\n    space: S\n    user_env: CONFLUENCE_U\n    token_env: CONFLUENCE_T\n"
	if err := os.WriteFile(filepath.Join(dir, ".yars", "exporters", "wiki.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFLUENCE_U", "bot")
	t.Setenv("CONFLUENCE_T", "tok")
	run := func(findings ...string) {
		t.Helper()
		var log bytes.Buffer
		args := append([]string{"--data", dir, "--exporter", "wiki", "acme"}, findings...)
		if code, err := cmdExport(args, &log); code != 0 || err != nil || !strings.Contains(log.String(), "published: https://w/p/") {
			t.Fatalf("yars export %v: code %d, %v\n%s\ncalls %v", findings, code, err, log.String(), w.calls)
		}
	}
	// every complete finding: one page, updated by the second run
	run()
	run()
	if len(w.titles) != 1 || w.vers["1"] != 2 || w.titles["1"] != "ACME — findings" {
		t.Fatalf("after two runs: pages %v versions %v calls %v", w.titles, w.vers, w.calls)
	}
	// one finding: a page of its own, updated by the second run
	run("F-001")
	run("F-001")
	if len(w.titles) != 2 || w.vers["2"] != 2 || w.vers["1"] != 2 {
		t.Fatalf("after two runs of one finding: pages %v versions %v calls %v", w.titles, w.vers, w.calls)
	}
	for _, c := range w.calls {
		if c == "GET /rest/api/content" {
			t.Fatalf("a page was searched by title: %v", w.calls)
		}
	}
	// remembered where the website looks: the finding's row, and the row of
	// the page of several findings
	for finding, id := range map[string]string{"F-001": "2", "": "1"} {
		rm, ok, err := d.ExportRemote("wiki", "acme", finding)
		if err != nil || !ok || rm.RemoteID != id || rm.Version != 2 || rm.Target != base+" S" {
			t.Errorf("remembered for %q: %+v %v %v", finding, rm, ok, err)
		}
	}
}
