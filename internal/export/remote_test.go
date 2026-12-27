package export

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/finding"
)

// fakeJira keeps issues by key with their labels; it answers searches by
// label, updates and creations, and records every request. cloud: the search
// is at Jira Cloud's address, and the one of Data Center is gone. The files of
// an issue are in its list; bodies has the JSON of writes and searches alone.
type fakeJira struct {
	cloud  bool
	mu     sync.Mutex
	issues map[string][]string // key → labels
	calls  []string            // "METHOD path"
	jql    []string
	bodies []map[string]any
	n      int

	noSearch   bool                 // the search answers 404 at every address
	noKey      bool                 // the search leaves the key out
	files      map[string][]jiraAtt // key → its files
	nextAtt    int                  // the last id given to a file
	failUpload string               // a file of this name is refused
	upCode     int                  // with this code (0: 403)
	upAnswer   string               // answered to an upload in place of its file
	delCode    int                  // answered to every deletion (0: it is done)
	onDelete   func()               // called at a deletion
	list       string               // answered in place of an issue's files

	status     map[string][2]string // key → the status's name and category
	statusCode int                  // answered to a read of the status alone (0: it is given)
	asked      []string             // the fields each read of an issue asked for
}

// jiraAtt is a file of an issue of the fake.
type jiraAtt struct {
	ID, Name, Type string
	Data           []byte
}

// attachments answers what is under an issue's files and says whether the
// request was one of those.
func (j *fakeJira) attachments(w http.ResponseWriter, r *http.Request) bool {
	refuse := func(code int, msg string) {
		w.WriteHeader(code)
		fmt.Fprintf(w, `{"errorMessages":[%q],"errors":{}}`, msg)
	}
	if id, ok := strings.CutPrefix(r.URL.Path, "/rest/api/2/attachment/"); ok && r.Method == "DELETE" {
		if j.onDelete != nil {
			j.onDelete()
		}
		if j.delCode != 0 {
			refuse(j.delCode, "You do not have permission to delete this attachment.")
			return true
		}
		for key, l := range j.files {
			if i := slices.IndexFunc(l, func(a jiraAtt) bool { return a.ID == id }); i >= 0 {
				j.files[key] = slices.Delete(slices.Clone(l), i, i+1)
				noContent(w)
				return true
			}
		}
		refuse(404, "The attachment with id '"+id+"' does not exist")
		return true
	}
	key, ok := strings.CutPrefix(r.URL.Path, "/rest/api/2/issue/")
	if !ok || r.Method == "PUT" {
		return false
	}
	key, up := strings.CutSuffix(key, "/attachments")
	if _, there := j.issues[key]; !there {
		refuse(404, "Issue does not exist")
		return true
	}
	fields := map[string]any{}
	if s, ok := j.status[key]; ok {
		fields["status"] = map[string]any{"name": s[0], "id": "3", "statusCategory": map[string]any{"id": 4, "key": s[1]}}
	}
	if !up && r.Method == "GET" && r.URL.Query().Get("fields") == "status" {
		if j.statusCode != 0 {
			refuse(j.statusCode, "The status is not read.")
			return true
		}
		json.NewEncoder(w).Encode(map[string]any{"id": "10001", "key": key, "fields": fields})
		return true
	}
	if !up && r.Method == "GET" && r.URL.Query().Get("fields") == "status,attachment" {
		if j.list != "" {
			io.WriteString(w, j.list)
			return true
		}
		l := []map[string]any{}
		for i, a := range j.files[key] {
			one := map[string]any{"id": a.ID, "filename": a.Name}
			if n, err := strconv.Atoi(a.ID); err == nil && i%2 == 1 { // a number in one place, a string in another
				one["id"] = n
			}
			l = append(l, one)
		}
		fields["attachment"] = l
		json.NewEncoder(w).Encode(map[string]any{"id": "10001", "key": key, "fields": fields})
		return true
	}
	if !up || r.Method != "POST" || r.Header.Get("X-Atlassian-Token") != "no-check" {
		refuse(403, "XSRF check failed")
		return true
	}
	file, fh, err := r.FormFile("file")
	if err != nil {
		refuse(400, err.Error())
		return true
	}
	if fh.Filename == j.failUpload {
		refuse(cmp.Or(j.upCode, 403), "You do not have permission to create attachments for this issue.")
		return true
	}
	data, _ := io.ReadAll(file)
	j.nextAtt++
	a := jiraAtt{ID: strconv.Itoa(j.nextAtt), Name: fh.Filename, Type: fh.Header.Get("Content-Type"), Data: data}
	if j.files == nil {
		j.files = map[string][]jiraAtt{}
	}
	j.files[key] = append(j.files[key], a)
	if j.upAnswer != "" {
		io.WriteString(w, j.upAnswer)
		return true
	}
	json.NewEncoder(w).Encode([]map[string]any{{"id": a.ID, "filename": a.Name, "self": "https://j/rest/api/2/attachment/" + a.ID}})
	return true
}

func (j *fakeJira) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	j.mu.Lock()
	defer j.mu.Unlock()
	fields := r.URL.Query().Get("fields")
	if r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/rest/api/2/issue/") {
		j.asked = append(j.asked, fields)
	}
	if fields != "status" { // that one follows every send without files: asked has it
		j.calls = append(j.calls, r.Method+" "+r.URL.Path)
	}
	if j.attachments(w, r) {
		return
	}
	var body map[string]any
	json.NewDecoder(r.Body).Decode(&body)
	j.bodies = append(j.bodies, body)
	search := "/rest/api/2/search"
	if j.cloud {
		search += "/jql"
	}
	switch {
	case j.noSearch && strings.HasPrefix(r.URL.Path, "/rest/api/2/search"):
		w.WriteHeader(404)
	case j.cloud && r.URL.Path == "/rest/api/2/search":
		w.WriteHeader(410)
		io.WriteString(w, `{"errorMessages":["The requested API has been removed."],"errors":{}}`)
	case r.Method == "GET" && r.URL.Path == search:
		q := r.URL.Query().Get("jql")
		j.jql = append(j.jql, q)
		found := []map[string]string{}
		for k, ls := range j.issues {
			for _, l := range ls {
				if strings.Contains(q, `labels = "`+l+`"`) {
					one := map[string]string{"id": "10001", "key": k}
					if j.noKey || j.cloud && r.URL.Query().Get("fields") != "key" {
						delete(one, "key") // Cloud gives the ids alone unless asked
					}
					found = append(found, one)
				}
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"issues": found})
	case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/rest/api/2/issue/"):
		if _, ok := j.issues[strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/")]; !ok {
			w.WriteHeader(404)
			io.WriteString(w, `{"errorMessages":["Issue does not exist"]}`)
			return
		}
		noContent(w)
	case r.Method == "POST" && r.URL.Path == "/rest/api/2/issue":
		j.n++
		k := "PEN-" + string(rune('0'+j.n))
		var labels []string
		if f, ok := body["fields"].(map[string]any); ok {
			ls, _ := f["labels"].([]any)
			for _, l := range ls {
				labels = append(labels, l.(string))
			}
		}
		j.issues[k] = labels
		w.WriteHeader(201)
		io.WriteString(w, `{"key":"`+k+`"}`)
	default:
		w.WriteHeader(400)
	}
}

// noContent answers 204 under the content type a servlet container may give
// every answer: with no text in it, it is no web page.
func noContent(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html;charset=UTF-8")
	w.WriteHeader(204)
}

func jiraSetup(t *testing.T) (*Runner, Exporter, *fakeJira, string) {
	t.Helper()
	j := &fakeJira{issues: map[string][]string{}}
	srv := httptest.NewServer(j)
	t.Cleanup(srv.Close)
	r, _ := runner(t, "")
	r.Getenv = func(k string) string { return map[string]string{"JIRA_USER": "bot", "JIRA_TOKEN": "server"}[k] }
	base := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	e := Exporter{ID: "j", Type: "jira", Jira: &JiraConf{BaseURL: base, Project: "PEN", IssueType: "Bug", UserEnv: "JIRA_USER", TokenEnv: "JIRA_TOKEN"}}
	return r, e, j, base
}

func oneFinding(t *testing.T) Input {
	in := input(t)
	in.Findings = in.Findings[1:2] // F-001
	return in
}

// A new issue carries the finding's label; sending again finds it by that
// label and updates it instead of making a second one.
func TestJiraCreatesThenUpdates(t *testing.T) {
	r, e, j, base := jiraSetup(t)
	res, err := r.Run(context.Background(), e, oneFinding(t))
	if err != nil {
		t.Fatal(err)
	}
	it := res.Items[0]
	if it.Action != "created" || it.Remote.ID != "PEN-1" || it.URL != base+"/browse/PEN-1" {
		t.Fatalf("first send %+v", it)
	}
	if ls := j.issues["PEN-1"]; len(ls) != 1 || ls[0] != "yars-acme-F-001" {
		t.Fatalf("labels %v", ls)
	}
	if len(j.jql) != 1 || !strings.Contains(j.jql[0], `project = "PEN"`) || !strings.Contains(j.jql[0], `labels = "yars-acme-F-001"`) {
		t.Fatalf("jql %v", j.jql)
	}
	res, err = r.Run(context.Background(), e, oneFinding(t))
	if err != nil {
		t.Fatal(err)
	}
	it = res.Items[0]
	if it.Action != "updated" || it.Remote.ID != "PEN-1" || it.URL != base+"/browse/PEN-1" || j.n != 1 {
		t.Fatalf("second send %+v, %d issues", it, j.n)
	}
	last := j.calls[len(j.calls)-1]
	f := j.bodies[len(j.bodies)-1]["fields"].(map[string]any)
	if last != "PUT /rest/api/2/issue/PEN-1" || f["summary"] != "F-001 SQL injection" || f["priority"].(map[string]any)["name"] != "High" ||
		!strings.Contains(f["description"].(string), "h2. Description") || f["project"] != nil || f["issuetype"] != nil {
		t.Fatalf("update %s %v", last, f)
	}
}

// An issue has nothing of the brand, not even its words: one that does not open
// stops no issue.
func TestJiraWithoutBrand(t *testing.T) {
	r, e, j, _ := jiraSetup(t)
	in := oneFinding(t)
	in.BrandErr = errors.New("brand acme: .yars/brands/acme.yaml not found")
	if _, err := r.Run(context.Background(), e, in); err != nil || j.n != 1 {
		t.Errorf("%v, %d issues", err, j.n)
	}
}

// A remembered issue is updated without a search; when it was deleted at
// Jira, a new one is made.
func TestJiraKnownIssue(t *testing.T) {
	r, e, j, _ := jiraSetup(t)
	j.issues["PEN-7"] = nil
	in := oneFinding(t)
	in.Known = map[string]Remote{"F-001": {ID: "PEN-7"}}
	res, err := r.Run(context.Background(), e, in)
	if err != nil {
		t.Fatal(err)
	}
	if it := res.Items[0]; it.Action != "updated" || it.Remote.ID != "PEN-7" || it.Note() != "" || len(j.jql) != 0 || j.n != 0 {
		t.Fatalf("known %+v calls %v", it, j.calls)
	}
	delete(j.issues, "PEN-7")
	res, err = r.Run(context.Background(), e, in)
	if err != nil {
		t.Fatal(err)
	}
	if it := res.Items[0]; it.Action != "created" || it.Remote.ID != "PEN-1" || j.n != 1 {
		t.Fatalf("gone %+v calls %v", it, j.calls)
	} else if it.Note() != "PEN-7 was not found, a new issue was made" {
		t.Errorf("gone, and the result says %q", it.Note())
	}
	// other failures of the update are errors, nothing is created
	j.issues["PEN-7"] = nil
	r.Getenv = func(string) string { return "" }
	in.Creds = &Creds{User: "a", Token: "b"}
	srvDown := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srvDown.Close()
	e.Jira.BaseURL = srvDown.URL
	if _, err := r.Run(context.Background(), e, in); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("down: %v", err)
	}
}

// fakeConfluence is a Confluence Data Center as Atlassian documents it
// (developer.atlassian.com/server/confluence/rest, and the 7.19 docs): it
// keeps pages by id with their title, version and attachments; writes holds
// the storage body of every page write. Its attachment resource has no PUT:
// a new file is a POST, refused when the page has one of its name, and a new
// version of a file is a POST to the attachment's data.
type fakeConfluence struct {
	mu         sync.Mutex
	pages      map[string]*fakePage
	calls      []string
	body       map[string]any
	writes     []string
	n          int
	failUpload bool   // uploads are refused, as for a user who may not add attachments
	failDelete bool   // so are deletions
	failList   bool   // the attachment list answers 500
	commentIn  string // "metadata" or "extensions": where the list has an attachment's comment ("": both)
}

type fakePage struct {
	Title       string
	Version     int
	Attachments map[string]*fakeAttachment // by file name
}

type fakeAttachment struct {
	Data                 []byte
	Type, Comment, Minor string
	Version              int
}

func storageOf(body map[string]any) string {
	b, _ := body["body"].(map[string]any)
	s, _ := b["storage"].(map[string]any)
	v, _ := s["value"].(string)
	return v
}

// attID is the id of a page's attachment.
func attID(pid, name string) string { return "att" + pid + "-" + name }

// attachments answers a page's attachment list (50 a page at most, as a
// server may cap the limit asked for) and uploads, which need the XSRF
// header as Confluence's do. aid is the attachment a new version is for (""
// for the page's attachments).
func (c *fakeConfluence) attachments(w http.ResponseWriter, r *http.Request, pid, aid string) {
	p, ok := c.pages[pid]
	if !ok {
		w.WriteHeader(404)
		io.WriteString(w, `{"message":"No content found"}`)
		return
	}
	if p.Attachments == nil {
		p.Attachments = map[string]*fakeAttachment{}
	}
	item := func(name string, a *fakeAttachment) map[string]any {
		meta := map[string]any{"mediaType": a.Type}
		ext := map[string]any{"mediaType": a.Type, "fileSize": len(a.Data)}
		if c.commentIn != "extensions" {
			meta["comment"] = a.Comment
		}
		if c.commentIn != "metadata" {
			ext["comment"] = a.Comment
		}
		return map[string]any{"id": attID(pid, name), "type": "attachment", "title": name, "version": map[string]int{"number": a.Version},
			"metadata": meta, "extensions": ext}
	}
	switch {
	case r.Method == "GET" && aid == "":
		if c.failList {
			w.WriteHeader(500)
			io.WriteString(w, `{"message":"database unavailable"}`)
			return
		}
		names := slices.Sorted(maps.Keys(p.Attachments))
		start, _ := strconv.Atoi(r.URL.Query().Get("start"))
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil || limit < 1 {
			limit = 25
		}
		limit = min(limit, 50)
		start = min(max(start, 0), len(names))
		end := min(start+limit, len(names))
		res := []map[string]any{}
		for _, name := range names[start:end] {
			res = append(res, item(name, p.Attachments[name]))
		}
		links := map[string]string{"base": "https://w"}
		if end < len(names) {
			links["next"] = "/rest/api/content/" + pid + "/child/attachment?limit=" + strconv.Itoa(limit) + "&start=" + strconv.Itoa(end)
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res, "start": start, "limit": limit, "size": len(res), "_links": links})
	case r.Method == "POST":
		if r.Header.Get("X-Atlassian-Token") != "no-check" {
			w.WriteHeader(403)
			io.WriteString(w, `{"message":"XSRF check failed"}`)
			return
		}
		if c.failUpload {
			w.WriteHeader(403)
			io.WriteString(w, `{"message":"User not permitted to create attachments for content: `+pid+`"}`)
			return
		}
		file, fh, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(400)
			return
		}
		data, _ := io.ReadAll(file)
		a := p.Attachments[fh.Filename]
		switch {
		case aid == "" && a != nil:
			w.WriteHeader(400)
			io.WriteString(w, `{"message":"Cannot add a new attachment with same file name as an existing attachment: `+fh.Filename+`"}`)
			return
		case aid != "" && (a == nil || attID(pid, fh.Filename) != aid):
			w.WriteHeader(404)
			io.WriteString(w, `{"message":"No attachment found"}`)
			return
		case a == nil:
			a = &fakeAttachment{}
			p.Attachments[fh.Filename] = a
		}
		a.Data, a.Type, a.Comment, a.Minor, a.Version = data, fh.Header.Get("Content-Type"), r.FormValue("comment"), r.FormValue("minorEdit"), a.Version+1
		json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{item(fh.Filename, a)}})
	default:
		w.WriteHeader(405)
	}
}

func (c *fakeConfluence) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, r.Method+" "+r.URL.Path)
	page := func(id string, p *fakePage) map[string]any {
		return map[string]any{"id": id, "title": p.Title, "version": map[string]int{"number": p.Version}, "space": map[string]string{"key": "S"},
			"_links": map[string]string{"base": "https://w", "webui": "/p/" + id}}
	}
	id := strings.TrimPrefix(r.URL.Path, "/rest/api/content/")
	if pid, ok := strings.CutSuffix(id, "/child/attachment"); ok {
		c.attachments(w, r, pid, "")
		return
	}
	if pid, rest, ok := strings.Cut(id, "/child/attachment/"); ok {
		aid, ok := strings.CutSuffix(rest, "/data")
		if !ok || r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		c.attachments(w, r, pid, aid)
		return
	}
	switch {
	case r.Method == "DELETE": // an attachment, to the trash
		if c.failDelete {
			w.WriteHeader(403)
			io.WriteString(w, `{"message":"User not permitted to delete attachment `+id+`"}`)
			return
		}
		for pid, p := range c.pages {
			for name := range p.Attachments {
				if attID(pid, name) == id {
					delete(p.Attachments, name)
					noContent(w)
					return
				}
			}
		}
		w.WriteHeader(404)
		io.WriteString(w, `{"message":"No content found"}`)
	case r.Method == "GET" && r.URL.Path == "/rest/api/content":
		res := []map[string]any{}
		for pid, p := range c.pages {
			if p.Title == r.URL.Query().Get("title") {
				res = append(res, page(pid, p))
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	case r.Method == "GET":
		p, ok := c.pages[id]
		if !ok {
			w.WriteHeader(404)
			io.WriteString(w, `{"message":"No content found"}`)
			return
		}
		json.NewEncoder(w).Encode(page(id, p))
	case r.Method == "PUT":
		c.body = nil
		json.NewDecoder(r.Body).Decode(&c.body)
		p, ok := c.pages[id]
		if !ok {
			w.WriteHeader(404)
			return
		}
		v := int(c.body["version"].(map[string]any)["number"].(float64))
		if v != p.Version+1 {
			w.WriteHeader(409)
			io.WriteString(w, `{"message":"version conflict"}`)
			return
		}
		p.Version, p.Title = v, c.body["title"].(string)
		c.writes = append(c.writes, storageOf(c.body))
		json.NewEncoder(w).Encode(page(id, p))
	case r.Method == "POST":
		c.body = nil
		json.NewDecoder(r.Body).Decode(&c.body)
		c.writes = append(c.writes, storageOf(c.body))
		c.n++
		pid := string(rune('0' + c.n))
		c.pages[pid] = &fakePage{Title: c.body["title"].(string), Version: 1}
		json.NewEncoder(w).Encode(page(pid, c.pages[pid]))
	}
}

// A remembered page is read for its current version and updated; a page
// deleted at Confluence is made again.
func TestConfluenceKnownPage(t *testing.T) {
	c := &fakeConfluence{pages: map[string]*fakePage{"55": {Title: "old title", Version: 4}}}
	srv := httptest.NewServer(c)
	defer srv.Close()
	r, _ := runner(t, "")
	r.Getenv = func(k string) string { return map[string]string{"CONFLUENCE_U": "u", "CONFLUENCE_T": "t"}[k] }
	e := Exporter{ID: "c", Type: "confluence", Confluence: &ConfluenceConf{BaseURL: strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), Space: "S", UserEnv: "CONFLUENCE_U", TokenEnv: "CONFLUENCE_T"}}
	in := oneFinding(t)
	in.Known = map[string]Remote{"F-001": {ID: "55", Version: 2}} // edited at Confluence since
	res, err := r.Run(context.Background(), e, in)
	if err != nil {
		t.Fatal(err)
	}
	if it := res.Items[0]; it.Action != "updated" || it.Remote != (Remote{ID: "55", Version: 5}) || it.URL != "https://w/p/55" || c.n != 0 {
		t.Fatalf("known %+v calls %v", it, c.calls)
	}
	if p := c.pages["55"]; p.Title != "F-001 SQL injection — ACME Web" {
		t.Fatalf("title %q", p.Title)
	}
	delete(c.pages, "55")
	res, err = r.Run(context.Background(), e, in)
	if err != nil {
		t.Fatal(err)
	}
	if it := res.Items[0]; it.Action != "created" || it.Remote != (Remote{ID: "1", Version: 1}) || it.URL != "https://w/p/1" {
		t.Fatalf("gone %+v calls %v", it, c.calls)
	}
	// unknown, and a page with the title is there: it is left alone, a new
	// page is made (the fake takes a title twice; Confluence refuses it)
	in.Known = nil
	res, err = r.Run(context.Background(), e, in)
	if err != nil {
		t.Fatal(err)
	}
	if it := res.Items[0]; it.Action != "created" || it.Remote != (Remote{ID: "2", Version: 1}) || c.n != 2 || c.pages["1"].Version != 1 {
		t.Fatalf("not remembered %+v calls %v", it, c.calls)
	}
}

func confSetup(t *testing.T, c *fakeConfluence) (*Runner, Exporter) {
	t.Helper()
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	r, _ := runner(t, "")
	r.Getenv = func(k string) string { return map[string]string{"CONFLUENCE_U": "bot", "CONFLUENCE_T": "tok123"}[k] }
	return r, Exporter{ID: "c", Type: "confluence", Confluence: &ConfluenceConf{BaseURL: strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), Space: "S", UserEnv: "CONFLUENCE_U", TokenEnv: "CONFLUENCE_T"}}
}

// confImages is F-001 alone with two pictures, one of them shown twice,
// read from files ("<finding>/<file>") the test may change.
func confImages(t *testing.T, files map[string][]byte) Input {
	in := oneFinding(t)
	in.Findings[0].SetSection("Impact", "Before ![shot](attachments/shot.png) after.\n\n![again](attachments/shot.png)\n\n![net](attachments/net.gif)")
	in.Attachment = func(f *finding.Finding, rel string) ([]byte, bool) {
		b, ok := files[f.Meta.ID+"/"+strings.TrimPrefix(rel, "attachments/")]
		return b, ok
	}
	return in
}

func confFiles() map[string][]byte {
	return map[string][]byte{"F-001/shot.png": pngBytes(), "F-001/net.gif": []byte("GIF89a net")}
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func count(calls []string, call string) int {
	n := 0
	for _, c := range calls {
		if c == call {
			n++
		}
	}
	return n
}

// A finding's pictures become attachments of its page, shown inline where
// they stood: a new page is made first (empty), the pictures uploaded,
// then the body written (Q5).
func TestConfluenceImagesNewPage(t *testing.T) {
	c := &fakeConfluence{pages: map[string]*fakePage{}}
	r, e := confSetup(t, c)
	res, err := r.Run(context.Background(), e, confImages(t, confFiles()))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"POST /rest/api/content", "POST /rest/api/content/1/child/attachment", "POST /rest/api/content/1/child/attachment", "PUT /rest/api/content/1"}
	if strings.Join(c.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls %v", c.calls)
	}
	if it := res.Items[0]; it.Action != "created" || it.Remote != (Remote{ID: "1", Version: 2}) || it.URL != "https://w/p/1" {
		t.Fatalf("item %+v", it)
	}
	if len(c.writes) != 2 || c.writes[0] != "<p />" {
		t.Fatalf("writes %q", c.writes)
	}
	body := c.writes[1]
	for _, s := range []string{
		`Before <ac:image ac:alt="shot"><ri:attachment ri:filename="F-001-shot.png" /></ac:image> after.`,
		`<ac:image ac:alt="again"><ri:attachment ri:filename="F-001-shot.png" /></ac:image>`,
		`<ac:image ac:alt="net"><ri:attachment ri:filename="F-001-net.gif" /></ac:image>`,
	} {
		if !strings.Contains(body, s) {
			t.Errorf("body lacks %s:\n%s", s, body)
		}
	}
	if strings.Contains(body, "data:") || strings.Contains(body, "<img") {
		t.Fatalf("image inlined:\n%s", body)
	}
	p := c.pages["1"]
	shot, net := p.Attachments["F-001-shot.png"], p.Attachments["F-001-net.gif"]
	if len(p.Attachments) != 2 || shot == nil || net == nil {
		t.Fatalf("attachments %v", p.Attachments)
	}
	if !bytes.Equal(shot.Data, pngBytes()) || shot.Type != "image/png" || shot.Comment != sum(pngBytes()) || shot.Version != 1 || shot.Minor != "true" {
		t.Fatalf("shot %+v", shot)
	}
	if string(net.Data) != "GIF89a net" || net.Type != "image/gif" || net.Comment != sum(net.Data) {
		t.Fatalf("net %+v", net)
	}
}

// On a page of several findings each finding's picture is an attachment
// of its own, though the files have the same name.
func TestConfluenceImageNamesPerFinding(t *testing.T) {
	c := &fakeConfluence{pages: map[string]*fakePage{}}
	r, e := confSetup(t, c)
	in := input(t)
	for _, f := range in.Findings {
		f.SetSection("Impact", "![shot](attachments/shot.png)")
	}
	in.Attachment = func(f *finding.Finding, rel string) ([]byte, bool) {
		return append(pngBytes(), f.Meta.ID...), rel == "attachments/shot.png"
	}
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	p := c.pages["1"]
	if p == nil || p.Title != "ACME Web — findings" || len(p.Attachments) != 3 {
		t.Fatalf("page %+v", p)
	}
	body := c.writes[len(c.writes)-1]
	for _, id := range []string{"F-001", "F-002", "F-003"} {
		if a := p.Attachments[id+"-shot.png"]; a == nil || !bytes.Equal(a.Data, append(pngBytes(), id...)) {
			t.Errorf("%s: %+v", id, a)
		}
		if strings.Count(body, `ri:filename="`+id+`-shot.png"`) != 1 {
			t.Errorf("%s not shown once:\n%s", id, body)
		}
	}
}

// A remembered page gets the pictures it lacks, then its new body; no page
// is made.
func TestConfluenceImagesKnownPage(t *testing.T) {
	c := &fakeConfluence{pages: map[string]*fakePage{"55": {Title: "old title", Version: 4}}}
	r, e := confSetup(t, c)
	in := confImages(t, confFiles())
	in.Known = map[string]Remote{"F-001": {ID: "55", Version: 4}}
	res, err := r.Run(context.Background(), e, in)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"GET /rest/api/content/55", "GET /rest/api/content/55/child/attachment",
		"POST /rest/api/content/55/child/attachment", "POST /rest/api/content/55/child/attachment",
		"PUT /rest/api/content/55"}
	if strings.Join(c.calls, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls %v", c.calls)
	}
	if it := res.Items[0]; it.Action != "updated" || it.Remote != (Remote{ID: "55", Version: 5}) || c.n != 0 {
		t.Fatalf("item %+v", it)
	}
	if p := c.pages["55"]; len(p.Attachments) != 2 || !strings.Contains(c.writes[0], `ri:filename="F-001-net.gif"`) {
		t.Fatalf("page %+v body %q", p, c.writes)
	}
}

// Sending again uploads no picture that is unchanged (no attachment
// versions pile up); a changed one becomes a new version of its attachment.
// Confluence editions list the comment in metadata or in extensions.
func TestConfluenceImagesUnchangedNotUploaded(t *testing.T) {
	for _, in := range []string{"metadata", "extensions"} {
		t.Run(in, func(t *testing.T) { unchangedNotUploaded(t, in) })
	}
}

func unchangedNotUploaded(t *testing.T, commentIn string) {
	c := &fakeConfluence{pages: map[string]*fakePage{}, commentIn: commentIn}
	r, e := confSetup(t, c)
	files := confFiles()
	res, err := r.Run(context.Background(), e, confImages(t, files))
	if err != nil {
		t.Fatal(err)
	}
	upload := "POST /rest/api/content/1/child/attachment"
	newVersion := upload + "/" + attID("1", "F-001-shot.png") + "/data"
	// again, twice, to the remembered page
	known := map[string]Remote{"F-001": res.Items[0].Remote}
	for range 2 {
		c.calls = nil
		in := confImages(t, files)
		in.Known = known
		if _, err := r.Run(context.Background(), e, in); err != nil {
			t.Fatal(err)
		}
		if n := count(c.calls, upload) + count(c.calls, newVersion); n != 0 || count(c.calls, "GET /rest/api/content/1/child/attachment") != 1 {
			t.Fatalf("unchanged uploaded: %v", c.calls)
		}
	}
	p := c.pages["1"]
	if p.Version != 4 || p.Attachments["F-001-shot.png"].Version != 1 || p.Attachments["F-001-net.gif"].Version != 1 {
		t.Fatalf("page v%d, attachments %+v %+v", p.Version, p.Attachments["F-001-shot.png"], p.Attachments["F-001-net.gif"])
	}
	c.calls = nil
	files["F-001/shot.png"] = append(pngBytes(), 0)
	in := confImages(t, files)
	in.Known = known
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	shot := p.Attachments["F-001-shot.png"]
	if count(c.calls, newVersion) != 1 || count(c.calls, upload) != 0 || shot.Version != 2 || shot.Minor != "true" || !bytes.Equal(shot.Data, files["F-001/shot.png"]) || shot.Comment != sum(shot.Data) ||
		p.Attachments["F-001-net.gif"].Version != 1 {
		t.Fatalf("changed: %v %+v", c.calls, shot)
	}
}

// A picture taken out of the text leaves the page too: a current
// attachment stays downloadable to anyone who can view the page. It goes
// after the new body is written; attachments added by hand stay.
func TestConfluenceRemovedImagesDeleted(t *testing.T) {
	c := &fakeConfluence{pages: map[string]*fakePage{}}
	r, e := confSetup(t, c)
	res, err := r.Run(context.Background(), e, confImages(t, confFiles()))
	if err != nil {
		t.Fatal(err)
	}
	p := c.pages["1"]
	p.Attachments["scan.pdf"] = &fakeAttachment{Data: []byte("pdf"), Type: "application/pdf", Comment: "from the client", Version: 1}
	p.Attachments["notes.txt"] = &fakeAttachment{Data: []byte("txt"), Type: "text/plain", Version: 1}
	known := map[string]Remote{"F-001": res.Items[0].Remote}
	// the screenshot is taken out of the text
	c.calls = nil
	in := confImages(t, confFiles())
	in.Known = known
	in.Findings[0].SetSection("Impact", "![net](attachments/net.gif)")
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	if p.Attachments["F-001-shot.png"] != nil || p.Attachments["F-001-net.gif"] == nil || p.Attachments["scan.pdf"] == nil || p.Attachments["notes.txt"] == nil {
		t.Fatalf("attachments %v", slices.Sorted(maps.Keys(p.Attachments)))
	}
	del := "DELETE /rest/api/content/" + attID("1", "F-001-shot.png")
	if i, j := slices.Index(c.calls, "PUT /rest/api/content/1"), slices.Index(c.calls, del); i < 0 || j < i || count(c.calls, del) != 1 {
		t.Fatalf("calls %v", c.calls)
	}
	// no picture left in the text: none left on the page
	in.Findings[0].SetSection("Impact", "No pictures.")
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(p.Attachments)); !slices.Equal(got, []string{"notes.txt", "scan.pdf"}) {
		t.Fatalf("attachments %v", got)
	}
}

// The attachment list is read page by page: a server may give fewer than
// asked for.
func TestConfluenceAttachmentListPages(t *testing.T) {
	old := map[string]*fakeAttachment{"by-hand.png": {Data: []byte("x"), Type: "image/png", Version: 1}}
	for i := range 120 {
		old[fmt.Sprintf("F-009-old%03d.png", i)] = &fakeAttachment{Data: []byte("x"), Type: "image/png", Comment: sum([]byte("x")), Version: 1}
	}
	old["F-001-shot.png"] = &fakeAttachment{Data: pngBytes(), Type: "image/png", Comment: sum(pngBytes()), Version: 1}
	c := &fakeConfluence{pages: map[string]*fakePage{"55": {Title: "old title", Version: 4, Attachments: old}}}
	r, e := confSetup(t, c)
	in := confImages(t, confFiles())
	in.Known = map[string]Remote{"F-001": {ID: "55", Version: 4}}
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	if n := count(c.calls, "GET /rest/api/content/55/child/attachment"); n != 3 {
		t.Fatalf("%d list calls: %v", n, c.calls)
	}
	if got := slices.Sorted(maps.Keys(c.pages["55"].Attachments)); !slices.Equal(got, []string{"F-001-net.gif", "F-001-shot.png", "by-hand.png"}) ||
		count(c.calls, "POST /rest/api/content/55/child/attachment") != 1 {
		t.Fatalf("attachments %v calls %v", got, c.calls)
	}
}

// A list that fails fails the export before any upload or page write.
func TestConfluenceAttachmentListError(t *testing.T) {
	c := &fakeConfluence{pages: map[string]*fakePage{"55": {Title: "old title", Version: 4}}, failList: true}
	r, e := confSetup(t, c)
	in := confImages(t, confFiles())
	in.Known = map[string]Remote{"F-001": {ID: "55", Version: 4}}
	_, err := r.Run(context.Background(), e, in)
	if err == nil || !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), "database unavailable") {
		t.Fatalf("err %v", err)
	}
	if count(c.calls, "POST /rest/api/content/55/child/attachment") != 0 || len(c.writes) != 0 || c.pages["55"].Version != 4 {
		t.Fatalf("calls %v writes %q", c.calls, c.writes)
	}
}

// A deletion that fails fails the export with its picture named: it is
// still on the page. The new body is written by then.
func TestConfluenceImageDeleteError(t *testing.T) {
	c := &fakeConfluence{pages: map[string]*fakePage{}}
	r, e := confSetup(t, c)
	res, err := r.Run(context.Background(), e, confImages(t, confFiles()))
	if err != nil {
		t.Fatal(err)
	}
	c.failDelete = true
	in := confImages(t, confFiles())
	in.Known = map[string]Remote{"F-001": res.Items[0].Remote}
	in.Findings[0].SetSection("Impact", "![net](attachments/net.gif)")
	_, err = r.Run(context.Background(), e, in)
	if err == nil || !strings.Contains(err.Error(), "confluence delete of F-001-shot.png failed: HTTP 403") || !strings.Contains(err.Error(), "not permitted to delete") {
		t.Fatalf("err %v", err)
	}
	if p := c.pages["1"]; p.Version != 3 || p.Attachments["F-001-shot.png"] == nil || strings.Contains(c.writes[len(c.writes)-1], "F-001-shot.png") {
		t.Fatalf("page %+v writes %q", p, c.writes)
	}
}

// A finding ID with characters a file name may not have names its
// attachments with _ in their place, in the upload and in the body.
func TestConfluenceImageNameUnsafeID(t *testing.T) {
	c := &fakeConfluence{pages: map[string]*fakePage{}}
	r, e := confSetup(t, c)
	files := map[string][]byte{"F 1/x/shot.png": pngBytes(), "F 1/x/net.gif": []byte("GIF89a net")}
	in := confImages(t, files)
	in.Findings[0].Meta.ID = "F 1/x"
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	p := c.pages["1"]
	if a := p.Attachments["F_1_x-shot.png"]; a == nil || !bytes.Equal(a.Data, pngBytes()) || len(p.Attachments) != 2 {
		t.Fatalf("attachments %v", slices.Sorted(maps.Keys(p.Attachments)))
	}
	if body := c.writes[len(c.writes)-1]; !strings.Contains(body, `<ri:attachment ri:filename="F_1_x-shot.png" />`) {
		t.Fatalf("body %s", body)
	}
}

// A new page the service gives no id has nowhere to put the pictures.
func TestConfluenceNewPageWithoutID(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Method == "GET" {
			io.WriteString(w, `{"results":[]}`)
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	r, e := confSetup(t, &fakeConfluence{})
	e.Confluence.BaseURL = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	_, err := r.Run(context.Background(), e, confImages(t, confFiles()))
	if err == nil || err.Error() != "confluence push failed: the new page has no id" || !slices.Equal(calls, []string{"POST /rest/api/content"}) {
		t.Fatalf("err %v calls %v", err, calls)
	}
}

// An upload that fails fails the export with its picture named, and the
// page's body is not written.
func TestConfluenceImageUploadError(t *testing.T) {
	c := &fakeConfluence{pages: map[string]*fakePage{"55": {Title: "old title", Version: 4}}, failUpload: true}
	r, e := confSetup(t, c)
	in := confImages(t, confFiles())
	in.Known = map[string]Remote{"F-001": {ID: "55", Version: 4}}
	_, err := r.Run(context.Background(), e, in)
	if err == nil || !strings.Contains(err.Error(), "F-001-shot.png") || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "not permitted to create attachments") {
		t.Fatalf("err %v", err)
	}
	if p := c.pages["55"]; p.Version != 4 || count(c.calls, "PUT /rest/api/content/55") != 0 || count(c.calls, "POST /rest/api/content/55/child/attachment") != 1 {
		t.Fatalf("page v%d calls %v", p.Version, c.calls)
	}
	// a new page is made, stays empty
	c.calls, c.writes = nil, nil
	_, err = r.Run(context.Background(), e, confImages(t, confFiles()))
	if err == nil || !strings.Contains(err.Error(), "F-001-shot.png") || len(c.writes) != 1 || c.writes[0] != "<p />" || count(c.calls, "PUT /rest/api/content/1") != 0 {
		t.Fatalf("new: %v writes %q calls %v", err, c.writes, c.calls)
	}
}

// The Confluence HTML file keeps its pictures inline: it has no page to
// attach them to.
func TestConfluenceDownloadInlinesImages(t *testing.T) {
	r, _ := runner(t, "")
	res, err := r.Run(context.Background(), Exporter{ID: "c", Type: "confluence"}, confImages(t, confFiles()))
	if err != nil || !bytes.Contains(res.Data, []byte(`src="data:image/png;base64,`)) || !bytes.Contains(res.Data, []byte(`src="data:image/gif;base64,`)) || bytes.Contains(res.Data, []byte("ac:image")) {
		t.Fatalf("%v\n%s", err, res.Data)
	}
}
