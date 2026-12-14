package export

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// cloudSite takes the requests for a Cloud site, https://firm.atlassian.net,
// to a handler of the test. A request for any other host is an error.
type cloudSite struct{ srv *httptest.Server }

func (c cloudSite) Do(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "firm.atlassian.net" {
		return nil, &url.Error{Op: req.Method, URL: req.URL.String(), Err: fmt.Errorf("not the site: %s", req.URL)}
	}
	to, _ := url.Parse(c.srv.URL)
	req = req.Clone(req.Context())
	req.URL.Scheme, req.URL.Host = to.Scheme, to.Host
	return http.DefaultClient.Do(req)
}

func newCloudSite(t *testing.T, h http.Handler) cloudSite {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return cloudSite{srv}
}

func TestCloud(t *testing.T) {
	for host, want := range map[string]bool{
		"firm.atlassian.net": true, "Firm.Atlassian.NET": true, "firm.atlassian.net:443": true, "api.atlassian.com": true,
		"atlassian.net": false, "wiki.firm.example": false, "firm.atlassian.net.evil.example": false, "evilatlassian.net": false,
		"localhost:8090": false, "": false,
	} {
		if Cloud(host) != want {
			t.Errorf("Cloud(%q) = %v", host, !want)
		}
	}
}

// cloudPage is a page of the fake Cloud.
type cloudPage struct {
	Title, Status, Parent, Space string
	Version                      int
	Files                        map[string]*fakeAttachment // by file name
}

// fakeCloud is a Confluence Cloud as Atlassian documents it
// (developer.atlassian.com/cloud/confluence/rest/v2): pages, spaces and
// attachments at the v2 addresses, the upload of an attachment at v1, and
// 410 for the v1 addresses that are gone.
type fakeCloud struct {
	mu      sync.Mutex
	pages   map[string]*cloudPage
	spaces  map[string]string // key → id
	calls   []string
	writes  []string // the storage body of every page write
	logins  []string
	n       int
	perPage int // attachments a list gives at once (0: as asked)
}

func (c *fakeCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, r.Method+" "+r.URL.Path)
	u, p, _ := r.BasicAuth()
	c.logins = append(c.logins, u+":"+p)
	fail := func(code int, title, detail string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]any{{"status": code, "code": "X", "title": title, "detail": detail}}})
	}
	if rest, ok := strings.CutPrefix(r.URL.Path, "/wiki/rest/api/content/"); ok {
		if id, ok := strings.CutSuffix(rest, "/child/attachment"); ok && r.Method == "PUT" {
			c.upload(w, r, id)
			return
		}
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/wiki/api/v2/")
	if !ok {
		w.WriteHeader(410)
		io.WriteString(w, `{"statusCode":410,"message":"This deprecated endpoint has been removed."}`)
		return
	}
	answer := func(id string) {
		p := c.pages[id]
		json.NewEncoder(w).Encode(map[string]any{"id": id, "status": p.Status, "title": p.Title, "spaceId": p.Space, "parentId": p.Parent,
			"version": map[string]any{"number": p.Version},
			"_links":  map[string]string{"base": "https://firm.atlassian.net/wiki", "webui": "/spaces/SEC/pages/" + id}})
	}
	var body struct {
		ID, SpaceID, Status, Title, ParentID string
		Body                                 struct{ Representation, Value string }
		Version                              struct{ Number int }
	}
	if r.Method == "POST" || r.Method == "PUT" {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			fail(400, "Invalid request", err.Error())
			return
		}
		if body.Status != "current" || body.Title == "" || body.Body.Representation != "storage" || body.Body.Value == "" {
			fail(400, "Invalid request", fmt.Sprintf("%+v", body))
			return
		}
	}
	kind, id, _ := strings.Cut(path, "/")
	id, sub, _ := strings.Cut(id, "/")
	switch {
	case r.Method == "GET" && path == "spaces":
		res := []map[string]string{}
		for _, k := range r.URL.Query()["keys"] {
			if id := c.spaces[k]; id != "" {
				res = append(res, map[string]string{"id": id, "key": k, "status": "current"})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res})
	case r.Method == "POST" && path == "pages":
		if !slices.Contains(slices.Collect(maps.Values(c.spaces)), body.SpaceID) {
			fail(404, "Not Found", "space")
			return
		}
		for _, p := range c.pages {
			if p.Title == body.Title && p.Space == body.SpaceID {
				fail(400, "A page with this title already exists: A page already exists with the same TITLE in this space", "")
				return
			}
		}
		c.n++
		id := strconv.Itoa(c.n)
		c.pages[id] = &cloudPage{Title: body.Title, Status: "current", Parent: body.ParentID, Space: body.SpaceID, Version: 1}
		c.writes = append(c.writes, body.Body.Value)
		answer(id)
	case kind == "attachments" && r.Method == "DELETE" && sub == "":
		if _, err := strconv.ParseInt(id, 10, 64); err != nil { // documented as an int64
			fail(400, "Invalid id", id)
			return
		}
		for _, p := range c.pages {
			for name := range p.Files {
				if cloudAttID(name) == "att"+id {
					delete(p.Files, name)
					w.WriteHeader(204)
					return
				}
			}
		}
		fail(404, "Not Found", "")
	case kind != "pages" || c.pages[id] == nil:
		fail(404, "Not Found", "")
	case r.Method == "GET" && sub == "":
		answer(id)
	case r.Method == "PUT" && sub == "":
		p := c.pages[id]
		if body.ID != id {
			fail(400, "Invalid request", "the body has no id of the page")
			return
		}
		if body.Version.Number != p.Version+1 {
			fail(409, "Conflict", "Version must be incremented when updating a page.")
			return
		}
		p.Version, p.Title = body.Version.Number, body.Title
		if body.ParentID != "" {
			p.Parent = body.ParentID
		}
		c.writes = append(c.writes, body.Body.Value)
		answer(id)
	case r.Method == "GET" && sub == "attachments":
		// the next part is named by a cursor that says nothing to the reader
		names := slices.Sorted(maps.Keys(c.pages[id].Files))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit < 1 || limit > 250 {
			fail(400, "Invalid limit", r.URL.RawQuery)
			return
		}
		if c.perPage > 0 {
			limit = min(limit, c.perPage)
		}
		start := 0
		if cur := r.URL.Query().Get("cursor"); cur != "" {
			at, ok := strings.CutPrefix(cur, "at=+/")
			if !ok {
				fail(400, "Invalid cursor", cur)
				return
			}
			start, _ = strconv.Atoi(at)
		}
		end := min(start+limit, len(names))
		res := []map[string]any{}
		for _, name := range names[start:end] {
			f := c.pages[id].Files[name]
			res = append(res, map[string]any{"id": cloudAttID(name), "status": "current", "title": name, "pageId": id, "mediaType": f.Type, "comment": f.Comment})
		}
		links := map[string]string{"base": "https://firm.atlassian.net/wiki"}
		if end < len(names) {
			links["next"] = "/wiki/api/v2/pages/" + id + "/attachments?limit=" + strconv.Itoa(limit) + "&cursor=" + url.QueryEscape("at=+/"+strconv.Itoa(end))
		}
		json.NewEncoder(w).Encode(map[string]any{"results": res, "_links": links})
	default:
		w.WriteHeader(405)
	}
}

// cloudAttID is the id the fake gives a file, by its name: "att" and a number.
func cloudAttID(name string) string {
	n := 0
	for _, b := range []byte(name) {
		n = (n*31 + int(b)) % 1_000_003
	}
	return "att" + strconv.Itoa(n)
}

// upload is the one v1 call that is left: it makes a file or a new version.
func (c *fakeCloud) upload(w http.ResponseWriter, r *http.Request, id string) {
	p := c.pages[id]
	if p == nil {
		w.WriteHeader(404)
		return
	}
	if r.Header.Get("X-Atlassian-Token") == "" {
		w.WriteHeader(403)
		io.WriteString(w, `{"message":"XSRF check failed"}`)
		return
	}
	file, fh, err := r.FormFile("file")
	if err != nil || r.FormValue("minorEdit") == "" { // required by the docs
		w.WriteHeader(400)
		return
	}
	data, _ := io.ReadAll(file)
	if p.Files == nil {
		p.Files = map[string]*fakeAttachment{}
	}
	f := p.Files[fh.Filename]
	if f == nil {
		f = &fakeAttachment{}
		p.Files[fh.Filename] = f
	}
	f.Data, f.Type, f.Comment, f.Version = data, fh.Header.Get("Content-Type"), r.FormValue("comment"), f.Version+1
	json.NewEncoder(w).Encode(map[string]any{"results": []map[string]any{{"id": cloudAttID(fh.Filename), "title": fh.Filename}}})
}

func cloudSetup(t *testing.T, c *fakeCloud) (*Runner, Exporter) {
	t.Helper()
	if c.pages == nil {
		c.pages = map[string]*cloudPage{}
	}
	c.spaces = map[string]string{"SEC": "777", "OTHER": "888"}
	r, _ := runner(t, "")
	r.HTTP = newCloudSite(t, c)
	r.Getenv = serverKey("bot@firm", "tok123")
	return r, Exporter{ID: "c", Type: "confluence", Confluence: &ConfluenceConf{BaseURL: "https://firm.atlassian.net/wiki", Space: "SEC", ParentID: "12",
		UserEnv: "CONFLUENCE_USER", TokenEnv: "CONFLUENCE_TOKEN"}}
}

// On Confluence Cloud a finding becomes a page in the destination's space,
// and the next send, given that page, updates it.
func TestConfluenceCloudCreatesThenUpdates(t *testing.T) {
	c := &fakeCloud{}
	r, e := cloudSetup(t, c)
	res, err := r.Run(context.Background(), e, oneFinding(t))
	if err != nil {
		t.Fatal(err)
	}
	it := res.Items[0]
	if it.Action != "created" || it.Remote != (Remote{ID: "1", Version: 1}) || it.URL != "https://firm.atlassian.net/wiki/spaces/SEC/pages/1" || res.URL != it.URL || !res.Pushed {
		t.Fatalf("first send %+v", res)
	}
	if p := c.pages["1"]; p.Title != "F-001 SQL injection — ACME Web" || p.Space != "777" || p.Parent != "12" || !strings.Contains(c.writes[0], "<h2>Description</h2>") {
		t.Fatalf("page %+v writes %q", p, c.writes)
	}
	if !slices.Equal(c.calls, []string{"GET /wiki/api/v2/spaces", "POST /wiki/api/v2/pages"}) || c.logins[1] != "bot@firm:tok123" {
		t.Fatalf("calls %v logins %v", c.calls, c.logins)
	}
	c.pages["1"].Version = 4 // edited at Confluence since
	in := oneFinding(t)
	in.Known = map[string]Remote{"F-001": it.Remote}
	res, err = r.Run(context.Background(), e, in)
	if err != nil {
		t.Fatal(err)
	}
	if it := res.Items[0]; it.Action != "updated" || it.Remote != (Remote{ID: "1", Version: 5}) || it.URL != "https://firm.atlassian.net/wiki/spaces/SEC/pages/1" || c.n != 1 {
		t.Fatalf("second send %+v calls %v", it, c.calls)
	}
}

// A remembered page that is gone, in the trash or in another space is not
// written: a new one is made.
func TestConfluenceCloudKnownPageNotUsable(t *testing.T) {
	for what, p := range map[string]*cloudPage{
		"gone":          nil,
		"in the trash":  {Title: "old", Status: "trashed", Space: "777", Version: 3},
		"another space": {Title: "old", Status: "current", Space: "888", Version: 3},
	} {
		c := &fakeCloud{pages: map[string]*cloudPage{}}
		if p != nil {
			c.pages["55"] = p
		}
		r, e := cloudSetup(t, c)
		in := oneFinding(t)
		in.Known = map[string]Remote{"F-001": {ID: "55", Version: 3}}
		res, err := r.Run(context.Background(), e, in)
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if it := res.Items[0]; it.Action != "created" || it.Remote.ID != "1" || p != nil && p.Version != 3 {
			t.Errorf("%s: %+v calls %v", what, it, c.calls)
		}
	}
}

// Pictures on Confluence Cloud: a new page is made first, they are uploaded,
// then the text that shows them is written. Unchanged ones are not sent
// again, a changed one is a new version, one no longer shown is deleted, and
// files a person attached stay.
func TestConfluenceCloudPictures(t *testing.T) {
	c := &fakeCloud{}
	r, e := cloudSetup(t, c)
	files := confFiles()
	res, err := r.Run(context.Background(), e, confImages(t, files))
	if err != nil {
		t.Fatal(err)
	}
	upload := "PUT /wiki/rest/api/content/1/child/attachment"
	if want := []string{"GET /wiki/api/v2/spaces", "POST /wiki/api/v2/pages", upload, upload, "PUT /wiki/api/v2/pages/1"}; !slices.Equal(c.calls, want) {
		t.Fatalf("calls %v", c.calls)
	}
	if it := res.Items[0]; it.Action != "created" || it.Remote != (Remote{ID: "1", Version: 2}) || !strings.Contains(c.writes[1], `ri:filename="F-001-shot.png"`) {
		t.Fatalf("item %+v writes %q", it, c.writes)
	}
	p := c.pages["1"]
	if f := p.Files["F-001-shot.png"]; len(p.Files) != 2 || f == nil || string(f.Data) != string(pngBytes()) || f.Type != "image/png" || f.Comment != sum(pngBytes()) {
		t.Fatalf("files %+v", p.Files)
	}

	// many files of a person's, so that the list comes in parts
	for i := range 7 {
		p.Files[fmt.Sprintf("by-hand-%d.png", i)] = &fakeAttachment{Comment: "mine", Version: 1}
	}
	c.perPage = 2
	known := map[string]Remote{"F-001": res.Items[0].Remote}
	c.calls = nil
	in := confImages(t, files)
	in.Known = known
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	if n := count(c.calls, "GET /wiki/api/v2/pages/1/attachments"); n != 5 || count(c.calls, upload) != 0 {
		t.Fatalf("unchanged: %d lists, calls %v", n, c.calls)
	}

	files["F-001/shot.png"] = append(pngBytes(), 0)
	c.calls = nil
	in = confImages(t, files)
	in.Known = known
	in.Findings[0].SetSection("Impact", "![shot](attachments/shot.png)") // net.gif taken out
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	if f := p.Files["F-001-shot.png"]; count(c.calls, upload) != 1 || f.Version != 2 || f.Comment != sum(f.Data) || p.Files["F-001-net.gif"] != nil || len(p.Files) != 8 {
		t.Fatalf("changed: files %v calls %v", slices.Sorted(maps.Keys(p.Files)), c.calls)
	}
}

// What Confluence Cloud refuses is told in its words, in the form v2 has
// for errors, and a space that is not there by its key.
func TestConfluenceCloudErrors(t *testing.T) {
	c := &fakeCloud{pages: map[string]*cloudPage{"55": {Title: "F-001 SQL injection — ACME Web", Status: "current", Space: "777", Version: 1}}}
	r, e := cloudSetup(t, c)
	_, err := r.Run(context.Background(), e, oneFinding(t))
	if err == nil || !strings.Contains(err.Error(), "HTTP 400 A page with this title already exists") || !strings.Contains(err.Error(), "no page is remembered") {
		t.Errorf("title taken: %v", err)
	}
	e.Confluence.Space = "NOPE"
	if _, err = r.Run(context.Background(), e, oneFinding(t)); err == nil || !strings.Contains(err.Error(), "space NOPE") {
		t.Errorf("no such space: %v", err)
	}
	r.Getenv = serverKey("", "tok123")
	if _, err = r.Run(context.Background(), e, oneFinding(t)); err == nil || !strings.Contains(err.Error(), "CONFLUENCE_USER") {
		t.Errorf("no user name: %v", err)
	}
}

// The address of a Cloud site is right with and without its /wiki, and as
// it is copied from the browser.
func TestConfluenceCloudAddress(t *testing.T) {
	for _, base := range []string{"https://firm.atlassian.net", "https://firm.atlassian.net/", "https://firm.atlassian.net/wiki/", "https://firm.atlassian.net/wiki/spaces/SEC/overview"} {
		c := &fakeCloud{}
		r, e := cloudSetup(t, c)
		e.Confluence.BaseURL = base
		if _, err := r.Run(context.Background(), e, oneFinding(t)); err != nil || c.n != 1 {
			t.Errorf("%s: %v, calls %v", base, err, c.calls)
		}
	}
}

// Jira Cloud has no /search any more: an issue is found by its label at
// /search/jql. The rest of its v2 API is as Data Center's.
func TestJiraCloudSearch(t *testing.T) {
	j := &fakeJira{issues: map[string][]string{}, cloud: true}
	r, _ := runner(t, "")
	r.HTTP = newCloudSite(t, j)
	r.Getenv = serverKey("bot@firm", "tok123")
	e := Exporter{ID: "j", Type: "jira", Jira: &JiraConf{BaseURL: "https://firm.atlassian.net", Project: "PEN", IssueType: "Bug", UserEnv: "JIRA_USER", TokenEnv: "JIRA_TOKEN"}}
	for _, want := range []string{"created", "updated"} {
		res, err := r.Run(context.Background(), e, oneFinding(t))
		if err != nil {
			t.Fatal(err)
		}
		if it := res.Items[0]; it.Action != want || it.Remote.ID != "PEN-1" || it.URL != "https://firm.atlassian.net/browse/PEN-1" || j.n != 1 {
			t.Fatalf("%s: %+v calls %v", want, it, j.calls)
		}
	}
}
