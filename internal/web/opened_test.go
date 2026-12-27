package web

import (
	"bytes"
	"encoding/json"
	"image/color"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

// editorHeaders are the headers of a request the editor b sends: htmx adds the
// ones its form names (hx-headers).
func editorHeaders(t *testing.T, b string) map[string]string {
	t.Helper()
	h := map[string]string{"HX-Request": "true"}
	if _, after, ok := strings.Cut(b, " hx-headers='"); ok {
		own, _, _ := strings.Cut(after, "'")
		if err := json.Unmarshal([]byte(own), &h); err != nil {
			t.Fatalf("hx-headers %s: %v", own, err)
		}
	}
	return h
}

// fileFrom uploads a file as the editor with the headers hdr sends it.
func (e *env) fileFrom(t *testing.T, user, path, name string, data []byte, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	body, ct := uploadForm(t, "", name, data)
	req := e.uploadReq(user, ct, bytes.NewReader(body))
	req.URL.Path = path
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// closedWhileOpen opens every editor of the finding as user, lets change close
// the finding, and sends what the editors send: each is refused with why, and
// nothing is written. An editor opened after that saves, for who may edit it.
func (e *env) closedWhileOpen(t *testing.T, what, user, why string, change func()) {
	t.Helper()
	parts := []string{"title", "details", "assets", "cvss", "refs", "s/Impact"}
	open, hdr := map[string]url.Values{}, map[string]map[string]string{}
	for _, p := range parts {
		rec := e.do(t, user, "GET", fshort+"/"+p+"/edit", nil, hxReq)
		if rec.Code != 200 {
			t.Fatalf("%s: %s does not open for %s: %d", what, p, user, rec.Code)
		}
		open[p], hdr[p] = editorForm(rec.Body.String()), editorHeaders(t, rec.Body.String())
	}
	open["title"].Set("title", "Typed title")
	open["details"].Set("row:Location", "typed row")
	open["assets"].Set("host_0", "typed.example")
	open["cvss"].Set("AV", "A")
	open["refs"].Set("n", "1")
	open["refs"].Set("ref_0", "CWE-89")
	open["s/Impact"].Set("body", "typed text")
	change()

	before := e.commits(t)
	refused := func(part string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if b := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusForbidden || b != why || e.commits(t) != before {
			t.Errorf("%s, %s: %s answers %d with %d commits, want 403 %q: %.200s", what, user, part, rec.Code, e.commits(t)-before, why, b)
			before = e.commits(t)
		}
	}
	all := []sent{}
	for _, p := range parts {
		all = append(all, sent{p, open[p]})
	}
	refused("Save all", e.do(t, user, "POST", fshort+"/save-all", allForm(all...), hdr["title"]))
	for _, p := range parts {
		refused(p, e.do(t, user, "POST", fshort+"/"+p, open[p], hdr[p]))
	}
	// drawn again it would have the status now, and its next Save would go in
	refused("a CVSS pick", e.do(t, user, "POST", fshort+"/cvss/calc", open["cvss"], hdr["cvss"]))
	refused("Add row of the assets", e.do(t, user, "POST", fshort+"/assets", with(open["assets"], "op", "add"), hdr["assets"]))
	refused("Add row of Classification", e.do(t, user, "POST", fshort+"/refs", with(open["refs"], "op", "add"), hdr["refs"]))
	refused("a file", e.fileFrom(t, user, fshort+"/attachments", "typed.txt", []byte("a file"), hdr["s/Impact"]))
	refused("a redaction", e.fileFrom(t, user, fshort+"/attachments/shot.png/redact", "blob", testPNG(t, color.Black), hdr["s/Impact"]))

	rec := e.do(t, user, "GET", fshort+"/s/Impact/edit", nil, hxReq)
	if rec.Code == http.StatusForbidden && user == "alice" {
		return // the author may not edit it any more
	}
	b := rec.Body.String()
	if rec = e.do(t, user, "POST", fshort+"/s/Impact", with(editorForm(b), "body", "typed on purpose, "+what), editorHeaders(t, b)); rec.Code != 200 || e.commits(t) != before+1 {
		t.Errorf("%s, %s: opened on the closed finding it answers %d with %d commits: %.200s", what, user, rec.Code, e.commits(t)-before, rec.Body.String())
	}
	if rec = e.fileFrom(t, user, fshort+"/attachments", "more.txt", []byte("a file"), editorHeaders(t, b)); rec.Code != 200 {
		t.Errorf("%s, %s: a file from it answers %d: %.200s", what, user, rec.Code, rec.Body.String())
	}
}

// An editor that was opened before the finding was merged, withdrawn, approved
// or completed saves nothing into it: who typed it does not know.
func TestSaveOfAnEditorOpenedBefore(t *testing.T) {
	std := func() (*env, string) {
		e := setup(t)
		e.rated(t)
		if rec := e.sendFile(t, "alice", fpath+"/attachments", "shot.png", testPNG(t, color.White)); rec.Code != 200 {
			t.Fatal(rec.Code)
		}
		e.teamRole(t, "acme", "carol", store.MemberLead)
		return e, e.second(t, "alice")
	}
	const merged, withdrawn, complete = "not saved: F-001 was merged into F-002", "not saved: F-001 is withdrawn now", "not saved: F-001 is complete now"
	for _, user := range []string{"alice", "carol", "dora"} {
		e, dst := std()
		e.closedWhileOpen(t, "merged", user, merged, func() {
			if err := e.srv.Store.Merge("acme", fdir, dst, wDora); err != nil {
				t.Fatal(err)
			}
		})
	}
	e, _ := std()
	e.closedWhileOpen(t, "withdrawn", "dora", withdrawn, func() {
		if err := withdrawOther(e.srv.Store, fdir, "out of scope", wAlice); err != nil {
			t.Fatal(err)
		}
	})
	e, dst := std()
	e.closedWhileOpen(t, "approved", "carol", complete, func() { e.toComplete(t) })
	// an approved one that is opened, and then merged
	e.closedWhileOpen(t, "approved, then merged", "dora", merged, func() {
		if err := e.srv.Store.Merge("acme", fdir, dst, wDora); err != nil {
			t.Fatal(err)
		}
	})

	for what, why := range map[string]string{"merged": merged, "completed": complete} {
		e := setupSimple(t)
		if rec := e.sendFile(t, "anna", fpath+"/attachments", "shot.png", testPNG(t, color.White)); rec.Code != 200 {
			t.Fatal(rec.Code)
		}
		dst := e.second(t, "anna")
		e.closedWhileOpen(t, "simple workflow, "+what, "ben", why, func() {
			if what == "completed" {
				e.toCompleteSimple(t)
			} else if err := e.srv.Store.Merge("acme", fdir, dst, wAnna); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// readFunc is a reader made of a function.
type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

// A file that was on its way when the finding was merged is refused as well.
func TestFileOnItsWayFromAnEditorOpenedBefore(t *testing.T) {
	e := setup(t)
	dst := e.second(t, "alice")
	hdr := editorHeaders(t, e.do(t, "dora", "GET", fshort+"/s/Impact/edit", nil, hxReq).Body.String())
	body, ct := uploadForm(t, "", "typed.txt", []byte("a file"))
	merge := readFunc(func([]byte) (int, error) {
		if err := e.srv.Store.Merge("acme", fdir, dst, wDora); err != nil {
			t.Error(err)
		}
		return 0, io.EOF
	})
	half := len(body) / 2
	req := e.uploadReq("dora", ct, io.MultiReader(bytes.NewReader(body[:half]), merge, bytes.NewReader(body[half:])))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if b := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusForbidden || b != "not saved: F-001 was merged into F-002" {
		t.Errorf("%d %q", rec.Code, b)
	}
	e.nothingStored(t)
}

// An editor of a template or of the report has no status to name. Take theirs, a
// button inside a finding's editor, opens it anew: that is no text to refuse.
func TestEditorOpenedWithoutAStatus(t *testing.T) {
	e := setup(t)
	if err := e.srv.Store.SaveTemplate("a-first", wAlice, func(*finding.Finding) (*finding.Finding, error) { return e.srv.Store.NewTemplate("A first"), nil }); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"/templates/a-first/details/edit", "/templates/a-first/refs/edit", "/templates/a-first/cvss/edit", "/templates/a-first/s/Description/edit", "/e/acme/report/s/Scope/edit"} {
		rec := e.do(t, "alice", "GET", at, nil, hxReq)
		if b := rec.Body.String(); rec.Code != 200 || !strings.Contains(b, "data-guard") || strings.Contains(b, "hx-headers") {
			t.Errorf("%s: %d, %s", at, rec.Code, between(b, "<form", ">"))
		}
	}
	hdr := editorHeaders(t, e.do(t, "dora", "GET", fshort+"/s/Impact/edit", nil, hxReq).Body.String())
	e.toComplete(t)
	if rec := e.do(t, "dora", "GET", fshort+"/s/Impact/edit", nil, hdr); rec.Code != 200 || editorHeaders(t, rec.Body.String())["X-Yars-Opened"] != "complete" {
		t.Errorf("opened anew: %d %.200s", rec.Code, rec.Body.String())
	}
}

// What a script sends for an editor says in which status it was opened too: Save
// all, a file, and a draft that is drawn again (Restore).
func TestScriptsForAnEditorOpenedBefore(t *testing.T) {
	js := script(t, "app.js")
	wantAll(t, "yarsOpened", jsFunc(t, js, "function yarsOpened(", "\n}"), "form.getAttribute('hx-headers')")
	inOrder(t, "Save all", jsFunc(t, js, "if (!btn || btn.id !== 'save-all') return;", "// A refused Save all"),
		"yarsOpenedFirst(forms)", "evt.detail.headers[k] = ", "evt.detail.formData.append('part', part);")
	wantAll(t, "Restore", jsFunc(t, js, "var via = form.getAttribute('data-draft-via');", "yarsDraftPut(form, d);"), "headers: yarsOpened(form)")
	up := script(t, "upload.js")
	wantAll(t, "yarsPost", jsFunc(t, up, "function yarsPost(", "x.send(fd);"), "x.setRequestHeader(k, headers[k])")
	wantAll(t, "yarsUpload", jsFunc(t, up, "function yarsUpload(", ".then("), "yarsOpened(host)")
}
