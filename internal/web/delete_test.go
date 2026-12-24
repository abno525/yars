package web

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// archivedAt archives an engagement unless it is archived, and is the time
// the page of its deletion carries.
func (e *env) archivedAt(t *testing.T, id string) string {
	t.Helper()
	st := e.srv.Store
	m, err := st.EngMeta(id)
	if err == nil && !m.Archived {
		if err = st.Archive(id, wDora); err == nil {
			m, err = st.EngMeta(id)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return m.ArchivedAt
}

// deleteEng deletes an engagement as dora, past the website.
func (e *env) deleteEng(t *testing.T, id string) {
	t.Helper()
	if err := e.srv.Store.DeleteEngagement(id, e.archivedAt(t, id), func() (config.User, error) { return wDora, nil }); err != nil {
		t.Fatal(err)
	}
}

const deletePath = "/e/acme/delete"

// pressDelete sends the page's form as user.
func (e *env) pressDelete(t *testing.T, user, typed, at string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, user, "POST", deletePath, url.Values{"confirm": {typed}, "archived": {at}}, nil)
}

// stillThere wants acme whole: its folder, its finding, no record and no
// audit line of a deletion.
func (e *env) stillThere(t *testing.T, what string) {
	t.Helper()
	st := e.srv.Store
	if fs, err := st.FindingDirs("acme"); err != nil || len(fs) != 1 {
		t.Errorf("%s: findings %v %v", what, fs, err)
	}
	if gone, err := st.IDDeleted("acme"); gone || err != nil {
		t.Errorf("%s: a record %v %v", what, gone, err)
	}
	var n int
	if err := st.DB().QueryRow("SELECT count(*) FROM audit WHERE action = 'eng.delete'").Scan(&n); err != nil || n != 0 {
		t.Errorf("%s: %d audit lines %v", what, n, err)
	}
}

// deleteForm is the page's form, and the slot of its error.
func deleteForm(b string) (form, slot string) {
	form = between(b, `<form class="newf"`, "</form>")
	return form, strings.TrimPrefix(between(form, `<div class="errslot">`, "</div>"), `<div class="errslot">`)
}

// The page says what goes with the engagement and what stays, in the words
// and the order of the other pages, and nothing it has none of.
func TestDeletePage(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	e.retestOfTest(t, "rt")
	for i := 1; i <= 6; i++ {
		e.keepIssue(t, wDora, "0."+strconv.Itoa(i), store.IssueDraft)
	}
	e.toVerification(t)
	if err := st.Transition("acme", fdir, workflow.Clear, "", wBob); err != nil {
		t.Fatal(err)
	}
	for _, title := range []string{"XSS", "CSRF", "SSRF"} {
		if _, err := st.CreateFinding("acme", title, e.authorOf(wAlice)); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DB().TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-004", db.State{Status: "reported"}) }); err != nil {
		t.Fatal(err)
	}
	st.Invalidate("acme")
	for _, r := range []db.ExportRemote{{Destination: "wiki", Eng: "acme", Finding: "F-001"}, {Destination: "jira", Eng: "acme", Finding: "F-001"}, {Destination: "jira", Eng: "acme", Finding: "F-004"}} {
		if err := st.DB().SetExportRemote(r); err != nil {
			t.Fatal(err)
		}
	}
	scan := nessusFile(scanItem{id: 1, sev: 3, title: "SMB signing", hosts: 1}, scanItem{id: 2, sev: 1, title: "Old TLS", hosts: 2})
	if rec := e.importScan(t, "alice", "/e/acme/scans", "two.nessus", scan); rec.Code != http.StatusSeeOther {
		t.Fatalf("import %d %.300s", rec.Code, rec.Body.String())
	}
	at := e.archivedAt(t, "acme")
	rec := e.do(t, "dora", "GET", deletePath, nil, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	b := rec.Body.String()
	noInline(t, "the page", b)
	// app.js finds the page's own dialog by this id
	if n := strings.Count(b, ` id="confirm"`); n != 1 {
		t.Errorf("%d elements with the id of the confirmation dialog", n)
	}
	form, slot := deleteForm(b)
	if slot != "" {
		t.Errorf("an error: %s", slot)
	}
	wantAll(t, "the page", b, `<title>Delete ACME Web · YARS</title>`)
	wantAll(t, "the form", form, ` method="post" action="/e/acme/delete">`,
		`<nav class="crumbs"><a href="/e/acme" data-list="acme">ACME Web</a></nav>`, `<h1 title="ACME Web">Delete ACME Web</h1>`,
		`<a class="btn secondary w128" href="/e/acme" data-list="acme">Cancel</a>`, `<button class="btn danger w128">Delete</button>`,
		`<table class="kv details purgekv flush"><thead><tr><th scope="col">Field</th><th scope="col">Value</th></tr></thead>`,
		`<tr><th>Engagement</th><td title="ACME Web">ACME Web</td></tr>`, `<tr><th>ID</th><td class="mono" title="acme">acme</td></tr>`,
		`<tr><th>Type</th><td><span class="tag etype-pentest">Pentest</span></td></tr>`,
		`<tr><th>Archived</th><td>`+string(day(at))+` · dora</td></tr>`,
		`<tr><th>Findings</th><td title="Draft 2 · Signed off 1 · Reported 1">Draft 2 · Signed off 1 · Reported 1</td></tr>`,
		`<tr><th>Attachments</th><td title="1 · 4.9 KB">1 · 4.9 KB</td></tr>`,
		`<tr><th>Scan issues</th><td title="2">2</td></tr>`,
		`<tr><th>Issued reports</th><td title="0.6 · 0.5 · 0.4 · 0.3 · 0.2 and 1 more">0.6 · 0.5 · 0.4 · 0.3 · 0.2 and 1 more</td></tr>`,
		`<tr><th>Retests</th><td title="RT"><a href="/e/rt">RT</a></td></tr>`,
		`<tr><th>Sent</th><td title="jira 2 · wiki 1">jira 2 · wiki 1</td></tr>`,
		`<tr><th><label for="confirm-id">ID to confirm</label></th><td><input class="monoin w360" id="confirm-id" name="confirm" value="" autocomplete="off" spellcheck="false" autofocus></td></tr>`,
		`<input type="hidden" name="archived" value="`+at+`">`)

	// a finding file that does not parse goes too, and is said to
	if err := os.WriteFile(filepath.Join(e.dir, "engagements", "acme", "findings", "F-002-xss", "finding.md"), []byte("no front matter"), 0o644); err != nil {
		t.Fatal(err)
	}
	st.Invalidate("acme")
	form, _ = deleteForm(e.do(t, "dora", "GET", deletePath, nil, nil).Body.String())
	wantAll(t, "with a broken file", form, `>Draft 1 · Signed off 1 · Reported 1 · Unreadable 1</td>`)

	// an engagement with nothing in it; the retest is told from a pentest
	if err := st.CreateEngagement(store.Engagement{ID: "bare", Name: "Bare", Type: "retest", Source: "acme"}, e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	e.archivedAt(t, "bare")
	form, _ = deleteForm(e.do(t, "dora", "GET", "/e/bare/delete", nil, nil).Body.String())
	const none = `<td><span class="muted">None</span></td>`
	wantAll(t, "an empty one", form, `<span class="tag etype-retest">Retest</span>`, `<th>Findings</th>`+none, `<th>Attachments</th>`+none, `<th>Scan issues</th>`+none, `<th>Issued reports</th>`+none,
		`<th>Retests</th>`+none, `<th>Sent</th>`+none)
}

// In the simple workflow every account is a director: it has the page, with
// that workflow's states, and the deletion.
func TestDeletePageSimple(t *testing.T) {
	e := setupSimple(t)
	at := e.archivedAt(t, "acme")
	form, _ := deleteForm(e.do(t, "ben", "GET", deletePath, nil, nil).Body.String())
	wantAll(t, "ben's page", form, `>Draft 1</td>`, `name="archived" value="`+at+`"`)
	if rec := e.pressDelete(t, "ben", "acme", at); rec.Code != http.StatusSeeOther {
		t.Fatalf("%d:\n%s", rec.Code, rec.Body.String())
	}
}

// The deletion leads to the list of deleted engagements, and is the
// director's: the ID may have spaces around it, as a paste has.
func TestDeletePost(t *testing.T) {
	e := setup(t)
	rec := e.pressDelete(t, "dora", " acme ", e.archivedAt(t, "acme"))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/engagements?show=deleted" {
		t.Fatalf("%d %q:\n%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	r, ok, err := e.srv.Store.DB().DeletedEngagement("acme")
	if err != nil || !ok || r.DeletedBy != "dora" || r.Findings != 1 || r.Finished == "" {
		t.Fatalf("record %+v %v %v", r, ok, err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "engagements", "acme")); !os.IsNotExist(err) {
		t.Errorf("the folder: %v", err)
	}
	for _, p := range []string{"/e/acme", fpath, "/e/acme/export", deletePath} {
		if rec := e.do(t, "dora", "GET", p, nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
}

// What is refused deletes nothing. A wrong ID keeps what was typed; another
// archive than the page's is said, and the page then carries its time.
func TestDeletePostRefused(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.addUser(t, config.User{Username: "ann", Role: "pentester", IsAdmin: true})
	e.addUser(t, config.User{Username: "eve", Role: "pentester"})
	plain := func(what, user, method string, code int, words string) {
		t.Helper()
		rec := e.do(t, user, method, deletePath, url.Values{"confirm": {"acme"}, "archived": {"x"}}, nil)
		if b := rec.Body.String(); rec.Code != code || !strings.Contains(b, words) {
			t.Errorf("%s: %s by %s: %d %.300s", what, method, user, rec.Code, b)
		}
	}
	for _, m := range []string{"GET", "POST"} {
		plain("open", "dora", m, http.StatusForbidden, "Archive the engagement first")
	}
	at := e.archivedAt(t, "acme")
	for _, m := range []string{"GET", "POST"} {
		for _, u := range []string{"alice", "bob", "ann"} {
			plain("archived", u, m, http.StatusForbidden, "only a director can delete an engagement")
		}
		plain("archived", "eve", m, http.StatusNotFound, "not found")
	}
	again := func(what, typed, time, now string, code int, words string) {
		t.Helper()
		rec := e.pressDelete(t, "dora", typed, time)
		form, slot := deleteForm(rec.Body.String())
		if rec.Code != code || slot != `<p class="error" title="`+words+`">`+words+`</p>` || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %s", what, rec.Code, slot)
		}
		wantAll(t, what, form, `name="confirm" value="`+strings.TrimSpace(typed)+`"`, `name="archived" value="`+now+`"`)
	}
	const noMatch, since = "The ID does not match", "Archived again since the page was opened"
	again("another ID", "acme-2", at, at, http.StatusBadRequest, noMatch)
	again("another case", "ACME", at, at, http.StatusBadRequest, noMatch)
	again("no ID", " ", at, at, http.StatusBadRequest, noMatch)
	again("no time", "acme", "", at, http.StatusConflict, since)
	const later = "2031-02-03T04:05:06Z"
	if _, err := st.DB().Exec("UPDATE engagement_meta SET archived_at = ? WHERE eng = 'acme'", later); err != nil {
		t.Fatal(err)
	}
	again("another archive", "acme", at, later, http.StatusConflict, since)
	if err := st.Unarchive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	plain("reopened", "dora", "POST", http.StatusForbidden, "Archive the engagement first")
	e.stillThere(t, "after them all")
}

// The deletion waits for a push that holds the engagement's lock, and asks
// then who presses: the role, the session and the password as they are now.
func TestDeletePostAfterAWait(t *testing.T) {
	for _, c := range []struct {
		name  string
		meant func(*env) error
		code  int
		words string
	}{
		{"no director any more", func(e *env) error { return e.srv.Store.DB().SetRole("dora", "pentester") }, http.StatusForbidden, "only a director can delete an engagement"},
		{"logged out", func(e *env) error { e.srv.Auth.Logout(e.toks["dora"]); return nil }, http.StatusUnauthorized, "Session expired"},
		{"a new password to set", func(e *env) error {
			_, err := e.srv.Store.DB().Exec("UPDATE users SET must_change = 1 WHERE username = 'dora'")
			return err
		}, http.StatusForbidden, "Set a new password first"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			at := e.archivedAt(t, "acme")
			unlock := e.srv.Store.LockEngagement("acme")
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- e.pressDelete(t, "dora", "acme", at) }()
			e.waitsForLock(t, "acme")
			err := c.meant(e)
			unlock()
			rec := <-done
			if err != nil {
				t.Fatal(err)
			}
			if b := rec.Body.String(); rec.Code != c.code || !strings.Contains(b, c.words) {
				t.Errorf("%d %.300s", rec.Code, b)
			}
			e.stillThere(t, c.name)
		})
	}
}

// Sent twice, the second finds no engagement.
func TestDeleteTwice(t *testing.T) {
	e := setup(t)
	at := e.archivedAt(t, "acme")
	for i, code := range []int{http.StatusSeeOther, http.StatusNotFound} {
		if rec := e.pressDelete(t, "dora", "acme", at); rec.Code != code {
			t.Fatalf("%d: %d:\n%s", i, rec.Code, rec.Body.String())
		}
	}
	if n := len(e.log.With("request failed")); n != 0 {
		t.Errorf("logged as the server's error:\n%s", e.log.Text())
	}
}

// A report made before the deletion is in memory for ten minutes. Nobody gets
// it any more, directors and admins neither, who open every engagement.
func TestDeletedExportIsNotDownloaded(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.addUser(t, config.User{Username: "ann", Role: "pentester", IsAdmin: true})
	e.exporters(t, fakePandoc)
	files := map[string]string{}
	for _, u := range []string{"dora", "ann"} {
		e.pressPDF(t, u)
		files[u] = jobDownload(t, e.jobEnded(t, u))
		if rec := e.do(t, u, "GET", files[u], nil, nil); rec.Code != http.StatusOK {
			t.Fatalf("%s before it: %d", u, rec.Code)
		}
	}
	const issued = issuedPath + "1.0"
	e.keepIssue(t, wDora, "1.0", store.IssueFinal)
	if rec := e.do(t, "dora", "GET", issued, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("the issued report before it: %d", rec.Code)
	}
	if rec := e.pressDelete(t, "dora", "acme", e.archivedAt(t, "acme")); rec.Code != http.StatusSeeOther {
		t.Fatalf("the deletion: %d", rec.Code)
	}
	for u, file := range files {
		if rec := e.do(t, u, "GET", file, nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s's file: %d", u, rec.Code)
		}
		rec := e.do(t, u, "GET", strings.Replace(file, "/download/", "/job/", 1), nil, nil)
		if b := rec.Body.String(); rec.Code != http.StatusOK || !strings.Contains(b, `id="export-job"`) || strings.Contains(b, "ready") || strings.Contains(b, "/export") {
			t.Errorf("%s's slot: %d %s", u, rec.Code, b)
		}
	}
	if j, ok := e.srv.MCPExports().Job(wDora, "acme", ""); ok {
		t.Errorf("MCP tells of it: %+v", j)
	}
	if rec := e.do(t, "dora", "GET", issued, nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("the issued report: %d", rec.Code)
	}
}

// An issue whose PDF is being made while the engagement is deleted finds none
// at its end, and leaves no file and no version.
func TestIssueOfADeletedEngagement(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, gatedPandoc)
	_, err := e.issueWhile(t, "acme", "0.1", store.IssueDraft, func() { e.deleteEng(t, "acme") })
	if !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the job ended with %v", err)
	}
	if files, _ := os.ReadDir(filepath.Join(e.dir, ".yars", "issued", "acme")); len(files) != 0 || len(e.issuedOf(t, "acme")) != 0 {
		t.Errorf("issued all the same: %v %+v", files, e.issuedOf(t, "acme"))
	}
}

// A deletion can wait for a push longer than the server's write timeout.
func TestDeleteOutlivesWriteTimeout(t *testing.T) {
	e := setupSerial(t)
	at := e.archivedAt(t, "acme")
	unlock := e.srv.Store.LockEngagement("acme")
	go func() { time.Sleep(time.Second); unlock() }()
	hs := e.srv.HTTPServer("127.0.0.1:0")
	hs.WriteTimeout = 300 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	req, _ := http.NewRequest("POST", "http://"+ln.Addr().String()+deletePath, strings.NewReader(url.Values{"confirm": {"acme"}, "archived": {at}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["dora"]})
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("code %d", resp.StatusCode)
	}
}

// Directors and admins have a fourth filter with the records of the deleted
// engagements, the newest first: no name, no client and no link. Nobody else
// is told of them, and the other filters count what is there.
func TestDeletedList(t *testing.T) {
	e := setup(t)
	st := e.srv.Store
	e.addUser(t, config.User{Username: "ann", Role: "pentester", IsAdmin: true})
	list := func(user, show string) (nav, table string) {
		t.Helper()
		rec := e.do(t, user, "GET", "/engagements"+show, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: %d", user, show, rec.Code)
		}
		return between(rec.Body.String(), `aria-label="Show"`, "</nav>"), between(rec.Body.String(), `<table class="table englist"`, "</table>")
	}
	nav, table := list("dora", "?show=deleted")
	wantAll(t, "none deleted", nav, `<a class="on" aria-keyshortcuts="4" href="/engagements?show=deleted">Deleted · 0</a>`)
	wantAll(t, "none deleted", table, `<tr class="emptyrow"><td colspan="7">—</td></tr>`)

	e.retestOfTest(t, "rt")
	if err := st.CreateEngagement(store.Engagement{ID: "other", Name: "Zebra", Client: "Quagga Corp", Type: "pentest", Start: "2026-11-04", End: "2026-11-07"}, e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"other", "rt"} {
		e.deleteEng(t, id)
	}
	if _, err := st.DB().Exec("UPDATE deleted_engagements SET deleted_at = '2026-12-01T10:00:00Z', findings = 5, reported = 3 WHERE eng = 'other'"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec("UPDATE deleted_engagements SET deleted_at = '2026-12-02T11:30:00Z' WHERE eng = 'rt'"); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"dora", "ann"} {
		nav, table = list(u, "?show=deleted")
		wantAll(t, u+"'s filters", nav, `>All · 1</a>`, `>Active · 1</a>`, `>Archived · 0</a>`, `<a class="on" aria-keyshortcuts="4" href="/engagements?show=deleted">Deleted · 2</a>`)
		_, rows, _ := strings.Cut(table, "<tbody>")
		if got := strings.Join(strings.Fields(rows), " "); got != strings.Join(strings.Fields(`<tr class="off">
			<td class="stack"><span class="mono" title="rt">rt</span><span class="muted">`+string(when("2026-12-02T11:30:00Z"))+` · dora</span></td>
			<td><span class="tag etype-retest">Retest</span></td> <td><span class="tag eng-archived">Deleted</span></td>
			<td class="mono" title="">—</td> <td class="num">1</td> <td class="mono">0 of 1</td> <td><span class="slot w112"></span></td> </tr>
			<tr class="off">
			<td class="stack"><span class="mono" title="other">other</span><span class="muted">`+string(when("2026-12-01T10:00:00Z"))+` · dora</span></td>
			<td><span class="tag etype-pentest">Pentest</span></td> <td><span class="tag eng-archived">Deleted</span></td>
			<td class="mono" title="2026-11-04 – 2026-11-07">04–07 Nov</td> <td class="num">5</td> <td class="mono">3 of 5</td> <td><span class="slot w112"></span></td> </tr>
			</tbody>`), " ") {
			t.Errorf("%s's rows:\n%s", u, got)
		}
	}
	// the other filters have none of them
	if _, table := list("dora", ""); strings.Contains(table, ">rt<") || strings.Contains(table, ">other<") || englistRow(table+"</table>", "acme") == "" {
		t.Errorf("all:\n%s", table)
	}
	for _, u := range []string{"alice", "bob"} {
		nav, table := list(u, "?show=deleted")
		if strings.Contains(nav+table, "Deleted") || strings.Contains(table, "other") || !strings.Contains(nav, `<a class="on" aria-keyshortcuts="1" href="/engagements">All · 1</a>`) || !strings.Contains(table, `data-eng="acme"`) {
			t.Errorf("%s:\n%s\n%s", u, nav, table)
		}
	}
}

// A retest whose original is deleted names it by its ID and leads nowhere, on
// every tab, and keeps its own copy of what was found.
func TestRetestHeadWithoutItsSource(t *testing.T) {
	e := setup(t)
	e.retestOfTest(t, "rt")
	if err := e.srv.Store.AddMembers("rt", []string{"alice"}, wDora); err != nil && !strings.Contains(err.Error(), "already") {
		t.Fatal(err)
	}
	tabs := []string{"/e/rt", "/e/rt/board", "/e/rt/scans", "/e/rt/overview", "/e/rt/report", "/e/rt/coverage", "/e/rt/settings"}
	for _, p := range tabs {
		if sub := between(e.do(t, "alice", "GET", p, nil, nil).Body.String(), `<p class="sub">`, "</p>"); !strings.HasSuffix(sub, `Retest of <a href="/e/acme">ACME Web</a>`) {
			t.Errorf("%s before it: %s", p, sub)
		}
	}
	e.deleteEng(t, "acme")
	for _, p := range tabs {
		if sub := between(e.do(t, "alice", "GET", p, nil, nil).Body.String(), `<p class="sub">`, "</p>"); !strings.HasSuffix(sub, "Retest of acme") {
			t.Errorf("%s: %s", p, sub)
		}
	}
	b := e.do(t, "alice", "GET", "/e/rt/f/"+fdir, nil, nil).Body.String()
	head := between(b, `<section class="panel compact orig">`, "</summary>")
	if !strings.Contains(head, "acme") || strings.Contains(head, "Open</a>") || !strings.Contains(head, `<span class="slot w96"></span>`) || strings.Contains(b, `href="/e/acme`) {
		t.Errorf("the Original panel:\n%s", head)
	}
}

// The ID of a deleted engagement is refused as one in use is, under its field.
func TestNewEngagementDeletedID(t *testing.T) {
	e := setup(t)
	e.deleteEng(t, "acme")
	rec := e.do(t, "dora", "POST", "/engagements/new", url.Values{"id": {"acme"}, "name": {"Again"}}, nil)
	b := rec.Body.String()
	if rec.Code != http.StatusBadRequest || !strings.Contains(b, "ID already used") || !strings.Contains(b, `value="acme"`) || !strings.Contains(b, `value="Again"`) {
		t.Fatalf("%d:\n%s", rec.Code, b)
	}
	// with another field wrong too, both are said at once
	rec = e.do(t, "dora", "POST", "/engagements/new", url.Values{"id": {"acme"}}, nil)
	wantAll(t, "both fields", rec.Body.String(), "ID already used", "Required")
	if ids, err := e.srv.Store.EngagementIDs(); err != nil || len(ids) != 0 {
		t.Fatalf("made %v %v", ids, err)
	}
}
