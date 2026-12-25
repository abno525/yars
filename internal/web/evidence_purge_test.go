package web

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// evidencePurge is what the evidence's page posts.
var evidencePurge = url.Values{"what": {"evidence"}}

// purged are the purges in the audit log, newest first.
func (e *env) purged(t *testing.T) []db.AuditEntry {
	t.Helper()
	l, _, err := e.srv.Store.DB().AuditQuery(db.AuditFilter{Action: "attachment.purge", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// addTo stores data as evidence of another finding.
func (e *env) addTo(t *testing.T, eng, dir, name string, data []byte) {
	t.Helper()
	if _, err := e.srv.Store.AddFile(eng, dir, name, bytes.NewReader(data), wDora); err != nil {
		t.Fatal(err)
	}
}

// secondFinding is F-002 of engagement eng.
func (e *env) secondFinding(t *testing.T, eng string) string {
	t.Helper()
	ref, err := e.srv.Store.CreateFinding(eng, "XSS", e.authorOf(wAlice))
	if err != nil || ref.F.Meta.ID != "F-002" {
		t.Fatalf("%+v %v", ref, err)
	}
	return ref.Dir
}

// head is the last commit of the test engagement.
func (e *env) head(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "-C", filepath.Join(e.dir, "engagements", "acme"), "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// The page of evidence says who else loses the file and which retests keep
// their own copy, each once. Clones hold no bytes, so they have no row.
func TestEvidencePurgePage(t *testing.T) {
	e := setup(t)
	data := fileWith(pcapHead, 5000)
	e.addEvidence(t, "cap.pcap", data)
	e.addTo(t, "acme", e.secondFinding(t, "acme"), "same.pcap", data)
	e.retestOfTest(t, "rt")
	e.addTo(t, "rt", e.secondFinding(t, "rt"), "again.pcap", data)
	e.addEvidence(t, "r.pdf", fileWith(pdfHead, 5000))
	page := func(name string) string {
		t.Helper()
		rec := e.do(t, "dora", "GET", fpath+"/attachments/"+name+"/purge", nil, nil)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
		noInline(t, "purge page", rec.Body.String())
		return between(rec.Body.String(), `<form class="newf"`, "</form>")
	}
	b := page("cap.pcap")
	wantAll(t, "the page", b,
		`<form class="newf" method="post" action="/e/acme/f/001/attachments/cap.pcap/purge">`,
		`<input type="hidden" name="what" value="evidence">`,
		`<h1 title="cap.pcap">Purge cap.pcap from the server</h1>`,
		`<a class="btn secondary w128" href="/e/acme/f/001#attachments">Cancel</a>`, `<button class="btn danger w128">Purge</button>`,
		`<div class="errslot"></div>`, `<div class="panelhead"><h2>Purge from the server</h2></div>`,
		`<table class="kv details purgekv flush">`,
		`<tr><th>File</th><td class="mono" title="cap.pcap">cap.pcap</td></tr>`,
		`<tr><th>Engagement</th><td title="ACME Web">ACME Web</td></tr>`,
		`<tr><th>Also purged in</th><td title="F-002"><a href="/e/acme/f/002#attachments">F-002</a></td></tr>`,
		`<tr><th>Kept in</th><td title="RT"><a href="/e/rt/f/001#attachments">RT</a></td></tr>`)
	if strings.Contains(b, "Clones") || strings.Contains(b, "history") {
		t.Errorf("the page of evidence speaks of the history:\n%s", b)
	}
	wantAll(t, "a file nobody else has", page("r.pdf"),
		`<tr><th>Also purged in</th><td><span class="muted">None</span></td></tr>`,
		`<tr><th>Kept in</th><td><span class="muted">None</span></td></tr>`)
}

// The same file added twice to one finding is on the server once: the page
// names both, the one asked about first, as both lose it. The names wrap, so
// none is cut off.
func TestEvidencePurgePageSameFinding(t *testing.T) {
	e := setup(t)
	data := fileWith(pcapHead, 5000)
	e.addEvidence(t, "cap.pcap", data)
	for range 2 {
		e.addTo(t, "acme", fdir, "cap.pcap", data)
	}
	e.addEvidence(t, "other.pcap", fileWith(pcapHead, 6000))
	for name, all := range map[string]string{"cap.pcap": "cap.pcap, cap-2.pcap, cap-3.pcap", "cap-2.pcap": "cap-2.pcap, cap-3.pcap, cap.pcap"} {
		wantAll(t, "the page of "+name, e.do(t, "dora", "GET", fpath+"/attachments/"+name+"/purge", nil, nil).Body.String(),
			`<h1 title="`+name+`">Purge `+name+` from the server</h1>`,
			`<tr><th>File</th><td class="mono text" title="`+all+`">`+all+`</td></tr>`,
			`<tr><th>Also purged in</th><td><span class="muted">None</span></td></tr>`)
	}
	addr := fpath + "/attachments/cap-2.pcap"
	if rec := e.do(t, "dora", "POST", addr+"/purge", evidencePurge, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("purge %d %s", rec.Code, rec.Body.String())
	}
	for name, purged := range map[string]bool{"cap.pcap": true, "cap-2.pcap": true, "cap-3.pcap": true, "other.pcap": false} {
		if a := e.attached(t, name); a.Purged != purged {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

// The purge takes the bytes from every finding of the engagement and lands on
// the panel. It is no commit, and the retest keeps its copy.
func TestEvidencePurgePost(t *testing.T) {
	e := setup(t)
	data := fileWith(pcapHead, 5000)
	addr := e.addEvidence(t, "cap.pcap", data)
	second := e.secondFinding(t, "acme")
	e.addTo(t, "acme", second, "same.pcap", data)
	e.retestOfTest(t, "rt")
	before := e.head(t)
	rec := e.do(t, "dora", "POST", addr+"/purge", evidencePurge, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/f/001#attachments" {
		t.Fatalf("purge %d %q:\n%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if a := e.attached(t, "cap.pcap"); !a.Purged {
		t.Errorf("not purged: %+v", a)
	}
	for url, code := range map[string]int{addr: 404, "/e/acme/f/002/attachments/same.pcap": 404, "/e/rt/f/001/attachments/cap.pcap": 200} {
		if rec := e.do(t, "dora", "GET", url, nil, nil); rec.Code != code {
			t.Errorf("%s: %d, want %d", url, rec.Code, code)
		}
	}
	if e.head(t) != before {
		t.Error("the purge made a commit")
	}
	if l := e.purged(t); len(l) != 1 || l[0].Actor != "dora" || l[0].Target != "acme/F-001/cap.pcap" || l[0].Detail != "evidence" {
		t.Errorf("audit: %+v", l)
	}
}

// A copy that a move left behind and that cannot be deleted: nothing is purged,
// and the page says so and offers the same purge again.
func TestEvidencePurgeOldCopyStays(t *testing.T) {
	e := setup(t)
	data := fileWith(pcapHead, 5000)
	e.addEvidence(t, "cap.pcap", data)
	sha := e.attached(t, "cap.pcap").SHA256
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, e.authorOf(wDora)); err != nil {
		t.Fatal(err)
	}
	ref, err := e.srv.Store.MoveFinding("acme", fdir, "beta", true, wDora)
	if err != nil {
		t.Fatal(err)
	}
	// a folder in the bytes' place stands for what the system does not remove
	old := filepath.Join(e.dir, ".yars", "evidence", "acme", sha)
	if err := errors.Join(os.Remove(old), os.MkdirAll(filepath.Join(old, "x"), 0o700)); err != nil {
		t.Fatal(err)
	}
	addr := findingURL("beta", ref.Dir) + "/attachments/cap.pcap/purge"
	rec := e.do(t, "dora", "POST", addr, evidencePurge, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("%d", rec.Code)
	}
	const said = "Not purged: a copy is left in an engagement the finding was in before; Purge again"
	wantAll(t, "the page", rec.Body.String(), `<p class="error" title="`+said+`">`+said+`</p>`,
		`<h1 title="cap.pcap">Purge cap.pcap from the server</h1>`, `<input type="hidden" name="what" value="evidence">`)
	if len(e.purged(t)) != 0 {
		t.Errorf("audit: %+v", e.purged(t))
	}
	if err := os.RemoveAll(old); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "dora", "POST", addr, evidencePurge, nil); rec.Code != http.StatusSeeOther || len(e.purged(t)) != 1 {
		t.Errorf("again: %d, audit %+v", rec.Code, e.purged(t))
	}
}

// Who may not purge, and what is not there to purge.
func TestEvidencePurgeRefused(t *testing.T) {
	e := setup(t)
	addr := e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	redacted(t, e)
	refused := func(user, addr string, code int, words string) {
		t.Helper()
		for _, m := range []string{"GET", "POST"} {
			if rec := e.do(t, user, m, addr+"/purge", evidencePurge, nil); rec.Code != code || !strings.Contains(rec.Body.String(), words) {
				t.Errorf("%s %s: %d %.200s", user, m, rec.Code, rec.Body.String())
			}
		}
	}
	for _, user := range []string{"alice", "bob"} {
		refused(user, addr, http.StatusForbidden, "only a director or a lead can purge a file")
	}
	// the same words for the history's purge
	refused("alice", fpath+"/attachments/shot.png", http.StatusForbidden, "only a director or a lead can purge a file")
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	refused("dora", addr, http.StatusForbidden, "archived")
	if err := e.srv.Store.Unarchive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	// files of git are no evidence, whatever is posted
	refused("dora", fpath+"/attachments/other.png", http.StatusNotFound, "")
	if rec := e.do(t, "dora", "POST", fpath+"/attachments/shot.png/purge", evidencePurge, nil); rec.Code != http.StatusNotFound {
		t.Errorf("the evidence's purge of a git file: %d", rec.Code)
	}
	if a := e.attached(t, "cap.pcap"); a.Purged || len(e.purged(t)) != 0 || !e.attached(t, "shot.png").HasOriginal {
		t.Fatalf("a refused purge did something: %+v, audit %+v", a, e.purged(t))
	}
	// what is purged is not there any more
	if err := e.srv.Store.PurgeEvidence("acme", fdir, "cap.pcap", wDora); err != nil {
		t.Fatal(err)
	}
	refused("dora", addr, http.StatusNotFound, "")
	if rec := e.do(t, "dora", "POST", addr+"/purge", url.Values{}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("a purge of no kind: %d", rec.Code)
	}
	if l := e.purged(t); len(l) != 1 {
		t.Errorf("audit: %+v", l)
	}
}

// A file can be both: evidence, with an earlier version in history. Its page
// is the evidence's, then the history's. The evidence's form sent twice does
// not go on to rewrite the history, which nobody was asked about.
func TestEvidencePurgeThenHistory(t *testing.T) {
	e := setup(t)
	e.bothKinds(t)
	addr := fpath + "/attachments/shot.png/purge"
	heading := func(want string) {
		t.Helper()
		rec := e.do(t, "dora", "GET", addr, nil, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<h1 title="shot.png">Purge shot.png from `+want+`</h1>`) {
			t.Fatalf("no page of %s: %d %s", want, rec.Code, between(rec.Body.String(), "<h1", "</h1>"))
		}
		if b := rec.Body.String(); strings.Contains(b, "<th>Clones</th>") != (want == "history") || strings.Contains(b, "<th>Also purged in</th>") != (want != "history") ||
			strings.Contains(b, `name="what"`) != (want != "history") {
			t.Fatalf("the page of %s:\n%s", want, b)
		}
	}
	before := e.head(t)
	heading("the server")
	if rec := e.do(t, "dora", "POST", addr, evidencePurge, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("the evidence: %d\n%s", rec.Code, rec.Body.String())
	}
	if rec := e.do(t, "dora", "POST", addr, evidencePurge, nil); rec.Code != http.StatusNotFound {
		t.Errorf("the evidence again: %d", rec.Code)
	}
	if a := e.attached(t, "shot.png"); !a.Purged || !a.HasOriginal || e.head(t) != before {
		t.Fatalf("the history is touched: %+v", a)
	}
	heading("history")
	if rec := e.do(t, "dora", "POST", addr, url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("the history: %d\n%s", rec.Code, rec.Body.String())
	}
	if a := e.attached(t, "shot.png"); !a.Purged || a.HasOriginal || e.head(t) == before {
		t.Fatalf("the history is not purged: %+v", a)
	}
	if rec := e.do(t, "dora", "GET", addr, nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("nothing is left to purge: %d", rec.Code)
	}
	if l := e.purged(t); len(l) != 2 || l[1].Detail != "evidence" || !strings.Contains(l[0].Detail, "earlier version") {
		t.Errorf("audit: %+v", l)
	}
}

// In the simple workflow every account is a director.
func TestEvidencePurgeSimple(t *testing.T) {
	e := setupSimple(t)
	addr := fpath + "/attachments/cap.pcap"
	if rec := e.sendFile(t, "anna", fpath+"/attachments", "cap.pcap", fileWith(pcapHead, 5000)); rec.Code != 200 {
		t.Fatalf("upload %d", rec.Code)
	}
	if rec := e.do(t, "ben", "GET", addr+"/purge", nil, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Purge cap.pcap from the server") {
		t.Fatalf("the page: %d\n%s", rec.Code, rec.Body.String())
	}
	if rec := e.do(t, "ben", "POST", addr+"/purge", evidencePurge, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("the purge: %d\n%s", rec.Code, rec.Body.String())
	}
	if a := e.attached(t, "cap.pcap"); !a.Purged {
		t.Fatalf("not purged: %+v", a)
	}
	if l := e.purged(t); len(l) != 1 || l[0].Actor != "ben" {
		t.Errorf("audit: %+v", l)
	}
}
