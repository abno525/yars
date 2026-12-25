package web

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/db"
	scanner "github.com/abno525/yars/internal/scan"
	"github.com/abno525/yars/internal/store"
)

const (
	scansPath = "/e/acme/scans"
	noPreview = `<section class="tbthread empty" id="scan-open"`
)

// twoHosts is the parser's fixture: two hosts, a critical, a medium and an
// info issue, made up.
func twoHosts(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../scan/testdata/two-hosts.nessus")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// scanItem is one row of a made-up scan.
type scanItem struct {
	id, sev int
	title   string
	hosts   int
	extra   string // more elements
}

func nessusFile(items ...scanItem) []byte {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" ?>\n<NessusClientData_v2><Report name=\"x\">\n")
	most := 0
	for _, it := range items {
		most = max(most, it.hosts)
	}
	for h := range most {
		fmt.Fprintf(&b, "<ReportHost name=\"h%04d.example.test\"><HostProperties></HostProperties>\n", h)
		for _, it := range items {
			if h < it.hosts {
				fmt.Fprintf(&b, "<ReportItem port=\"443\" svc_name=\"www\" protocol=\"tcp\" severity=\"%d\" pluginID=\"%d\" pluginName=\"%s\" pluginFamily=\"x\">%s</ReportItem>\n", it.sev, it.id, it.title, it.extra)
			}
		}
		b.WriteString("</ReportHost>\n")
	}
	b.WriteString("</Report></NessusClientData_v2>\n")
	return []byte(b.String())
}

// importScan sends a file as the page's form does: a plain post, not htmx.
func (e *env) importScan(t *testing.T, user, path, name string, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	body, ct := uploadForm(t, "", name, data)
	req := httptest.NewRequest("POST", path+"/import", bytes.NewReader(body))
	req.Header.Set("Content-Type", ct)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks[user]})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

// imported imports a file into acme by alice.
func (e *env) imported(t *testing.T, data []byte) {
	t.Helper()
	if rec := e.importScan(t, "alice", scansPath, "a.nessus", data); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != scansPath {
		t.Fatalf("import: %d %q %.400s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
}

func (e *env) scansBody(t *testing.T, user, query string) string {
	t.Helper()
	rec := e.do(t, user, "GET", scansPath+query, nil, nil)
	if rec.Code != 200 {
		t.Fatalf("%s: %d %.400s", query, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

var scanTitleRe = regexp.MustCompile(`<a class="lname"[^>]*>([^<]*)</a>`)

// scanTitles are the rows' titles in their order.
func scanTitles(b string) string {
	var out []string
	for _, m := range scanTitleRe.FindAllStringSubmatch(b, -1) {
		out = append(out, m[1])
	}
	return strings.Join(out, "|")
}

func TestScansTab(t *testing.T) {
	e := setup(t)
	b := e.scansBody(t, "alice", "")
	tabs := tabsOf(t, b)
	wantAll(t, "the tabs", tabs, `class="etab on" href="/e/acme/scans" aria-current="page">Scans</a>`, `aria-keyshortcuts="T B"`)
	if i := strings.Index(tabs, scansPath); i < strings.Index(tabs, "/e/acme/board") || i > strings.Index(tabs, "/e/acme/overview") {
		t.Errorf("Scans is not after Team board:\n%s", tabs)
	}
	// another tab's keys are what they were
	key := regexp.MustCompile(`aria-keyshortcuts="[^"]*"`)
	if a, b := key.FindAllString(tabs, -1), key.FindAllString(tabsOf(t, e.do(t, "alice", "GET", "/e/acme/overview", nil, nil).Body.String()), -1); fmt.Sprint(a) != fmt.Sprint(b) {
		t.Errorf("keys %v, on another tab %v", a, b)
	}
	noInline(t, "the empty page", b)
	wantAll(t, "the empty page", b,
		`<input class="restorefile" type="file" name="file" accept=".nessus,.xml,.jsonl,.json,.sarif,.csv" required aria-label="Scan file" data-max="1073741824">`,
		`<button class="btn primary sm w128">Import</button>`, `<span class="pstate" role="status" title=""></span>`,
		"New · 0<", "Taken · 0<", "Skipped · 0<", "All · 0<", `<section class="tbthread empty" id="scan-open" aria-label="Issue">`, `id="scan-imports"`)
	if n := strings.Count(b, `class="emptyrow"`); n != 2 {
		t.Errorf("%d empty rows, want the issues' and the imports'", n)
	}
}

func TestImportedLine(t *testing.T) {
	for want, im := range map[string]store.ScanImport{
		"1 issue, 1 new · 1 asset, 0 new":       {Issues: 1, NewIssues: 1, Assets: 1},
		"0 issues, 0 new · 2,000 assets, 1 new": {Assets: 2000, NewAssets: 1},
	} {
		if got := importedLine(im); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestScanUpload(t *testing.T) {
	e := setup(t)
	before := e.commits(t)
	e.imported(t, twoHosts(t))
	const done = "3 issues, 3 new · 4 assets, 4 new"
	b := e.scansBody(t, "alice", "?issue=1")
	noInline(t, "the page", b)
	wantAll(t, "the page", b, `<span class="pstate" role="status" title="`+done+`">`+done+`</span>`,
		"New · 2<", "Taken · 0<", "All · 2<",
		`<span class="tag sev-critical">critical</span>`, `title="Nessus 57608">Nessus 57608</span>`)
	if got := scanTitles(b); got != "Remote Desktop Services RCE (uncredentialed check)|SMB Signing not required" {
		t.Errorf("rows %q", got)
	}
	open := between(b, `id="scan-open"`, "</section>")
	wantAll(t, "the preview", open, `data-issue="1"`, "SMB Signing not required", "Nessus 57608", ">5.3<",
		">Description<", ">Solution<", ">Evidence<", ">References<", "dc01.example.test", "192.0.2.20", ">445<", `<span class="mono">2</span>`)
	imports := between(b, `id="scan-imports"`, "</section>")
	wantAll(t, "the imports", imports, `title="alice"`, `title="a.nessus"`, `<td title="Nessus">Nessus</td>`,
		`<td class="num">3</td><td class="num">3</td><td class="num">4</td><td class="num">4</td><td><form method="post" action="/e/acme/scans/imports/1/remove">`)
	// the result is told once
	if strings.Contains(e.scansBody(t, "alice", ""), done) {
		t.Error("the result is told twice")
	}
	// again: nothing is new
	e.imported(t, twoHosts(t))
	if b := e.scansBody(t, "alice", ""); !strings.Contains(b, "3 issues, 0 new · 4 assets, 0 new") || strings.Count(between(b, `id="scan-imports"`, "</section>"), `title="a.nessus"`) != 2 {
		t.Errorf("the same file again:\n%s", b)
	}
	if e.commits(t) != before {
		t.Error("an import made a commit")
	}
}

// What the file is says its content, not its name.
func TestScanUploadBurp(t *testing.T) {
	e := setup(t)
	b, err := os.ReadFile("../scan/testdata/three-issues.xml")
	if err != nil {
		t.Fatal(err)
	}
	if rec := e.importScan(t, "alice", scansPath, "a.txt", b); rec.Code != http.StatusSeeOther {
		t.Fatalf("import: %d %.400s", rec.Code, rec.Body.String())
	}
	page := e.scansBody(t, "alice", "?issue=1&sev=all")
	if got := scanTitles(page); got != "SQL injection|Old library|Cookie without HttpOnly flag set" {
		t.Errorf("rows %q", got)
	}
	wantAll(t, "the page", page, "3 issues, 3 new · 4 assets, 4 new", `title="Burp 1049088">Burp 1049088</span>`, `<td title="Burp">Burp</td>`,
		`title="https://shop.example.test/shop">https://shop.example.test/shop</td>`, "sid=[REDACTED]", "<code>PreparedStatement</code>")
	for _, bad := range []string{"sid=abc", "sid=def"} {
		if strings.Contains(page, bad) {
			t.Errorf("the page has %s", bad)
		}
	}
}

// The other formats, each beside the others: a row says which tool an issue is
// of, SARIF's by the name its file has.
func TestScanUploadFormats(t *testing.T) {
	e := setup(t)
	for _, name := range []string{"five-events.jsonl", "one-run.sarif", "three-rows.csv"} {
		b, err := os.ReadFile("../scan/testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		e.imported(t, b)
	}
	e.imported(t, []byte(`{"version":"2.1.0","runs":[{"results":[{"ruleId":"CA-1","message":{"text":"No tool"}}]}]}`))
	b := e.scansBody(t, "alice", "?sev=all")
	noInline(t, "the page", b)
	wantAll(t, "the rows", b, `title="ExampleLint sql-injection">ExampleLint sql-injection</span>`, `title="CSV T-1">CSV T-1</span>`, `title="SARIF CA-1">SARIF CA-1</span>`)
	wantAll(t, "the imports", between(b, `id="scan-imports"`, "</section>"), `<td title="Nuclei">Nuclei</td>`, `<td title="ExampleLint">ExampleLint</td>`, `<td title="CSV">CSV</td>`, `<td title="SARIF">SARIF</td>`)
	// a key is found in any letter case
	for _, q := range []string{"T-1", "t-1"} {
		if got := scanTitles(e.scansBody(t, "alice", "?sev=all&q="+q)); got != "Old TLS version" {
			t.Errorf("search %s: %q", q, got)
		}
	}
	// a column's name comes back as text
	rec := e.importScan(t, "alice", scansPath, "a.csv", []byte("title,<b>\na,b\n"))
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "unknown column: &lt;b&gt;") {
		t.Errorf("an unknown column: %d %.2000s", rec.Code, rec.Body.String())
	}
}

// Every issue of an nmap file is an Info one, which the list leaves out at
// first: the import opens the list with them.
func TestScanUploadNmap(t *testing.T) {
	e := setup(t)
	b, err := os.ReadFile("../scan/testdata/three-hosts.xml")
	if err != nil {
		t.Fatal(err)
	}
	rec := e.importScan(t, "alice", scansPath, "a.txt", b)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != scansPath+"?sev=all" {
		t.Fatalf("import: %d %q %.400s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	page := e.scansBody(t, "alice", "?sev=all&issue=1")
	noInline(t, "the page", page)
	if got := scanTitles(page); got != "Open port 22/tcp (ssh)|Open port 443/tcp (ssl/http)|Open port 53/udp (domain)|Open port 8081/tcp" {
		t.Errorf("rows %q", got)
	}
	wantAll(t, "the page", page, "4 issues, 4 new · 5 assets, 5 new", `title="Nmap 22/tcp ssh">Nmap 22/tcp ssh</span>`, `<td title="Nmap">Nmap</td>`,
		"mail.example.test", "192.0.2.10", "OpenSSH 8.9p1 (protocol 2.0)")
}

func TestScanUploadRefused(t *testing.T) {
	e := setup(t)
	refused := func(what string, rec *httptest.ResponseRecorder, code int, msg string) {
		t.Helper()
		b := rec.Body.String()
		if rec.Code != code || !strings.Contains(b, `<span class="pstate error" role="status" title="`+msg+`">`+msg+`</span>`) {
			t.Errorf("%s: %d\n%.3000s", what, rec.Code, b)
		}
		if !strings.Contains(b, `id="scans"`) || !strings.Contains(b, `id="scan-imports"`) {
			t.Errorf("%s: not the whole page", what)
		}
	}
	refused("no scanner's file", e.importScan(t, "alice", scansPath, "a.nessus", []byte("hello")), 400, "not a Nessus, Burp, Nmap, Nuclei, SARIF or CSV file")
	refused("a broken file", e.importScan(t, "alice", scansPath, "a.nessus", []byte("<NessusClientData_v2>\n<Report>\n<")), 400, "the file is broken at line 3")
	refused("no issues", e.importScan(t, "alice", scansPath, "a.nessus", nessusFile()), 400, "no issues in the file")
	refused("no name", e.importScan(t, "alice", scansPath, "", nil), 400, "choose a file")
	refused("no file", e.do(t, "alice", "POST", scansPath+"/import", nil, nil), 400, "choose a file")
	if l, err := e.srv.Store.ScanImports("acme", wDora); err != nil || len(l) != 0 {
		t.Errorf("stored: %v %v", l, err)
	}
	if n := len(e.log.With("request failed")); n != 0 {
		t.Errorf("%d failed requests:\n%s", n, e.log.Text())
	}
}

// The two caps of a file, its own and the body's, give the same answer. (A
// file of 1 GB is not sent here.)
func TestScanTooLarge(t *testing.T) {
	for _, err := range []error{scanner.ErrTooLarge, fmt.Errorf("part: %w", &http.MaxBytesError{Limit: 1})} {
		if code, msg := scanRefused(err); code != http.StatusRequestEntityTooLarge || msg != "the file is larger than 1 GB" {
			t.Errorf("%v: %d %q", err, code, msg)
		}
	}
}

// dialScan is dialUpload for an import by alice.
func (e *env) dialScan(t *testing.T, srv *httptest.Server, ct string, n int, first []byte) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	head := fmt.Appendf(nil, "POST %s/import HTTP/1.1\r\nHost: yars\r\nCookie: %s=%s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", scansPath, auth.CookieName, e.toks["alice"], ct, n)
	if _, err := conn.Write(append(head, first...)); err != nil {
		t.Fatal(err)
	}
	return conn
}

// A browser sends the whole file before it reads the answer, so all of a
// refused one is taken.
func TestScanUploadOverSocket(t *testing.T) {
	e := setup(t)
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	body, ct := uploadForm(t, "", "a.nessus", append([]byte("<NessusClientData_v2><<"), make([]byte, 8<<20)...))
	conn := e.dialScan(t, srv, ct, len(body), nil)
	if _, err := conn.Write(body); err != nil {
		t.Fatalf("the file was not taken: %v", err)
	}
	if resp, b := answer(t, conn); resp.StatusCode != 400 || !strings.Contains(b, "the file is broken at line 1") {
		t.Fatalf("%d %.2000s", resp.StatusCode, b)
	}
}

// A body that stops is cut after the idle time, one that drips after the total
// time; each gives its place back, and neither is a failed request.
func TestScanUploadStalls(t *testing.T) {
	e := setup(t)
	e.srv.uploadIdle = time.Second
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	body, ct := uploadForm(t, "", "a.nessus", nessusFile(scanItem{id: 1, sev: 2, title: "One", hosts: 500}))
	for range 3 { // more than there are places
		conn := e.dialScan(t, srv, ct, len(body), body[:len(body)/2])
		if resp, b := answer(t, conn); resp.StatusCode != 400 || strings.Contains(b, "scan-import") {
			t.Fatalf("a stalled upload: %d %.300s", resp.StatusCode, b)
		}
	}
	e.imported(t, twoHosts(t))

	// the idle time never passes here: only the total cuts it
	d := setup(t)
	d.srv.uploadIdle, d.srv.uploadMax = 30*time.Second, time.Second
	dsrv := httptest.NewServer(d.h)
	t.Cleanup(dsrv.Close)
	conn := d.dialScan(t, dsrv, ct, len(body), body[:400])
	start := time.Now()
	for i := 400; time.Since(start) < 20*time.Second && len(d.log.With("scan refused")) == 0; i++ {
		if _, err := conn.Write(body[i : i+1]); err != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(d.log.With("scan refused")) != 1 {
		t.Fatalf("a dripping upload was not cut:\n%s", d.log.Text())
	}
	conn.Close()
	d.imported(t, twoHosts(t))
	for _, x := range []*env{e, d} {
		if n := len(x.log.With("request failed")); n != 0 {
			t.Errorf("%d failed requests:\n%s", n, x.log.Text())
		}
	}
}

// Two files are read at a time; a third is told so.
func TestScanUploadBusy(t *testing.T) {
	e := setup(t)
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	body, ct := uploadForm(t, "", "a.nessus", twoHosts(t))
	hold := func() net.Conn { return e.dialScan(t, srv, ct, len(body), body[:len(body)/2]) }
	held := []net.Conn{hold(), hold()}
	var rec *httptest.ResponseRecorder
	for end, i := time.Now().Add(20*time.Second), 1; time.Now().Before(end); i++ {
		// refused either way, so it leaves nothing until both are in
		if rec = e.importScan(t, "alice", scansPath, "a.nessus", []byte("x")); rec.Code != 400 {
			break
		}
		// it takes a place too while it is read: a held one that came right
		// then was refused, and another has to fill the place
		if i%25 == 0 {
			held = append(held, hold())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `title="`+store.ErrScanBusy.Error()+`"`) {
		t.Fatalf("%d %.2000s", rec.Code, rec.Body.String())
	}
	in := 0
	for _, c := range held {
		if _, err := c.Write(body[len(body)/2:]); err != nil {
			t.Fatal(err)
		}
		switch resp, b := answer(t, c); resp.StatusCode {
		case http.StatusSeeOther:
			in++
		case http.StatusServiceUnavailable:
		default:
			t.Fatalf("a held upload: %d %.300s", resp.StatusCode, b)
		}
	}
	if in < 2 {
		t.Fatalf("%d of the held uploads were imported", in)
	}
}

// Opening an issue swaps the preview alone.
func TestScanPreview(t *testing.T) {
	e := setup(t)
	e.imported(t, twoHosts(t))
	rec := e.do(t, "alice", "GET", scansPath+"/issues/1", nil, hxReq)
	alone := strings.TrimSpace(rec.Body.String())
	if rec.Code != 200 || !strings.HasPrefix(alone, `<section class="tbthread" id="scan-open" aria-label="Issue" data-issue="1">`) || strings.Contains(alone, "sctable") {
		t.Fatalf("%d\n%s", rec.Code, alone)
	}
	b := e.scansBody(t, "alice", "?sev=all&issue=1")
	if !strings.Contains(b, alone) {
		t.Error("the page with the issue open has another preview")
	}
	const open = `hx-get="/e/acme/scans/issues/1"`
	const into = ` hx-target="#scan-open" hx-swap="outerHTML" hx-push-url="/e/acme/scans?issue=1&amp;sev=all"`
	wantAll(t, "the row and its link", b,
		`<tr class="cur" data-issue="1" data-acts="drafts skip one lead" data-rowclick `+open+` hx-trigger="yars:rowclick"`+into+`>`,
		`<a class="lname" id="scan-1" data-nav href="/e/acme/scans?issue=1&amp;sev=all" title="SMB Signing not required" `+open+into+`>`)
	if n := strings.Count(b, `class="cur"`); n != 1 {
		t.Errorf("%d open rows", n)
	}
	for _, p := range []string{"/issues/99", "/issues/x", "/issues/0"} {
		if rec := e.do(t, "alice", "GET", scansPath+p, nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	for _, p := range []string{"?issue=99", "?issue=x"} {
		wantAll(t, p, e.scansBody(t, "alice", p), "SMB Signing not required", noPreview)
	}
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", js, "if (!evt.target.closest || evt.target.closest('a, input')) return;",
		"tr.classList.toggle('cur', tr.getAttribute('data-issue') === id);",
		"if (!i.matches || !i.matches('input[type=file][data-max]')) return;",
		"i.setCustomValidity(big ? 'the file is larger than 1 GB' : '');")
}

// The preview lists the first 200 assets and says of how many.
func TestScanPreviewManyAssets(t *testing.T) {
	e := setup(t)
	e.imported(t, nessusFile(scanItem{id: 1, sev: 2, title: "Many", hosts: 1203}))
	b := e.scansBody(t, "alice", "?issue=1")
	open := between(b, `id="scan-open"`, "</section>")
	if n := strings.Count(open, ".example.test</td>"); n != 200 || !strings.Contains(open, `<span class="mono">200 of 1,203</span>`) {
		t.Errorf("%d assets:\n%.1500s", n, open)
	}
	if !strings.Contains(b, `<td class="num">1,203</td>`) {
		t.Error("the row has no 1,203")
	}
}

// In a retest the preview lists the hosts of the finding that its files do not
// have. Elsewhere, and for an issue without such a finding, there is no list.
func TestScanPreviewNotSeen(t *testing.T) {
	e := setup(t)
	dora, _ := e.srv.Auth.Lookup("dora")
	many := func(hosts int) []byte {
		return nessusFile(scanItem{id: 1, sev: 3, title: "Many", hosts: hosts}, scanItem{id: 2, sev: 3, title: "Other", hosts: 1})
	}
	e.imported(t, many(204))
	out, err := e.srv.Store.DraftScanIssues("acme", []int64{1}, dora)
	if err != nil || out[0].Err != nil {
		t.Fatalf("%+v %v", out, err)
	}
	d := e.srv.Store.DB()
	if err := d.TxFor("acme", func(tx *db.Tx) error { return tx.PutState("acme", "F-002", db.State{Status: "complete"}) }); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Store.CreateRetest(store.Engagement{ID: "rt", Name: "RT"}, "acme", []string{out[0].Ref}, "", dora); err != nil {
		t.Fatal(err)
	}
	preview := func(eng, query string) string {
		t.Helper()
		b := e.do(t, "dora", "GET", "/e/"+eng+"/scans"+query, nil, nil).Body.String()
		noInline(t, eng, b)
		return between(b, `id="scan-open"`, "</section>")
	}
	if b := preview("acme", "?issue=1&state=all"); strings.Contains(b, "Not seen") {
		t.Errorf("in the source:\n%s", b)
	}
	if rec := e.importScan(t, "dora", "/e/rt/scans", "b.nessus", many(1)); rec.Code != http.StatusSeeOther {
		t.Fatalf("import: %d %.400s", rec.Code, rec.Body.String())
	}
	b := preview("rt", "?issue=3&state=all")
	wantAll(t, "the retest", b, `<a href="/e/rt/f/002">F-002</a>`, `<h3 class="subhead">Not seen</h3><span class="mono">200 of 203</span>`)
	if n := strings.Count(between(b, "Not seen", "</table>"), ".example.test</td>"); n != 200 {
		t.Errorf("%d rows", n)
	}
	if b := preview("rt", "?issue=4&state=all"); !strings.Contains(b, "Other") || strings.Contains(b, "Not seen") {
		t.Errorf("an issue without a finding:\n%s", b)
	}
	if rec := e.importScan(t, "dora", "/e/rt/scans", "b.nessus", many(204)); rec.Code != http.StatusSeeOther {
		t.Fatalf("import: %d", rec.Code)
	}
	b = preview("rt", "?issue=3&state=all")
	wantAll(t, "all are seen", b, `<h3 class="subhead">Not seen</h3><span class="mono">0</span>`)
	if !strings.Contains(between(b, "Not seen", "</table>"), `class="emptyrow"`) {
		t.Errorf("no empty row:\n%.600s", between(b, "Not seen", "</table>"))
	}
}

func TestScanFilters(t *testing.T) {
	e := setup(t)
	e.imported(t, nessusFile(scanItem{1, 4, "Alpha", 1, ""}, scanItem{2, 3, "Beta", 1, ""}, scanItem{3, 3, "Aardvark", 1, ""}, scanItem{4, 3, "Wide", 3, ""},
		scanItem{5, 2, "Mid", 1, ""}, scanItem{6, 1, "Low", 1, ""}, scanItem{70, 0, "Note", 1, ""}))
	dora, _ := e.srv.Auth.Lookup("dora")
	if out, err := e.srv.Store.DraftScanIssues("acme", []int64{2}, dora); err != nil || out[0].Err != nil {
		t.Fatal(out, err)
	}
	for q, want := range map[string]string{
		"":                 "Alpha|Wide|Aardvark|Mid|Low",
		"?sev=medium":      "Alpha|Wide|Aardvark|Mid",
		"?sev=high":        "Alpha|Wide|Aardvark",
		"?sev=all":         "Alpha|Wide|Aardvark|Mid|Low|Note",
		"?state=taken":     "Beta",
		"?state=all":       "Alpha|Wide|Aardvark|Beta|Mid|Low",
		"?state=x&sev=x":   "Alpha|Wide|Aardvark|Mid|Low",
		"?q=ALPHA":         "Alpha",
		"?q=70&sev=all":    "Note",
		"?q=70":            "",
		"?state=all&q=et+": "Beta",
	} {
		if got := scanTitles(e.scansBody(t, "alice", q)); got != want {
			t.Errorf("%q: %q, want %q", q, got, want)
		}
	}
	// the counts are of the severity choice, whatever is searched
	b := e.scansBody(t, "alice", "?sev=high&q=wide")
	wantAll(t, "the filters", between(b, `class="seg nocap tbseg"`, "</nav>"), "New · 3<", "Taken · 1<", "All · 4<",
		`id="scf-new" aria-keyshortcuts="1"`, `id="scf-taken" aria-keyshortcuts="2"`, `id="scf-skipped" aria-keyshortcuts="3"`, `id="scf-all" aria-keyshortcuts="4"`, `href="/e/acme/scans?q=wide&amp;sev=high&amp;state=taken"`)
	wantAll(t, "the taken row", e.scansBody(t, "alice", "?state=taken"), `<a class="lfid" href="/e/acme/f/002">F-002</a>`)
	// a filter's answer is the list alone
	if b := e.do(t, "alice", "GET", scansPath+"?sev=high", nil, hxReq).Body.String(); !strings.HasPrefix(strings.TrimSpace(b), `<div id="scans"`) || strings.Contains(b, "scan-imports") {
		t.Errorf("a filter answers\n%.500s", b)
	}
	// Load more swaps its own row for the next ones
	e.srv.pageSize = 2
	b = e.scansBody(t, "alice", "?issue=5")
	const more = `hx-get="/e/acme/scans?issue=5&amp;offset=2" hx-target="#scans-more" hx-swap="outerHTML"`
	if scanTitles(b) != "Alpha|Wide" || !strings.Contains(b, more) || !strings.Contains(b, ">Load 2 more<") {
		t.Fatalf("the first rows:\n%s", b)
	}
	b = e.do(t, "alice", "GET", scansPath+"?issue=5&offset=2", nil, hxReq).Body.String()
	if scanTitles(b) != "Aardvark|Mid" || strings.Contains(b, `id="scans"`) || !strings.Contains(b, "offset=4") || !strings.Contains(b, ">Load 1 more<") || !strings.Contains(b, `<tr class="cur" data-issue="5"`) {
		t.Errorf("the next rows:\n%s", b)
	}
	b = e.do(t, "alice", "GET", scansPath+"?offset=4", nil, hxReq).Body.String()
	if scanTitles(b) != "Low" || strings.Contains(b, "scans-more") {
		t.Errorf("the last rows:\n%s", b)
	}
}

// pick sends ticked issues as the bar does; view is the query of the list.
func (e *env) pick(t *testing.T, user, view string, ids []string, more url.Values) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"id": ids, "action": {"drafts"}}
	for k, v := range more {
		form[k] = v
	}
	return e.do(t, user, "POST", scansPath+"/pick"+view, form, hxReq)
}

func TestScanPick(t *testing.T) {
	e := setup(t)
	e.imported(t, nessusFile(scanItem{1, 4, "Alpha", 2, ""}, scanItem{2, 3, "Beta", 1, ""}, scanItem{3, 2, "Gamma", 1, ""}))
	rec := e.pick(t, "alice", "", []string{"1", "2"}, url.Values{"rows": {"3"}})
	b := rec.Body.String()
	if rec.Code != 200 || !strings.HasPrefix(strings.TrimSpace(b), `<div id="scans"`) || scanTitles(b) != "Gamma" {
		t.Fatalf("%d\n%s", rec.Code, b)
	}
	noInline(t, "the answer", b)
	wantAll(t, "the answer", b, `<span class="mv">2 moved</span> <span class="sk">· 0 skipped</span>`, "New · 1<", "Taken · 2<", "0 selected<")
	if got := e.lastCommit(t); got != "alice|F-003: create" {
		t.Errorf("last commit %q", got)
	}
	taken := e.scansBody(t, "bob", "?state=taken")
	wantAll(t, "Taken", taken, `<a class="lfid" href="/e/acme/f/002">F-002</a>`, `<a class="lfid" href="/e/acme/f/003">F-003</a>`)
	if strings.Contains(taken, `name="id"`) {
		t.Error("a taken row has a box")
	}
	wantAll(t, "the findings list", e.do(t, "alice", "GET", "/e/acme", nil, nil).Body.String(), "Alpha", "Beta")
	if ref, err := e.srv.Store.Finding("acme", "F-002"); err != nil || len(ref.F.Meta.Assets) != 2 || ref.F.Meta.Author != "alice" {
		t.Errorf("the draft: %+v %v", ref.F, err)
	}
	// without htmx: the page in the same view
	rec = e.do(t, "alice", "POST", scansPath+"/pick?sev=high", url.Values{"id": {"3"}, "action": {"drafts"}, "issue": {"1"}}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != scansPath+"?issue=1&sev=high" {
		t.Errorf("a plain post: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestScanPickSkipped(t *testing.T) {
	e := setup(t)
	e.imported(t, twoHosts(t))
	if out, err := e.srv.Store.DraftScanIssues("acme", []int64{1}, wBob); err != nil || out[0].Err != nil {
		t.Fatal(out, err)
	}
	b := e.pick(t, "alice", "", []string{"1", "3", "99"}, nil).Body.String()
	wantAll(t, "the answer", b, `<span class="mv">1 moved</span> <span class="sk">· 2 skipped</span>`,
		`<tr class="skip" title="F-002 already" data-issue="1" data-rowclick`, `name="id" value="1" aria-label="Select SMB Signing not required" checked`)
	if scanTitles(b) != "SMB Signing not required" {
		t.Errorf("rows %q", scanTitles(b))
	}
	// the counts are of what there is, not of what is shown again
	wantAll(t, "the filters", b, "New · 0<", "Taken · 2<", "All · 2<")
}

// The answer is the list as it was: its filter, the issue open now, the rows
// drawn less those that moved.
func TestScanPickKeepsView(t *testing.T) {
	e := setup(t)
	var items []scanItem
	for i := range 7 {
		items = append(items, scanItem{i + 1, 3, string(rune('A' + i)), 1, ""})
	}
	items = append(items, scanItem{8, 1, "Low", 1, ""})
	e.imported(t, nessusFile(items...))
	e.srv.pageSize = 2
	first := e.scansBody(t, "alice", "?sev=high&issue=4")
	wantAll(t, "the first rows", first, `<input type="hidden" name="rows" value="2">`, `hx-post="/e/acme/scans/pick?sev=high"`)
	next := e.do(t, "alice", "GET", scansPath+"?sev=high&offset=2", nil, hxReq).Body.String()
	if strings.Count(next, `name="rows"`) != 1 || !strings.Contains(next, `name="rows" value="4"`) {
		t.Fatalf("the next rows:\n%s", next)
	}
	b := e.pick(t, "alice", "?sev=high", []string{"2"}, url.Values{"rows": {"2", "4"}, "issue": {"3"}}).Body.String()
	if scanTitles(b) != "A|C|D" || !strings.Contains(b, "offset=3&amp;sev=high") {
		t.Errorf("rows %q:\n%s", scanTitles(b), b)
	}
	wantAll(t, "the answer", b, `<option value="high" selected>`, `aria-label="Issue" data-issue="3">`, `<tr class="cur" data-issue="3"`, `<input type="hidden" name="issue" value="3" form="scpick">`)
	// every row drawn moved: a page of the next ones
	if b = e.pick(t, "alice", "?sev=high", []string{"1", "3", "4"}, url.Values{"rows": {"3"}}).Body.String(); scanTitles(b) != "E|F" {
		t.Errorf("rows %q", scanTitles(b))
	}
}

// A row that another account took stays in the answer, but the next rows'
// request does not have it: neither Load more nor the next pick counts it.
func TestScanPickSkippedLoadMore(t *testing.T) {
	e := setup(t)
	var items []scanItem
	for i := range 6 {
		items = append(items, scanItem{i + 1, 3, string(rune('A' + i)), 1, ""})
	}
	e.imported(t, nessusFile(items...))
	e.srv.pageSize = 2
	bob := func(id int64) {
		t.Helper()
		if out, err := e.srv.Store.DraftScanIssues("acme", []int64{id}, wBob); err != nil || out[0].Err != nil {
			t.Fatal(out, err)
		}
	}
	bob(1)
	b := e.pick(t, "alice", "", []string{"1"}, url.Values{"rows": {"2"}}).Body.String()
	if scanTitles(b) != "A|B|C" || !strings.Contains(b, "/scans?offset=2") || !strings.Contains(b, `name="rows" value="2"`) {
		t.Fatalf("rows %q:\n%s", scanTitles(b), b)
	}
	b = e.do(t, "alice", "GET", scansPath+"?offset=2", nil, hxReq).Body.String()
	if scanTitles(b) != "D|E" || !strings.Contains(b, "/scans?offset=4") || !strings.Contains(b, `name="rows" value="4"`) {
		t.Fatalf("the next rows %q:\n%s", scanTitles(b), b)
	}
	// A to E are drawn: each stays or moves, and none falls off the end
	bob(4)
	b = e.pick(t, "alice", "", []string{"1", "4", "5"}, url.Values{"rows": {"2", "4"}}).Body.String()
	if scanTitles(b) != "A|B|C|D|F" || strings.Contains(b, "scans-more") {
		t.Errorf("rows %q:\n%s", scanTitles(b), b)
	}
	// the last rows drawn are skipped ones: nothing is left to load
	bob(6)
	b = e.pick(t, "alice", "", []string{"6"}, url.Values{"rows": {"2"}}).Body.String()
	if scanTitles(b) != "B|C|F" || strings.Contains(b, "scans-more") {
		t.Errorf("rows %q:\n%s", scanTitles(b), b)
	}
}

func TestScanPickRefused(t *testing.T) {
	e := setup(t)
	e.outsider(t)
	e.imported(t, twoHosts(t))
	before := e.commits(t)
	var many []string
	for i := range store.MaxScanPick + 1 {
		many = append(many, fmt.Sprint(i+1))
	}
	for _, c := range []struct {
		what, user string
		ids        []string
		more       url.Values
		code       int
		msg        string
	}{
		{"none", "alice", nil, nil, 422, "select at least one issue"},
		{"51", "alice", many, nil, 422, "select at most 50 issues"},
		{"an unknown action", "alice", []string{"1"}, url.Values{"action": {"x"}}, 422, "unknown action"},
		{"an outsider", "eve", []string{"1"}, nil, 404, ""},
	} {
		if rec := e.pick(t, c.user, "", c.ids, c.more); rec.Code != c.code || !strings.Contains(rec.Body.String(), c.msg) {
			t.Errorf("%s: %d %.200s", c.what, rec.Code, rec.Body.String())
		}
	}
	if e.commits(t) != before {
		t.Error("a refused pick made a commit")
	}
	dora, _ := e.srv.Auth.Lookup("dora")
	if err := e.srv.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	before = e.commits(t)
	if rec := e.pick(t, "alice", "", []string{"1"}, nil); rec.Code != http.StatusForbidden {
		t.Errorf("archived: %d", rec.Code)
	}
	if e.commits(t) != before {
		t.Error("a pick in an archived engagement made a commit")
	}
}

var (
	skipButton   = `<button class="btn secondary sm w96" name="action" value="skip" data-bulk-do="skip" disabled>Skip</button>`
	unskipButton = `<button class="btn secondary sm w96" name="action" value="unskip" data-bulk-do="unskip" disabled>Unskip</button>`
)

func TestScanSkip(t *testing.T) {
	e := setup(t)
	file := func(hosts int) []byte {
		return nessusFile(scanItem{1, 4, "Alpha", hosts, ""}, scanItem{2, 3, "Beta", 1, ""}, scanItem{3, 2, "Gamma", 1, ""})
	}
	e.imported(t, file(1))
	before := e.commits(t)
	b := e.scansBody(t, "alice", "")
	if !strings.Contains(b, skipButton) || strings.Contains(b, "Unskip") {
		t.Error("the bar of New has not Skip alone")
	}
	rec := e.pick(t, "alice", "", []string{"1", "2"}, url.Values{"action": {"skip"}, "rows": {"3"}, "issue": {"1"}})
	b = rec.Body.String()
	if rec.Code != 200 || scanTitles(b) != "Gamma" {
		t.Fatalf("skip: %d\n%s", rec.Code, b)
	}
	noInline(t, "the answer", b)
	wantAll(t, "the answer", b, `<span class="mv">2 moved</span> <span class="sk">· 0 skipped</span>`, "New · 1<", "Taken · 0<", "Skipped · 2<", "All · 3<",
		`aria-label="Issue" data-issue="1">`, `<span class="tbfid">Skipped</span>`)

	b = e.scansBody(t, "bob", "?state=skipped")
	if scanTitles(b) != "Alpha|Beta" || !strings.Contains(b, unskipButton) || strings.Contains(b, `value="skip"`) {
		t.Errorf("Skipped:\n%s", b)
	}
	wantAll(t, "Skipped", b, `data-issue="1" data-acts="drafts unskip one lead"`, `name="id" value="1"`, `<td><span class="muted">Skipped</span></td>`)
	wantAll(t, "All", e.scansBody(t, "bob", "?state=all"), skipButton, `data-issue="1" data-acts="drafts unskip one lead"`, `data-issue="3" data-acts="drafts skip one lead"`)

	// the file again brings a host, and nothing back to New
	e.imported(t, file(2))
	b = e.scansBody(t, "alice", "?state=skipped")
	if scanTitles(b) != "Alpha|Beta" || !strings.Contains(b, `<td class="num">2</td>`) || scanTitles(e.scansBody(t, "alice", "")) != "Gamma" {
		t.Errorf("after the file again:\n%s", b)
	}

	// what cannot be skipped stays, with the reason
	b = e.pick(t, "alice", "", []string{"1", "3"}, url.Values{"action": {"skip"}}).Body.String()
	wantAll(t, "a skip of a skipped one", b, `<span class="mv">1 moved</span> <span class="sk">· 1 skipped</span>`, `<tr class="skip" title="skipped already" data-issue="1"`)

	b = e.pick(t, "bob", "?state=skipped", []string{"1", "2"}, url.Values{"action": {"unskip"}, "rows": {"3"}}).Body.String()
	if scanTitles(b) != "Gamma" || !strings.Contains(b, "New · 2<") || !strings.Contains(b, unskipButton) {
		t.Errorf("unskip:\n%s", b)
	}
	if e.commits(t) != before {
		t.Error("a skip made a commit")
	}
	// a skipped issue becomes a draft without a way back over New
	if b = e.pick(t, "alice", "?state=skipped", []string{"3"}, nil).Body.String(); !strings.Contains(b, "1 moved") || e.lastCommit(t) != "alice|F-002: create" {
		t.Errorf("a draft of a skipped one:\n%s", b)
	}
	// a commit is what the limit of a press is for
	var many []string
	for i := range store.MaxScanPick + 1 {
		many = append(many, fmt.Sprint(i+1))
	}
	if rec := e.pick(t, "alice", "", many, url.Values{"action": {"skip"}}); rec.Code != 200 || !strings.Contains(rec.Body.String(), "2 moved") {
		t.Errorf("a skip of 51: %d", rec.Code)
	}
	e.outsider(t)
	if rec := e.pick(t, "eve", "", []string{"1"}, url.Values{"action": {"unskip"}}); rec.Code != http.StatusNotFound {
		t.Errorf("an outsider: %d", rec.Code)
	}
	if rec := e.pick(t, "alice", "", nil, url.Values{"action": {"skip"}}); rec.Code != 422 || !strings.Contains(rec.Body.String(), "select at least one issue") {
		t.Errorf("none: %d", rec.Code)
	}
}

// Make finding of a scan issue's lead that has too many assets says so in the
// lead's panel, and the lead stays open.
func TestScanLeadTooManyAssets(t *testing.T) {
	e := setup(t)
	e.imported(t, nessusFile(scanItem{1, 3, "Alpha", 1, ""}))
	if out, err := e.srv.Store.LeadScanIssues("acme", []int64{1}, wBob); err != nil || out[0].Err != nil {
		t.Fatal(out, err)
	}
	e.imported(t, nessusFile(scanItem{1, 3, "Alpha", 5001, ""}))
	before := e.commits(t)
	if err := e.srv.Store.SetNoteState("acme", 1, "open", "confirmed", wBob); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, "alice", "POST", "/e/acme/board/n/L-001/finding", url.Values{}, hxReq)
	if b := rec.Body.String(); rec.Code != 400 || !strings.Contains(b, "more than 5,000 assets") || !strings.Contains(b, "/e/acme/board/n/L-001/finding") {
		t.Errorf("%d\n%s", rec.Code, b)
	}
	if e.commits(t) != before {
		t.Error("a refused finding made a commit")
	}
}

const moreMenu = `<div class="bdd">
        <button type="button" class="btn secondary sm w96" data-bulk-menu aria-haspopup="menu" aria-expanded="false" disabled>More ▾</button>
        <div class="bmenu" role="menu" aria-label="More" hidden>
          <button name="action" value="one" role="menuitem" data-act="one" disabled>One draft</button>
          <button name="action" value="lead" role="menuitem" data-act="lead" disabled>To team board</button>
          <button name="action" value="add" role="menuitem" data-act="add" disabled>Add assets</button>
        </div>
      </div>`

// The menu beside Skip: one draft of several issues, and leads.
func TestScanMore(t *testing.T) {
	e := setup(t)
	e.imported(t, nessusFile(scanItem{1, 4, "Alpha", 2, ""}, scanItem{2, 3, "Beta", 1, ""}, scanItem{3, 2, "Gamma", 1, ""}, scanItem{4, 2, "Delta", 1, ""}, scanItem{5, 1, "Eta", 1, ""}))
	for _, q := range []string{"", "?state=taken", "?state=skipped", "?state=all"} {
		wantAll(t, "the bar "+q, e.scansBody(t, "alice", q), moreMenu)
	}
	act := func(a string) url.Values { return url.Values{"action": {a}, "rows": {"5"}} }

	// refused: a toast, so the ticks stay, and nothing is written
	before := e.commits(t)
	if out, err := e.srv.Store.SkipScanIssues("acme", []int64{5}, true); err != nil || out[0].Err != nil {
		t.Fatal(out, err)
	}
	var many []string
	for i := range store.MaxScanPick + 1 {
		many = append(many, fmt.Sprint(i+1))
	}
	for _, c := range []struct {
		action, msg string
		ids         []string
	}{
		{"one", "tick at least two", []string{"1"}},
		{"one", "tick at least two", []string{"1", "1"}},
		{"one", "unknown issue", []string{"1", "99"}},
		{"one", "select at most 50 issues", many},
		{"lead", "select at most 50 issues", many},
		{"add", "select at most 50 issues", many},
		{"lead", "select at least one issue", nil},
	} {
		if rec := e.pick(t, "alice", "", c.ids, act(c.action)); rec.Code != 422 || strings.TrimSpace(rec.Body.String()) != c.msg {
			t.Errorf("%s %v: %d %.200s", c.action, c.ids, rec.Code, rec.Body.String())
		}
	}
	if e.commits(t) != before {
		t.Error("a refused one made a commit")
	}

	b := e.pick(t, "alice", "", []string{"2", "1"}, act("one")).Body.String()
	wantAll(t, "one draft", b, `<span class="mv">2 moved</span> <span class="sk">· 0 skipped</span>`, "Taken · 2<", "New · 2<")
	if scanTitles(b) != "Delta|Gamma" || e.lastCommit(t) != "alice|F-002: create" {
		t.Errorf("rows %q, last commit %q", scanTitles(b), e.lastCommit(t))
	}
	if n := strings.Count(e.scansBody(t, "bob", "?state=taken"), `<a class="lfid" href="/e/acme/f/002">F-002</a>`); n != 2 {
		t.Errorf("%d issues have the finding", n)
	}
	if ref, err := e.srv.Store.Finding("acme", "F-002"); err != nil || ref.F.Meta.Title != "Alpha" || len(ref.F.Meta.Assets) != 2 {
		t.Errorf("the draft: %+v %v", ref.F, err)
	}
	// one of them taken meanwhile: it is named, and none is
	if rec := e.pick(t, "alice", "", []string{"3", "1"}, act("one")); rec.Code != 422 || strings.TrimSpace(rec.Body.String()) != "Alpha: F-002 already" {
		t.Errorf("a taken one: %d %.200s", rec.Code, rec.Body.String())
	}

	before = e.commits(t)
	b = e.pick(t, "alice", "", []string{"3", "1"}, act("lead")).Body.String()
	wantAll(t, "a lead", b, `<span class="mv">1 moved</span> <span class="sk">· 1 skipped</span>`, `title="F-002 already" data-issue="1"`)
	if e.commits(t) != before {
		t.Error("a lead made a commit")
	}
	b = e.pick(t, "alice", "?state=skipped", []string{"5"}, act("lead")).Body.String()
	wantAll(t, "a lead of a skipped one", b, "1 moved", "Skipped · 0<", "Taken · 4<")
	e.outsider(t)
	if rec := e.pick(t, "eve", "", []string{"4"}, act("lead")); rec.Code != http.StatusNotFound {
		t.Errorf("an outsider: %d", rec.Code)
	}
	dora, _ := e.srv.Auth.Lookup("dora")
	if err := e.srv.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"one", "lead", "add"} {
		if rec := e.pick(t, "alice", "", []string{"4", "3"}, act(a)); rec.Code != http.StatusForbidden {
			t.Errorf("archived, %s: %d", a, rec.Code)
		}
	}
}

// A taken issue has a box only when assets came since, for Add assets alone.
func TestScanFreshRow(t *testing.T) {
	e := setup(t)
	file := func(hosts int) []byte {
		return nessusFile(scanItem{1, 4, "Alpha", hosts, ""}, scanItem{2, 3, "Beta", 1, ""})
	}
	e.imported(t, file(1))
	e.pick(t, "alice", "", []string{"1", "2"}, nil)
	e.imported(t, file(4))
	b := e.scansBody(t, "alice", "?state=taken")
	wantAll(t, "Taken", b, `data-issue="1" data-acts="add" data-rowclick`, `name="id" value="1"`, `<span class="scfresh">+3</span>`)
	if strings.Contains(b, `name="id" value="2"`) {
		t.Error("a taken row with nothing new has a box")
	}
	b = e.pick(t, "alice", "?state=taken", []string{"1"}, url.Values{"action": {"add"}, "rows": {"2"}}).Body.String()
	wantAll(t, "the answer", b, `<span class="mv">1 moved</span> <span class="sk">· 0 skipped</span>`, `<td class="num">4</td>`)
	if scanTitles(b) != "Alpha|Beta" || strings.Contains(b, "scfresh") || strings.Contains(b, `name="id"`) {
		t.Errorf("after it:\n%s", b)
	}
	if ref, err := e.srv.Store.Finding("acme", "F-002"); err != nil || len(ref.F.Meta.Assets) != 4 || e.lastCommit(t) != "alice|F-002: edit assets" {
		t.Errorf("%d assets, %v, last commit %q", len(ref.F.Meta.Assets), err, e.lastCommit(t))
	}
	// the rows drawn stay as many: none of them left the list
	e.srv.pageSize = 1
	e.imported(t, file(5))
	if b = e.pick(t, "alice", "?state=taken", []string{"1"}, url.Values{"action": {"add"}, "rows": {"2"}}).Body.String(); scanTitles(b) != "Alpha|Beta" {
		t.Errorf("rows %q", scanTitles(b))
	}
}

func TestScanLeadLink(t *testing.T) {
	e := setup(t)
	e.imported(t, twoHosts(t))
	e.pick(t, "alice", "", []string{"1"}, url.Values{"action": {"lead"}})
	b := e.scansBody(t, "bob", "?state=taken&issue=1")
	wantAll(t, "the row and the preview", b, `<td><a class="lfid" href="/e/acme/board?n=L-001">L-001</a></td>`, `<span class="tbfid"><a href="/e/acme/board?n=L-001">L-001</a></span>`)
	rec := e.do(t, "bob", "GET", "/e/acme/board?n=L-001", nil, nil)
	wantAll(t, "the board", rec.Body.String(), "SMB Signing not required", "2 assets", "Solution", "Evidence")
	noInline(t, "the board", rec.Body.String())
}

func (e *env) removeScan(t *testing.T, user string, id int) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, user, "POST", fmt.Sprintf("%s/imports/%d/remove", scansPath, id), nil, nil)
}

func TestScanRemove(t *testing.T) {
	e := setup(t)
	e.outsider(t)
	e.imported(t, nessusFile(scanItem{1, 4, "Alpha", 1, ""}))
	if rec := e.importScan(t, "alice", scansPath, `x<b>&.nessus`, nessusFile(scanItem{1, 4, "Alpha", 3, ""}, scanItem{2, 3, "Beta", 1, ""}, scanItem{3, 2, "Gamma", 1, ""})); rec.Code != http.StatusSeeOther {
		t.Fatalf("import: %d", rec.Code)
	}
	const button = `<form method="post" action="/e/acme/scans/imports/2/remove"><button class="btn danger sm w96" data-confirm="Remove x&lt;b&gt;&amp;.nessus?">Remove</button></form>`
	const slot = `<td><span class="slot w96"></span></td>`
	for user, sees := range map[string]bool{"alice": true, "dora": true, "bob": false} {
		b := between(e.scansBody(t, user, ""), `id="scan-imports"`, "</section>")
		slots := 1 // the older import's
		if !sees {
			slots = 2
		}
		if strings.Contains(b, button) != sees || strings.Count(b, "/remove") != 2-slots || strings.Count(b, slot) != slots {
			t.Errorf("%s:\n%s", user, b)
		}
	}
	// Alpha is 1, Beta 3 and Gamma 4: a row that is there uses up a number too
	if b := e.pick(t, "alice", "", []string{"3"}, nil).Body.String(); !strings.Contains(b, "1 moved") {
		t.Fatalf("the draft:\n%s", b)
	}
	before := e.commits(t)

	if rec := e.removeScan(t, "bob", 2); rec.Code != http.StatusForbidden {
		t.Errorf("bob on alice's: %d", rec.Code)
	}
	if rec := e.removeScan(t, "eve", 2); rec.Code != http.StatusNotFound {
		t.Errorf("an outsider: %d", rec.Code)
	}
	if rec := e.removeScan(t, "alice", 99); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown one: %d", rec.Code)
	}
	const older = "only the newest import can be removed"
	if rec := e.removeScan(t, "alice", 1); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `<span class="pstate error" role="status" title="`+older+`">`+older+`</span>`) ||
		!strings.Contains(rec.Body.String(), `id="scans"`) {
		t.Errorf("the older one: %d %.2000s", rec.Code, rec.Body.String())
	}
	if l, err := e.srv.Store.ScanImports("acme", wDora); err != nil || len(l) != 2 {
		t.Fatalf("a refused one is gone: %v %v", l, err)
	}

	// another tab has Gamma open and ticked while the import goes
	if rec := e.removeScan(t, "alice", 2); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != scansPath {
		t.Fatalf("remove: %d %q %.300s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	b := e.scansBody(t, "alice", "?state=all")
	if scanTitles(b) != "Alpha|Beta" || !strings.Contains(b, `<td class="num">1</td>`) {
		t.Errorf("after it:\n%s", b)
	}
	wantAll(t, "after it", b, `<span class="pstate" role="status" title="x&lt;b&gt;&amp;.nessus removed">x&lt;b&gt;&amp;.nessus removed</span>`, `action="/e/acme/scans/imports/1/remove"`, `<a class="lfid" href="/e/acme/f/002">F-002</a>`)
	if e.commits(t) != before {
		t.Error("the removal made a commit")
	}
	b = e.pick(t, "bob", "", []string{"1", "4"}, url.Values{"action": {"skip"}, "issue": {"4"}}).Body.String()
	wantAll(t, "a pick from the old list", b, `<span class="mv">1 moved</span> <span class="sk">· 1 skipped</span>`, noPreview)
	// Back, or a reload, to the address of an issue that is gone
	b = e.scansBody(t, "alice", "?issue=4&state=all")
	if wantAll(t, "the page of a removed issue", b, noPreview, `id="scan-imports"`); scanTitles(b) != "Alpha|Beta" {
		t.Errorf("rows %q", scanTitles(b))
	}
	if rec := e.do(t, "alice", "GET", scansPath+"?issue=4", nil, hxReq); rec.Code != 200 || !strings.Contains(rec.Body.String(), noPreview) {
		t.Errorf("the list of a removed issue: %d", rec.Code)
	}
	// the next file's issues have other numbers than the ones that are gone
	e.imported(t, nessusFile(scanItem{9, 4, "Other", 1, ""}))
	if b := e.do(t, "alice", "GET", scansPath+"/issues/4", nil, hxReq); b.Code != http.StatusNotFound {
		t.Errorf("a removed issue's number: %d", b.Code)
	}

	dora, _ := e.srv.Auth.Lookup("dora")
	if err := e.srv.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	if b := e.scansBody(t, "dora", ""); strings.Contains(b, "/remove") || strings.Count(b, slot) != 2 {
		t.Error("an archived engagement's page has Remove")
	}
	if rec := e.removeScan(t, "dora", 3); rec.Code != http.StatusForbidden {
		t.Errorf("archived: %d", rec.Code)
	}
	if rec := e.pick(t, "alice", "", []string{"1"}, url.Values{"action": {"unskip"}}); rec.Code != http.StatusForbidden {
		t.Errorf("archived, unskip: %d", rec.Code)
	}
}

// A pick and a removal wait for another's drafts, which can outlast the
// server's write timeout: each still gets its answer.
func TestScanWaitOutlivesWriteTimeout(t *testing.T) {
	for _, c := range []struct {
		what, path string
		form       url.Values
		code       int
		want       string
	}{
		{"skip", "/pick", url.Values{"id": {"2"}, "action": {"skip"}}, http.StatusOK, `<span class="mv">1 moved</span>`},
		{"drafts", "/pick", url.Values{"id": {"2"}, "action": {"drafts"}}, http.StatusOK, `<span class="mv">1 moved</span>`},
		{"remove", "/imports/1/remove", nil, http.StatusSeeOther, ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			e := setupSerial(t)
			e.imported(t, nessusFile(scanItem{1, 4, "Alpha", 1, ""}, scanItem{2, 3, "Beta", 1, ""}))
			srv := httptest.NewUnstartedServer(e.h)
			srv.Config.WriteTimeout = 300 * time.Millisecond
			srv.Start()
			t.Cleanup(srv.Close)
			// alice's drafts hold the scan rows while they wait for a push
			unlock := sync.OnceFunc(e.srv.Store.LockEngagement("acme"))
			defer unlock()
			drafts := make(chan *httptest.ResponseRecorder, 1)
			go func() { drafts <- e.pick(t, "alice", "", []string{"1"}, nil) }()
			e.waitsForAcme(t, drafts)
			time.AfterFunc(900*time.Millisecond, unlock)

			req, _ := http.NewRequest("POST", srv.URL+scansPath+c.path, strings.NewReader(c.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("HX-Request", "true")
			req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: e.toks["dora"]})
			resp, err := http.DefaultTransport.RoundTrip(req) // follows no redirect
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != c.code || !strings.Contains(string(b), c.want) {
				t.Errorf("%d %v\n%.2000s", resp.StatusCode, err, b)
			}
			if rec := <-drafts; rec.Code != 200 || !strings.Contains(rec.Body.String(), "1 moved") {
				t.Errorf("the drafts: %d", rec.Code)
			}
		})
	}
}

func TestScanBar(t *testing.T) {
	e := setup(t)
	e.imported(t, twoHosts(t))
	b := e.scansBody(t, "alice", "")
	wantAll(t, "the bar", b, `<form class="fbulkform" id="scpick" hx-post="/e/acme/scans/pick" hx-target="#scans" hx-swap="outerHTML" hx-sync="this:drop" hx-disabled-elt="find button" hx-disinherit="hx-disabled-elt">`,
		`<button class="btn save sm w128" name="action" value="drafts" data-bulk-do="drafts" disabled>To drafts</button>`,
		`<input type="checkbox" data-pick-all aria-label="Select all">`, `data-bulk-clear disabled>Clear</button>`)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "the bar's script", jsFunc(t, js, "function yarsBulkSync(form) {", "\n}\n"),
		"form.querySelectorAll('[data-bulk-do]').forEach(function (b) { b.disabled = !acts[b.getAttribute('data-bulk-do')]; });")
	if i, j := strings.Index(b, `id="scan-open"`), strings.Index(b, "</form>\n  </div>"); i < j || j < 0 {
		t.Error("the preview is inside the form")
	}
}

func TestScanAccess(t *testing.T) {
	e := setup(t)
	e.outsider(t)
	e.imported(t, twoHosts(t))
	dora, _ := e.srv.Auth.Lookup("dora")
	if err := e.srv.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, e.authorOf(dora)); err != nil {
		t.Fatal(err)
	}
	e.srv.Store.DB().AddMembers("beta", "eve")
	if rec := e.importScan(t, "eve", "/e/beta/scans", "b.nessus", nessusFile(scanItem{id: 9, sev: 4, title: "Theirs", hosts: 1})); rec.Code != http.StatusSeeOther {
		t.Fatalf("beta: %d", rec.Code)
	}
	for _, p := range []string{"", "?issue=1", "/issues/1"} {
		if rec := e.do(t, "eve", "GET", scansPath+p, nil, nil); rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "SMB") {
			t.Errorf("outsider GET %s: %d", p, rec.Code)
		}
	}
	if rec := e.importScan(t, "eve", scansPath, "a.nessus", twoHosts(t)); rec.Code != http.StatusNotFound {
		t.Errorf("outsider import: %d", rec.Code)
	}
	// beta's issue 4 through acme's address
	if b := e.do(t, "eve", "GET", "/e/beta/scans/issues/4", nil, nil); b.Code != 200 || !strings.Contains(b.Body.String(), "Theirs") {
		t.Fatalf("beta's own: %d", b.Code)
	}
	if rec := e.do(t, "alice", "GET", scansPath+"/issues/4", nil, nil); rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "Theirs") {
		t.Errorf("another engagement's issue: %d", rec.Code)
	}
	if b := e.scansBody(t, "alice", "?issue=4"); !strings.Contains(b, noPreview) || strings.Contains(b, "Theirs") {
		t.Errorf("the page with another engagement's issue:\n%s", b)
	}
	// everyone on the team imports
	for _, u := range []string{"bob", "dora"} {
		if rec := e.importScan(t, u, scansPath, "a.nessus", twoHosts(t)); rec.Code != http.StatusSeeOther {
			t.Errorf("%s: %d", u, rec.Code)
		}
	}
}

func TestScansArchived(t *testing.T) {
	e := setup(t)
	e.imported(t, twoHosts(t))
	dora, _ := e.srv.Auth.Lookup("dora")
	if err := e.srv.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	b := e.scansBody(t, "alice", "?issue=1")
	wantAll(t, "the archived page", b, `id="scan-import"><div class="panelhead"><h2>Import</h2><span class="muted">—</span></div></section>`, "SMB Signing not required", `data-issue="1"`)
	for _, bad := range []string{`type="file"`, "multipart", `id="scpick"`, `name="id"`} {
		if strings.Contains(b, bad) {
			t.Errorf("an archived engagement's page has %s", bad)
		}
	}
	if rec := e.importScan(t, "alice", scansPath, "a.nessus", twoHosts(t)); rec.Code != http.StatusForbidden {
		t.Errorf("import: %d", rec.Code)
	}
}

func TestScansSimple(t *testing.T) {
	e := setupSimple(t)
	if rec := e.importScan(t, "ben", scansPath, "a.nessus", twoHosts(t)); rec.Code != http.StatusSeeOther {
		t.Fatalf("import: %d %.300s", rec.Code, rec.Body.String())
	}
	if b := e.scansBody(t, "ben", ""); !strings.Contains(b, "3 issues, 3 new") || !strings.Contains(scanTitles(b), "SMB Signing") {
		t.Errorf("the page:\n%s", b)
	}
	// everyone removes any import
	if b := e.scansBody(t, "anna", ""); !strings.Contains(b, "/imports/1/remove") {
		t.Error("anna has no Remove on ben's import")
	}
	if rec := e.removeScan(t, "anna", 1); rec.Code != http.StatusSeeOther || scanTitles(e.scansBody(t, "ben", "?state=all")) != "" {
		t.Errorf("removed by anna: %d", rec.Code)
	}
}

// Nothing of a file is markup on the page.
func TestScanEscapes(t *testing.T) {
	e := setup(t)
	e.imported(t, nessusFile(scanItem{id: 1, sev: 4, title: "&lt;script&gt;alert(1)&lt;/script&gt;", hosts: 1,
		extra: "<description>![x](http://h.example.test/x.png) &lt;b&gt;bold&lt;/b&gt; [y](javascript:z)</description>" +
			"<solution>&lt;img src=x&gt;</solution><plugin_output>```\n&lt;script&gt;alert(2)&lt;/script&gt;</plugin_output>"}))
	b := e.scansBody(t, "alice", "?issue=1")
	main := between(b, `id="scans"`, `id="scan-imports"`)
	if !strings.Contains(main, "alert(1)") || !strings.Contains(main, "alert(2)") {
		t.Fatalf("the texts are not there:\n%s", main)
	}
	for _, bad := range []string{"<script", "<img", "<b>", `href="javascript`} {
		if strings.Contains(main, bad) {
			t.Errorf("the page has %s:\n%s", bad, main)
		}
	}
}
