package web

import (
	"bytes"
	"image/color"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

const reportFiles = "/e/acme/report/attachments"

// reportShot uploads a picture for the report sections as user, under the name
// shot.png.
func (e *env) reportShot(t *testing.T, user string, c color.Color) {
	t.Helper()
	if rec := e.sendFile(t, user, reportFiles, "shot.png", testPNG(t, c)); rec.Code != 200 {
		t.Fatalf("upload %d: %s", rec.Code, rec.Body.String())
	}
}

func TestReportPictureUpload(t *testing.T) {
	e := setup(t)
	rec := e.sendFile(t, "alice", reportFiles, "shot.png", testPNG(t, color.White))
	b := rec.Body.String()
	if rec.Code != 200 || rec.Header().Get("X-Yars-Name") != "shot.png" || rec.Header().Get("X-Yars-Insert") != "![shot.png](attachments/shot.png)" {
		t.Fatalf("upload %d, name %q, insert %q", rec.Code, rec.Header().Get("X-Yars-Name"), rec.Header().Get("X-Yars-Insert"))
	}
	if got := e.lastCommit(t); got != "alice|report: attach shot.png" {
		t.Errorf("commit %q", got)
	}
	// the strip for the editor, then the panel for the page
	const strip = `<div class="attstrip flush" data-upload="/e/acme/report/attachments" data-max="10485760" data-pictures>`
	if i, j := strings.Index(b, strip), strings.Index(b, `<section class="panel compact" id="attachments" data-kpanel>`); i < 0 || j < i {
		t.Errorf("the answer: strip at %d, panel at %d:\n%s", i, j, b)
	}
	wantAll(t, "the strip", b, `<span class="mono" title="shot.png">shot.png</span>`, `data-redact="/e/acme/report/attachments/shot.png/redact" data-src="/e/acme/report/attachments/shot.png"`,
		`accept="image/png,image/jpeg,image/gif,image/webp,image/bmp" multiple data-file`)
	if row := rowOf(t, attachmentsPanel(t, b), "shot.png"); !strings.Contains(row, `href="/e/acme/report/attachments/shot.png">Open</a><span class="slot w96"></span>`) {
		t.Errorf("the row:\n%s", row)
	}
	noInline(t, "the answer", b)
	for _, sec := range e.srv.Cfg.ReportSections {
		ed := e.do(t, "alice", "GET", "/e/acme/report/s/"+url.PathEscape(sec)+"/edit", nil, nil).Body.String()
		wantAll(t, "the editor of "+sec, ed, strip, `data-insert="![shot.png](attachments/shot.png)"`, `hx-post="/e/acme/preview?report=1"`)
	}
	// a second one of that name gets its own
	if rec := e.sendFile(t, "bob", reportFiles, "shot.png", testPNG(t, color.Black)); rec.Header().Get("X-Yars-Name") != "shot-2.png" {
		t.Errorf("the second: %d %q", rec.Code, rec.Header().Get("X-Yars-Name"))
	}
	const img = `<img src="/e/acme/report/attachments/shot.png?v=`
	save := e.do(t, "alice", "POST", "/e/acme/report/s/Scope", url.Values{"body": {"![s](attachments/shot.png)"}, "base": {store.BodyHash("")}}, nil)
	page := e.do(t, "alice", "GET", "/e/acme/report", nil, nil).Body.String()
	for what, b := range map[string]string{"the saved section": save.Body.String(), "the section": e.do(t, "alice", "GET", "/e/acme/report/s/Scope", nil, nil).Body.String(), "the page": page} {
		if !strings.Contains(b, img) {
			t.Errorf("%s does not show the picture:\n%s", what, b)
		}
	}
	if !strings.Contains(attachmentsPanel(t, page), `Attachments <span class="qcnt">2</span>`) {
		t.Errorf("the panel's count:\n%s", attachmentsPanel(t, page))
	}
	// a refused save keeps the strip
	stale := e.do(t, "alice", "POST", "/e/acme/report/s/Scope", url.Values{"body": {"x"}, "base": {store.BodyHash("")}}, nil)
	if stale.Code != http.StatusConflict || !strings.Contains(stale.Body.String(), strip) {
		t.Errorf("after a conflict %d:\n%s", stale.Code, stale.Body.String())
	}
}

func TestReportPicturePreview(t *testing.T) {
	e := setup(t)
	e.reportShot(t, "alice", color.White)
	body := url.Values{"body": {"![s](attachments/shot.png)"}}
	const ours = `src="/e/acme/report/attachments/shot.png?v=`
	if b := e.do(t, "alice", "POST", "/e/acme/preview?report=1", body, nil).Body.String(); !strings.Contains(b, ours) {
		t.Errorf("the preview of a report section:\n%s", b)
	}
	if b := e.do(t, "alice", "POST", "/e/acme/preview", body, nil).Body.String(); !strings.Contains(b, `src="attachments/shot.png"`) {
		t.Errorf("a preview of neither:\n%s", b)
	}
	if b := e.do(t, "alice", "POST", "/e/acme/preview?report=1&f=001", body, nil).Body.String(); !strings.Contains(b, `src="/e/acme/f/001/attachments/shot.png"`) {
		t.Errorf("a finding's preview:\n%s", b)
	}
}

func TestReportPictureServed(t *testing.T) {
	e := setup(t)
	e.reportShot(t, "alice", color.White)
	pic := testPNG(t, color.White)
	rec := e.do(t, "bob", "GET", reportFiles+"/shot.png", nil, nil)
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), pic) {
		t.Fatalf("%d, %d bytes", rec.Code, rec.Body.Len())
	}
	for k, want := range map[string]string{"Content-Type": "image/png", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox; default-src 'none'; img-src 'self'",
		"Cache-Control": "private, no-cache", "X-Yars-Version": store.BodyHash(string(pic))} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s: %q", k, got)
		}
	}
	for _, name := range []string{"none.png", "..%2Forder.yaml", ".png"} {
		if rec := e.do(t, "bob", "GET", reportFiles+"/"+name, nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
}

func TestReportPictureRefused(t *testing.T) {
	e := setup(t)
	e.reportShot(t, "alice", color.White)
	pic := testPNG(t, color.Black)
	redact := reportFiles + "/shot.png/redact"
	refused := func(what, user, path, name string, data []byte, code int, why string) {
		t.Helper()
		before := e.commits(t)
		rec := e.sendFile(t, user, path, name, data)
		if rec.Code != code || !strings.Contains(rec.Body.String(), why) {
			t.Errorf("%s: %d %q", what, rec.Code, rec.Body.String())
		}
		if e.commits(t) != before {
			t.Errorf("%s: a commit was made", what)
		}
	}
	const kinds = "report pictures are PNG, JPEG, GIF, WebP or BMP"
	refused("a text", "alice", reportFiles, "notes.txt", []byte("notes"), http.StatusUnsupportedMediaType, kinds)
	refused("a text as the copy", "alice", redact, "blob", []byte("notes"), http.StatusUnsupportedMediaType, kinds)
	huge := append(bytes.Clone(pic), make([]byte, store.MaxAttachment+1-len(pic))...)
	refused("10 MB and one byte", "alice", reportFiles, "big.png", huge, http.StatusRequestEntityTooLarge, "Larger than 10 MB")
	if rec := e.do(t, "alice", "POST", reportFiles, url.Values{"x": {"y"}}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("no file: %d", rec.Code)
	}
	refused("a copy of nothing", "alice", reportFiles+"/none.png/redact", "blob", pic, http.StatusNotFound, "")

	// off the team, every route is as one that is not there
	if err := e.srv.Store.RemoveMember("acme", "carol", wDora); err != nil {
		t.Fatal(err)
	}
	refused("off the team", "carol", reportFiles, "a.png", pic, http.StatusNotFound, "")
	refused("off the team, a copy", "carol", redact, "blob", pic, http.StatusNotFound, "")
	for _, p := range []string{reportFiles, reportFiles + "/shot.png"} {
		if rec := e.do(t, "carol", "GET", p, nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("off the team, GET %s: %d", p, rec.Code)
		}
	}
	// without a session, as a finding's
	for _, c := range [][2]string{{reportFiles, fshort + "/attachments"}, {reportFiles + "/shot.png", fshort + "/attachments/shot.png"}} {
		for _, hdr := range []map[string]string{nil, hxReq} {
			ours, theirs := e.do(t, "", "GET", c[0], nil, hdr), e.do(t, "", "GET", c[1], nil, hdr)
			if ours.Code != theirs.Code || ours.Code < 300 {
				t.Errorf("no session, %s: %d, a finding's %d", c[0], ours.Code, theirs.Code)
			}
		}
	}
	refused("no session", "", reportFiles, "a.png", pic, e.sendFile(t, "", fshort+"/attachments", "a.png", pic).Code, "")

	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	edit := e.do(t, "alice", "GET", "/e/acme/report/s/Scope/edit", nil, nil)
	refused("archived", "alice", reportFiles, "a.png", pic, edit.Code, edit.Body.String())
	refused("archived, a copy", "alice", redact, "blob", pic, edit.Code, edit.Body.String())
	if rec := e.do(t, "alice", "GET", reportFiles+"/shot.png", nil, nil); rec.Code != 200 {
		t.Errorf("archived, the picture: %d", rec.Code)
	}
}

func TestReportPictureRedact(t *testing.T) {
	e := setup(t)
	e.reportShot(t, "alice", color.White)
	redact := func(base string, c color.Color) (int, string) {
		t.Helper()
		rec := e.sendFile(t, "bob", reportFiles+"/shot.png/redact?base="+base, "blob", testPNG(t, c))
		return rec.Code, rec.Body.String()
	}
	shown := e.do(t, "bob", "GET", reportFiles+"/shot.png", nil, nil).Header().Get("X-Yars-Version")
	code, b := redact(shown, color.Black)
	if code != 200 || strings.Count(b, "histdot") != 2 || !strings.Contains(attachmentsPanel(t, b), "histdot") {
		t.Fatalf("redact %d, want the dot in the strip and in the panel:\n%s", code, b)
	}
	if got := e.lastCommit(t); got != "bob|report: redact shot.png" {
		t.Errorf("commit %q", got)
	}
	if code, b := redact(shown, color.Gray{Y: 9}); code != http.StatusConflict || strings.TrimSpace(b) != "Changed since opened" {
		t.Errorf("a stale base: %d %s", code, b)
	}
	if rec := e.do(t, "bob", "GET", reportFiles+"/shot.png", nil, nil); !bytes.Equal(rec.Body.Bytes(), testPNG(t, color.Black)) {
		t.Error("the redacted copy is not what is stored")
	}
}

func TestReportPictureSimple(t *testing.T) {
	e := setupSimple(t)
	e.reportShot(t, "ben", color.White)
	if rec := e.sendFile(t, "anna", reportFiles+"/shot.png/redact", "blob", testPNG(t, color.Black)); rec.Code != 200 || !strings.Contains(rec.Body.String(), "histdot") {
		t.Fatalf("redact %d: %s", rec.Code, rec.Body.String())
	}
	if got := e.lastCommit(t); got != "anna|report: redact shot.png" {
		t.Errorf("commit %q", got)
	}
}

const reportPurge = `<a class="btn ghost sm w96" href="/e/acme/report/attachments/shot.png/purge">Purge</a>`

// The purge of a report picture has the page a finding's has, for a director.
func TestReportPicturePurgePage(t *testing.T) {
	e := setup(t)
	e.reportShot(t, "alice", color.White)
	const page = reportFiles + "/shot.png/purge"
	if rec := e.do(t, "dora", "GET", page, nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("no original in the history: %d", rec.Code)
	}
	rec := e.sendFile(t, "dora", reportFiles+"/shot.png/redact", "blob", testPNG(t, color.Black))
	if rec.Code != 200 || !strings.Contains(rowOf(t, attachmentsPanel(t, rec.Body.String()), "shot.png"), reportPurge) {
		t.Fatalf("redact %d:\n%s", rec.Code, rec.Body.String())
	}
	// a director sees Purge, in the page and in the panel alone
	for _, p := range []string{"/e/acme/report", reportFiles} {
		for user, want := range map[string]bool{"dora": true, "alice": false, "bob": false} {
			row := rowOf(t, attachmentsPanel(t, e.do(t, user, "GET", p, nil, nil).Body.String()), "shot.png")
			if strings.Contains(row, reportPurge) != want || strings.Contains(row, `<span class="slot w96"></span>`) == want {
				t.Errorf("%s for %s:\n%s", p, user, row)
			}
		}
	}
	for _, m := range []string{"GET", "POST"} {
		if rec := e.do(t, "bob", m, page, url.Values{}, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "only a director or a lead can purge a file") {
			t.Errorf("%s below director: %d %s", m, rec.Code, rec.Body.String())
		}
		if rec := e.do(t, "dora", m, reportFiles+"/none.png/purge", url.Values{}, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s of no file: %d", m, rec.Code)
		}
	}
	// which issued version shows the original is not known: all are listed
	e.keepIssue(t, wDora, "0.1", store.IssueDraft, "F-001")
	e.keepIssue(t, wDora, "1.0", store.IssueFinal, "F-002")
	b := e.do(t, "dora", "GET", page, nil, nil).Body.String()
	const issued = `<a href="/e/acme/export#issued">`
	wantAll(t, "the page", b, `<form class="newf" method="post" action="`+page+`">`, `<a class="idchip" href="/e/acme/report#attachments">Report</a>`,
		`<h1 title="shot.png">Purge shot.png from history</h1>`, `<a class="btn secondary w128" href="/e/acme/report#attachments">Cancel</a>`,
		`<tr><th>Retests</th><td><span class="muted">None</span></td></tr>`, `<tr><th>Issued reports</th><td title="0.1, 1.0">`+issued+`0.1</a>, `+issued+`1.0</a></td></tr>`,
		"<td>Existing clones of this engagement must be cloned again</td>")
	noInline(t, "the purge page", b)

	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"GET", "POST"} {
		if rec := e.do(t, "dora", m, page, url.Values{}, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "archived") {
			t.Errorf("%s while archived: %d %s", m, rec.Code, rec.Body.String())
		}
	}
	if p := attachmentsPanel(t, e.do(t, "dora", "GET", "/e/acme/report", nil, nil).Body.String()); strings.Contains(p, "/purge") {
		t.Errorf("Purge while archived:\n%s", p)
	}
	if err := e.srv.Store.Unarchive("acme", wDora); err != nil {
		t.Fatal(err)
	}

	rec = e.do(t, "dora", "POST", page, url.Values{}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/e/acme/report#attachments" {
		t.Fatalf("purge %d %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if p := attachmentsPanel(t, e.do(t, "dora", "GET", "/e/acme/report", nil, nil).Body.String()); strings.Contains(p, "histdot") || strings.Contains(p, "/purge") {
		t.Errorf("still marked:\n%s", p)
	}
	if got := e.do(t, "dora", "GET", reportFiles+"/shot.png", nil, nil).Body.Bytes(); !bytes.Equal(got, testPNG(t, color.Black)) {
		t.Error("the redacted copy is gone")
	}
	log, err := exec.Command("git", "-C", filepath.Join(e.dir, "engagements", "acme"), "log", "--all", "--format=%H", "--", "report/attachments/shot.png").Output()
	if err != nil || len(strings.Fields(string(log))) != 1 {
		t.Errorf("the history has the file in %q, %v", log, err)
	}
}

// The original is also in the other place: neither is purged, and the page
// says where the copy is, with the whole path of a report picture.
func TestReportPicturePurgeElsewhere(t *testing.T) {
	e := setup(t)
	purge := func(path, why string) {
		t.Helper()
		rec := e.do(t, "dora", "POST", path+"/purge", url.Values{}, nil)
		if slot := between(rec.Body.String(), `<div class="errslot">`, "</div>"); rec.Code != http.StatusConflict || !strings.Contains(slot, ">An earlier version is also at "+why+"; redact it there first</p>") {
			t.Errorf("%s: %d\n%s", path, rec.Code, slot)
		}
	}
	redact := func(path string) {
		t.Helper()
		if rec := e.sendFile(t, "alice", path+"/redact", "blob", testPNG(t, color.Black)); rec.Code != 200 {
			t.Fatalf("redact %s: %d", path, rec.Code)
		}
	}
	add := func(path, name string, c color.Color) {
		t.Helper()
		if rec := e.sendFile(t, "alice", path, name, testPNG(t, c)); rec.Code != 200 {
			t.Fatalf("upload %s to %s: %d", name, path, rec.Code)
		}
	}
	add(reportFiles, "shot.png", color.White)
	add(fshort+"/attachments", "theirs.png", color.White)
	redact(reportFiles + "/shot.png")
	purge(reportFiles+"/shot.png", "F-001-sql-injection/attachments/theirs.png")

	add(fshort+"/attachments", "other.png", color.Gray{Y: 99})
	add(reportFiles, "ours.png", color.Gray{Y: 99})
	redact(fshort + "/attachments/other.png")
	purge(fshort+"/attachments/other.png", "report/attachments/ours.png")
}

// The page's script. Only its text is checked: it runs in a browser.
func TestReportPictureScript(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	// the panel the answer brings takes the place of the page's
	up := jsFunc(t, js, "function yarsUpload(", "\n}\n")
	wantAll(t, "yarsUpload", up, "tmp.querySelector('#attachments')", "document.getElementById('attachments')", "htmx.process(panel)")
	// a dropped file the browser calls no picture is looked at: a picture opens
	// Redact as any other, the rest is refused before the dialog and never sent
	next := jsFunc(t, js, "function yarsFilesNext()", "\n}\n")
	inOrder(t, "yarsFilesNext", next, "if (image) { redact(false); return; }", "var run = yarsFilesRun;", "yarsRx = {};",
		"if (strip.hasAttribute('data-pictures')) {", "yarsIsPicture(f).then(function (picture) {", "yarsRx = null;",
		"if (run !== yarsFilesRun) { done(); return; }", "if (picture) { redact(false); return; }",
		"yarsToast(f.name + ': report pictures are PNG, JPEG, GIF, WebP or BMP', true); done();",
		"yarsToast(f.name + ': cannot be read', true); done();", "return;", "yarsIsText(f)")
}

// A picture under a name without its ending (scan, scan.txt) has no picture's
// type in the browser: the page tells it by its first bytes, as the server does.
func TestReportPictureScriptTellsAPicture(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	is := jsFunc(t, js, "function yarsIsPicture(blob)", "\n}\n")
	wantAll(t, "yarsIsPicture", is, "blob.slice(0, 14).arrayBuffer()", "String.fromCharCode.apply(null, new Uint8Array(a))")
	re := regexp.MustCompile(between(is, "return /", "/.test(")[len("return /"):])
	for name, data := range map[string]string{
		"PNG":        string(testPNG(t, color.White)),
		"JPEG":       "\xff\xd8\xff\xe0\x00\x10JFIF\x00",
		"GIF87a":     "GIF87a\x01\x00\x01\x00",
		"GIF89a":     "GIF89a\x01\x00\x01\x00",
		"WebP":       "RIFF\x0a\x00\xff\x00WEBPVP8 ",
		"BMP":        "BM\x3a\x00\x00\x00",
		"text":       "a PNG is no text\n",
		"empty":      "",
		"SVG":        `<svg xmlns="http://www.w3.org/2000/svg"></svg>`,
		"PDF":        "%PDF-1.7\n",
		"WAV":        "RIFF\x0a\x00\x00\x00WAVEfmt ",
		"PNG inside": "x" + string(testPNG(t, color.White)),
	} {
		// a character for each byte, as fromCharCode makes them
		var chars []rune
		for i := 0; i < len(data) && i < 14; i++ {
			chars = append(chars, rune(data[i]))
		}
		want := strings.HasPrefix(store.AttachmentType([]byte(data)), "image/")
		if got := re.MatchString(string(chars)); got != want {
			t.Errorf("%s: a picture is %v in the page, %v on the server", name, got, want)
		}
	}
}

// The finding page's Attachments panel and its Redact dialog, to the letter:
// the Report tab shares both.
func TestFindingAttachmentsMarkup(t *testing.T) {
	e := setup(t)
	redacted(t, e)
	b := e.do(t, "dora", "GET", fshort, nil, nil).Body.String()
	row := func(name, dot, purge string, size int) string {
		return `<tr><td class="mono" title="` + name + `"><span class="attn"><span class="clip">` + name + `</span>` + dot + `</span></td><td>PNG</td><td class="mono">` + strconv.Itoa(size) + ` B</td><td class="acts"><div class="actions"><a class="btn ghost sm w96" href="/e/acme/f/001/attachments/` + name + `">Open</a>` + purge + `</div></td></tr>`
	}
	panel := `<section class="panel compact" id="attachments" data-kpanel hx-get="/e/acme/f/001/attachments" hx-trigger="sse:content, sse:resync, sse:poll" hx-swap="outerHTML" data-sse>
  <div class="panelhead"><h2>Attachments <span class="qcnt">2</span></h2></div>
  <table class="table stable atttable flush">
    <thead><tr><th>Name</th><th class="c-kind">Type</th><th class="c-size">Size</th><th class="c-act">Action</th></tr></thead>
    <tbody>
      ` + row("other.png", "", `<span class="slot w96"></span>`, len(testPNG(t, color.Gray{Y: 128}))) + `
      ` + row("shot.png", `<span class="histdot" title="An earlier version is in git history"></span>`, purgeLink, len(testPNG(t, color.Black))) + "\n      " + `
    </tbody>
  </table>
`
	if got := attachmentsPanel(t, b); got != panel {
		t.Errorf("the panel:\n%s\nwant:\n%s", got, panel)
	}
	const dialog = `<dialog class="redact" id="redact" aria-label="Redact">
  <div class="panelhead">
    <h2>Redact <span class="mono" data-redact-name></span></h2>
    <div class="panel-tools">
      <span class="mono rcount" data-redact-left></span>
      <span class="mono rcount" data-redact-count>0</span>
      <button type="button" class="btn ghost sm w96" data-redact-undo>Undo</button>
    </div>
  </div>
  <div class="rstage"><canvas data-redact-canvas></canvas><pre data-redact-text hidden></pre></div>
  <div class="pfoot">
    <span class="pstate error" role="alert" data-redact-error></span>
    <button type="button" class="btn secondary sm w96" data-redact-cancel>Cancel</button>
    <button type="button" class="btn primary sm w112" data-redact-save>Save</button>
  </div>
`
	if got := between(b, `<dialog class="redact"`, "</dialog>"); got != dialog {
		t.Errorf("the dialog:\n%s", got)
	}
	ed := e.do(t, "alice", "GET", fshort+"/s/Impact/edit", nil, nil).Body.String()
	if want := `<div class="attstrip flush" data-upload="/e/acme/f/001/attachments" data-max="` + strconv.FormatInt(e.srv.attachMax(), 10) + `">`; !strings.Contains(ed, want) {
		t.Errorf("the strip:\n%s", between(ed, `<div class="attstrip`, "</label>"))
	}
}
