package web

import (
	"image/color"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

// delBtn is the Delete of the file name, whose route is under base; the git
// history keeps a file of git, and of evidence its pointer alone.
func delBtn(base, name string, evidence bool) string {
	q := "Delete " + name + "? The git history keeps it."
	if evidence {
		q = "Delete " + name + "?"
	}
	return `<button type="button" class="btn danger sm w96" hx-post="` + base + `/` + name + `/delete" hx-target="#attachments" hx-swap="outerHTML" hx-confirm="` + q + `" hx-disabled-elt="this">Delete</button>`
}

// delOff is the Delete of a file that has to stay for now.
func delOff(why string) string {
	return `<button type="button" class="btn danger sm w96" disabled title="` + why + `">Delete</button>`
}

// The second place of a row is Delete, for whoever may edit the finding: off
// with the reason while the file has to stay, an empty place for the others.
// Purge is the last, so who has none sees no gap between two buttons.
func TestAttachmentDeleteButton(t *testing.T) {
	e := setup(t)
	redacted(t, e) // shot.png, with its original in the history, and other.png
	e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	if rec := e.sendFile(t, "alice", fpath+"/attachments", "used.png", testPNG(t, color.Gray{Y: 7})); rec.Code != 200 {
		t.Fatalf("upload %d", rec.Code)
	}
	if err := e.srv.Store.UpdateSection("acme", fdir, "Impact", "![s](attachments/used.png)", "", wDora); err != nil {
		t.Fatal(err)
	}
	ends := func(user, name, last string) {
		t.Helper()
		if got := e.evRow(t, user, name); !strings.HasSuffix(got, last+`</div></td>`) {
			t.Errorf("%s: %s\nlacks %s", user, got, last)
		}
	}
	for _, u := range []string{"alice", "bob", "dora"} {
		purge := func(name string) string {
			if u != "dora" {
				return slot96
			}
			return `<a class="btn danger sm w96" href="` + fshort + `/attachments/` + name + `/purge">Purge</a>`
		}
		ends(u, "other.png", `>Open</a>`+delBtn(fshort+"/attachments", "other.png", false)+slot96)
		ends(u, "used.png", `>Open</a>`+delOff("The text uses used.png; take it out first")+slot96)
		ends(u, "shot.png", `>Open</a>`+delOff("An earlier version of shot.png is in the history; purge it first")+purge("shot.png"))
		ends(u, "cap.pcap", `>Download</a>`+delOff("The server holds cap.pcap; purge it first")+purge("cap.pcap"))
	}
	if err := e.srv.Store.PurgeEvidence("acme", fdir, "cap.pcap", wDora); err != nil {
		t.Fatal(err)
	}
	ends("alice", "cap.pcap", slot96+delBtn(fshort+"/attachments", "cap.pcap", true)+slot96)
	noInline(t, "the panel", attachmentsPanel(t, e.do(t, "alice", "GET", fpath, nil, nil).Body.String()))

	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	ends("dora", "other.png", slot96+slot96)
}

// Delete answers the panel without the file, and names it for the strips of
// the open editors; what has to stay is refused with the reason.
func TestAttachmentDelete(t *testing.T) {
	e := setup(t)
	redacted(t, e)
	del := func(user, name string) (int, string, string) {
		t.Helper()
		rec := e.do(t, user, "POST", fshort+"/attachments/"+name+"/delete", url.Values{}, hxReq)
		return rec.Code, rec.Header().Get("X-Yars-Deleted"), rec.Body.String()
	}
	if code, _, b := del("alice", "shot.png"); code != http.StatusForbidden || !strings.Contains(b, "an earlier version of shot.png is in the history; purge it first") {
		t.Errorf("a redacted one: %d %s", code, b)
	}
	if code, _, _ := del("alice", "none.png"); code != http.StatusNotFound {
		t.Errorf("no file: %d", code)
	}
	code, name, b := del("alice", "other.png")
	if code != 200 || name != "other.png" || !strings.HasPrefix(strings.TrimSpace(b), `<section class="panel compact" id="attachments"`) || strings.Contains(b, "other.png") || !strings.Contains(b, "shot.png") {
		t.Fatalf("delete %d, %q:\n%s", code, name, b)
	}
	if got := e.lastCommit(t); got != "alice|F-001: delete other.png" {
		t.Errorf("commit %q", got)
	}
	if rec := e.do(t, "alice", "GET", fshort+"/attachments/other.png", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("still served: %d", rec.Code)
	}
}

// The Report tab has no live refresh: the answer to a section's save brings the
// Attachments panel, where Delete is on or off by the text just saved.
func TestReportPictureDelete(t *testing.T) {
	e := setup(t)
	e.reportShot(t, "alice", color.White)
	on := delBtn(reportFiles, "shot.png", false)
	used := delOff("The text uses shot.png; take it out first")
	row := func(what, b, want string) {
		t.Helper()
		if got := rowOf(t, attachmentsPanel(t, b), "shot.png"); !strings.HasSuffix(got, `>Open</a>`+want+slot96+`</div></td>`) {
			t.Errorf("%s: %s\nlacks %s", what, got, want)
		}
	}
	page := func(user string) string { return e.do(t, user, "GET", "/e/acme/report", nil, nil).Body.String() }
	save := func(body string) string {
		t.Helper()
		rec := e.do(t, "alice", "POST", "/e/acme/report/s/Scope", url.Values{"body": {body}}, hxReq)
		if rec.Code != 200 {
			t.Fatalf("save %d", rec.Code)
		}
		if b := rec.Body.String(); !strings.HasPrefix(strings.TrimSpace(b), `<section class="panel" id="s-`) || !strings.Contains(b, `<section class="panel compact" id="attachments" data-kpanel hx-swap-oob="true">`) {
			t.Errorf("the answer to a save:\n%s", b)
		}
		return rec.Body.String()
	}
	for _, u := range []string{"alice", "bob", "dora"} {
		row(u, page(u), on)
	}
	if strings.Contains(attachmentsPanel(t, page("alice")), "hx-swap-oob") {
		t.Error("the page's own panel is out of band")
	}
	row("the save with it", save("![s](attachments/shot.png)"), used)
	row("the page", page("bob"), used)
	del := func() (int, string) {
		t.Helper()
		rec := e.do(t, "bob", "POST", reportFiles+"/shot.png/delete", url.Values{}, hxReq)
		return rec.Code, rec.Body.String()
	}
	if code, b := del(); code != http.StatusForbidden || !strings.Contains(b, "the text uses shot.png; take it out first") {
		t.Errorf("in the text: %d %s", code, b)
	}
	row("the save without it", save("none"), on)
	if code, b := del(); code != 200 || strings.Contains(b, "shot.png") || !strings.Contains(b, `<span class="qcnt zero">0</span>`) || strings.Contains(b, "hx-swap-oob") {
		t.Fatalf("delete %d:\n%s", code, b)
	}
	if got := e.lastCommit(t); got != "bob|report: delete shot.png" {
		t.Errorf("commit %q", got)
	}
	if code, _ := del(); code != http.StatusNotFound {
		t.Errorf("again: %d", code)
	}

	e.reportShot(t, "alice", color.White)
	if err := e.srv.Store.Archive("acme", wDora); err != nil {
		t.Fatal(err)
	}
	row("archived", page("dora"), slot96)
	if code, _ := del(); code != http.StatusForbidden {
		t.Errorf("archived: %d", code)
	}
}

// A picture that a report section uses is not that of a finding's file of the
// same name, nor the other way round.
func TestDeleteTellsReportFromFinding(t *testing.T) {
	e := setup(t)
	e.reportShot(t, "alice", color.White)
	if rec := e.sendFile(t, "alice", fshort+"/attachments", "shot.png", testPNG(t, color.White)); rec.Code != 200 {
		t.Fatalf("upload %d", rec.Code)
	}
	if err := e.srv.Store.UpdateReportSection("acme", "Scope", "![s](attachments/shot.png)", store.BodyHash(""), wDora); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, "alice", "POST", fshort+"/attachments/shot.png/delete", url.Values{}, hxReq); rec.Code != 200 {
		t.Errorf("the finding's: %d %s", rec.Code, rec.Body.String())
	}
	if b := e.do(t, "alice", "GET", reportFiles, nil, nil).Body.String(); !strings.Contains(b, "shot.png") {
		t.Error("the report's picture went with it")
	}
}

// A deleted file leaves the strips of the open editors: their Insert would
// link nothing. The script runs in a browser; here its text is checked.
func TestDeleteLeavesTheStrip(t *testing.T) {
	js := script(t, "upload.js")
	fn := jsFunc(t, js, "function yarsFileDeleted(evt)", "\n}\n")
	inOrder(t, "yarsFileDeleted", fn, "evt.detail.xhr.getResponseHeader('X-Yars-Deleted')", "if (!name) return;",
		"document.querySelectorAll('.attstrip .att')", "getAttribute('data-file-name') === name", ".remove()")
	wantAll(t, "upload.js", js, "document.addEventListener('htmx:afterRequest', yarsFileDeleted);")
	e := setup(t)
	redacted(t, e)
	if p := attTile(t, e.attStrip(t), "other.png"); !strings.Contains(p, `<div class="att" data-file-name="other.png">`) {
		t.Errorf("the tile:\n%s", p)
	}
}
