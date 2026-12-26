package web

import (
	"image/color"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/testgit"
)

// slot96 is the empty place of a 96 px button.
const slot96 = `<span class="slot w96"></span>`

// evRow is one file's row in the Attachments panel of user's finding page.
func (e *env) evRow(t *testing.T, user, name string) string {
	t.Helper()
	return rowOf(t, attachmentsPanel(t, e.do(t, user, "GET", fpath, nil, nil).Body.String()), name)
}

// bothKinds gives the finding shot.png, a redacted picture (its original is
// in history) that a push has since replaced with a pointer: cap.pcap's.
func (e *env) bothKinds(t *testing.T) {
	t.Helper()
	redacted(t, e)
	e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	repo := filepath.Join(e.dir, "engagements", "acme")
	dir := filepath.Join(repo, "findings", fdir, "attachments")
	b, err := os.ReadFile(filepath.Join(dir, "cap.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shot.png"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	testgit.Run(t, repo, "commit", "-qam", "a pointer")
	e.srv.Store.Invalidate("acme")
	if a := e.attached(t, "shot.png"); !a.Evidence || a.Purged || !a.HasOriginal {
		t.Fatalf("shot.png is not both: %+v", a)
	}
}

// The first place of an evidence row is Download, the second a director's
// Purge, the third Delete, which waits for the purge. A place without a button
// stays, so the columns of every row line up; a purged file has Delete alone,
// and no size.
func TestEvidenceRowActions(t *testing.T) {
	e := setup(t)
	e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	e.addEvidence(t, "r.pdf", fileWith(pdfHead, 5000))
	base, red := `<a class="btn ghost sm w96" href="`+fshort+`/attachments/`, `<a class="btn danger sm w96" href="`+fshort+`/attachments/`
	row := func(user, name, size string, places ...string) {
		t.Helper()
		want := `<td class="mono">` + size + `</td><td class="acts"><div class="actions">` + strings.Join(places, "") + `</div></td>`
		if got := e.evRow(t, user, name); !strings.HasSuffix(got, want) {
			t.Errorf("%s: %s\nlacks %s", user, got, want)
		}
	}
	download, purge := base+`cap.pcap" download>Download</a>`, red+`cap.pcap/purge">Purge</a>`
	off := delOff("The server holds cap.pcap; purge it first")
	row("dora", "cap.pcap", "5 KB", download, purge, off)
	row("alice", "cap.pcap", "5 KB", download, slot96, off)
	row("bob", "cap.pcap", "5 KB", download, slot96, off)
	if err := e.srv.Store.PurgeEvidence("acme", fdir, "cap.pcap", wDora); err != nil {
		t.Fatal(err)
	}
	del := delBtn(fshort+"/attachments", "cap.pcap", true)
	row("dora", "cap.pcap", "—", slot96, slot96, del)
	row("alice", "cap.pcap", "—", slot96, slot96, del)
	// the other file is as it was; on an archived engagement nothing is purged
	// or deleted
	row("dora", "r.pdf", "5 KB", base+`r.pdf" download>Download</a>`, red+`r.pdf/purge">Purge</a>`, delOff("The server holds r.pdf; purge it first"))
	if rec := e.do(t, "dora", "POST", "/e/acme/archive", url.Values{}, nil); rec.Code >= 400 {
		t.Fatalf("archive %d", rec.Code)
	}
	row("dora", "r.pdf", "5 KB", base+`r.pdf" download>Download</a>`, slot96, slot96)
}

// Purged evidence whose name has an earlier version in history still has its
// Purge, in the same place.
func TestEvidenceRowWithHistory(t *testing.T) {
	e := setup(t)
	e.bothKinds(t)
	purge := `<a class="btn danger sm w96" href="` + fshort + `/attachments/shot.png/purge">Purge</a>`
	off := delOff("An earlier version of shot.png is in the history; purge it first")
	if got := e.evRow(t, "dora", "shot.png"); !strings.HasSuffix(got, ` download>Download</a>`+purge+off+`</div></td>`) {
		t.Errorf("held: %s", got)
	}
	if err := e.srv.Store.PurgeEvidence("acme", fdir, "shot.png", wDora); err != nil {
		t.Fatal(err)
	}
	if got := e.evRow(t, "dora", "shot.png"); !strings.HasSuffix(got, `<td class="mono">—</td><td class="acts"><div class="actions">`+slot96+purge+off+`</div></td>`) {
		t.Errorf("purged: %s", got)
	}
	if got := e.evRow(t, "alice", "shot.png"); !strings.HasSuffix(got, `<div class="actions">`+slot96+slot96+off+`</div></td>`) {
		t.Errorf("purged, alice: %s", got)
	}
}

// attStrip is the attachment strip of alice's editor.
func (e *env) attStrip(t *testing.T) string {
	t.Helper()
	b := e.do(t, "alice", "GET", fpath+"/s/Impact/edit", nil, nil).Body.String()
	i := strings.Index(b, `<div class="attstrip`)
	if i < 0 {
		t.Fatalf("no strip:\n%s", b)
	}
	return b[i : i+strings.Index(b[i:], "</label>")]
}

// attTile is one file's tile in the strip.
func attTile(t *testing.T, strip, name string) string {
	t.Helper()
	for _, p := range strings.SplitAfter(strip, "  </div>\n") {
		if strings.Contains(p, `title="`+name+`"`) {
			return p
		}
	}
	t.Fatalf("no tile %s:\n%s", name, strip)
	return ""
}

// Add file offers the evidence types, and the strip says how large a file may
// be. An evidence tile shows its extension and has no Redact.
func TestStripEvidence(t *testing.T) {
	e := setup(t)
	e.addEvidence(t, "cap.pcap", fileWith(pcapHead, 5000))
	if rec := e.sendFile(t, "alice", fpath+"/attachments", "shot.png", testPNG(t, color.White)); rec.Code != 200 {
		t.Fatalf("upload %d", rec.Code)
	}
	s := e.attStrip(t)
	for _, want := range []string{
		`<div class="attstrip flush" data-upload="` + fshort + `/attachments" data-max="209715200">`,
		// a name of its own: the words beside it are the percent meanwhile
		`<input type="file" accept="image/*,text/*,.pdf,.pcap,.pcapng,.zip,.mp4,.mov,.webm" multiple data-file aria-label="Add file">`,
		`<span class="addtext">Add file</span>`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the strip lacks %s:\n%s", want, s)
		}
	}
	if p := attTile(t, s, "cap.pcap"); !strings.Contains(p, `<div class="att" data-file-name="cap.pcap">`) || !strings.Contains(p, `<div class="thumb"><span class="mono">PCAP</span></div>`) ||
		!strings.Contains(p, `<span class="mono">5 KB</span>`) || !strings.Contains(p, `data-insert="[cap.pcap](attachments/cap.pcap)"`) || strings.Contains(p, "data-redact") {
		t.Errorf("the tile:\n%s", p)
	}
	if p := attTile(t, s, "shot.png"); !strings.Contains(p, "data-redact") {
		t.Errorf("a picture's tile:\n%s", p)
	}
	// the limit is the configuration's
	e.evidenceMax(10)
	if err := e.srv.Store.PurgeEvidence("acme", fdir, "cap.pcap", wDora); err != nil {
		t.Fatal(err)
	}
	s = e.attStrip(t)
	if !strings.Contains(s, ` data-max="10485760">`) {
		t.Errorf("a limit of 10 MB:\n%s", s)
	}
	if p := attTile(t, s, "cap.pcap"); !strings.Contains(p, `<div class="att muted" data-file-name="cap.pcap">`) || !strings.Contains(p, ">PCAP</span>") || !strings.Contains(p, `<span class="mono">—</span>`) {
		t.Errorf("the purged tile:\n%s", p)
	}
	css := styleSheet(t)
	// the words' place is as wide for "Add file" as for "100 %"
	css.want(t, ".addtext", "width: 72px", "text-align: center", "white-space: nowrap")
	css.want(t, ".att.muted .mono:first-child", "color: var(--muted)")
}
