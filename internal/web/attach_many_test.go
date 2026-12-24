package web

import (
	"image/color"
	"net/http"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

// Add file takes several files, and the page sends them one request each, as
// it sent one before: so each file has the size and type rules of one file,
// a refused one does not lose the others, and each answer names the file as
// it was stored (two pictures called image.png get two names and two links).
func TestSeveralFilesGoOneRequestEach(t *testing.T) {
	e := setup(t)
	ed := e.do(t, "alice", "GET", fpath+"/s/Impact/edit", nil, nil).Body.String()
	if !strings.Contains(ed, `<label class="addfile"><input type="file" accept="image/*,text/*,.pdf,.pcap,.pcapng,.zip,.mp4,.mov,.webm" multiple data-file aria-label="Add file">`) {
		t.Fatalf("Add file takes one file:\n%s", between(ed, `class="attstrip`, `</label>`))
	}
	png := testPNG(t, color.RGBA{R: 200, A: 255})
	huge := append([]byte{}, png...)
	huge = append(huge, make([]byte, store.MaxAttachment)...)
	// the batch as the script sends it, in its order
	batch := []struct {
		name   string
		data   []byte
		code   int
		insert string
	}{
		{"note.txt", []byte("GET / HTTP/1.1\n"), 200, "[note.txt](attachments/note.txt)"},
		{"report.pdf", []byte("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n"), 200, "[report.pdf](attachments/report.pdf)"},
		{"huge.png", huge, http.StatusRequestEntityTooLarge, ""},
		{"image.png", png, 200, "![image.png](attachments/image.png)"},
		{"image.png", testPNG(t, color.RGBA{B: 200, A: 255}), 200, "![image-2.png](attachments/image-2.png)"},
	}
	last := ""
	for _, f := range batch {
		rec := e.sendFile(t, "alice", fpath+"/attachments", f.name, f.data)
		if rec.Code != f.code || rec.Header().Get("X-Yars-Insert") != f.insert {
			t.Fatalf("%s: %d, insert %q (want %d, %q)\n%.300s", f.name, rec.Code, rec.Header().Get("X-Yars-Insert"), f.code, f.insert, rec.Body.String())
		}
		if f.code == 200 {
			last = rec.Body.String()
			// each answer is the strip, with the input still there for the next
			if !strings.Contains(last, `class="attstrip flush" data-upload="`+fshort+`/attachments"`) || !strings.Contains(last, ` multiple data-file `) {
				t.Fatalf("%s: the answer is not the strip:\n%s", f.name, last)
			}
		} else if strings.Contains(rec.Body.String(), "attstrip") {
			t.Fatalf("%s: a refusal answered with a strip", f.name)
		}
	}
	for _, want := range []string{`title="note.txt"`, `title="report.pdf"`, `title="image.png"`, `title="image-2.png"`} {
		if !strings.Contains(last, want) {
			t.Errorf("the strip lacks %s:\n%s", want, last)
		}
	}
	if strings.Contains(last, "huge.png") {
		t.Error("the strip lists the refused huge.png")
	}
	list, err := e.srv.Store.Attachments("acme", fdir)
	if err != nil || len(list) != 4 {
		t.Fatalf("stored: %+v %v", list, err)
	}
}

// While a Save of the Redact dialog is in flight the dialog is that image's:
// Cancel and Esc do not end it, so the queue does not open the next image
// under a running upload, and the upload's answer closes only the dialog it
// started from. Before, Save and then Esc started the next image, and the
// first answer closed the second image's dialog without sending it. Only the
// script's text is checked: it runs in a browser.
func TestRedactSaveHoldsTheQueue(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	i := strings.Index(js, "if (evt.target.closest('[data-redact-undo]'))")
	if i < 0 {
		t.Fatal("no Redact click handler")
	}
	click := js[i:]
	click = click[:strings.Index(click, "\n});")]
	for _, want := range []string{
		"if (yarsRx.saving) return;",               // Cancel and a second Save wait for the answer
		"r.saving = true;",                         // set with the button's disabling
		"if (yarsRx !== r) return;",                // the answer of a dialog that is not this one closes nothing
		"if (ok) yarsRedactClose();",               // as before, for its own dialog
		"r.saving = false; save.disabled = false;", // a refused or failed save can be sent again
	} {
		if !strings.Contains(click, want) {
			t.Errorf("the Redact click handler lacks %q:\n%s", want, click)
		}
	}
	// the guard stands before Cancel, and the flag is set before either upload
	if g, c := strings.Index(click, "if (yarsRx.saving) return;"), strings.Index(click, "[data-redact-cancel]"); g < 0 || c < g {
		t.Errorf("Cancel is read before the saving guard:\n%s", click)
	}
	if s, u := strings.Index(click, "r.saving = true;"), strings.Index(click, "yarsUpload("); s < 0 || u < s {
		t.Errorf("an upload starts before the dialog is marked saving:\n%s", click)
	}
	// Esc: refused while saving, and a dialog closed all the same opens again
	// in place of ending the image
	for _, want := range []string{
		"document.addEventListener('cancel', function (evt) {\n  if (yarsRx && evt.target === yarsRx.dlg && yarsRx.saving) evt.preventDefault();\n}, true);",
		"if (yarsRx.saving) { yarsRx.dlg.showModal(); return; }",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	cl := js[strings.Index(js, "var yarsRx = null;"):]
	cl = cl[strings.Index(cl, "document.addEventListener('close', function (evt) {"):]
	cl = cl[:strings.Index(cl, "}, true);")]
	if s, c := strings.Index(cl, "yarsRx.saving"), strings.Index(cl, "yarsRedactClose()"); s < 0 || c < s {
		t.Errorf("the close handler ends the image before it looks for a running save:\n%s", cl)
	}
}

// A box drawn on an image while its Save runs would show in the dialog and
// not be in the file that was sent, and the dialog would close as if it were
// covered. So no box starts then, and one still being drawn (Ctrl+S with the
// button held) is dropped.
func TestRedactNoBoxWhileSaving(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	down := js[strings.Index(js, "function yarsRedactPoint(evt)"):]
	down = jsFunc(t, down, "document.addEventListener('pointerdown', function (evt) {", "\n});")
	if g, d := strings.Index(down, "yarsRx.saving"), strings.Index(down, "yarsRx.drag ="); g < 0 || d < g {
		t.Errorf("a box can be started while a save runs:\n%s", down)
	}
	up := jsFunc(t, js, "document.addEventListener('pointerup', function () {\n  if (!yarsRx || !yarsRx.drag) return;", "\n});")
	if !strings.Contains(up, "if (!yarsRx.saving && d.w > 2 && d.h > 2) yarsRx.boxes.push(d);") {
		t.Errorf("a box can be finished while a save runs:\n%s", up)
	}
}

// The script's parts for several files, a paste and a drop. Only its text is
// checked: the queue, the paste and the drop run in a browser.
func TestSeveralFilesScript(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	// no path takes the first file alone
	if strings.Contains(js, "files[0]") {
		t.Error("app.js still takes files[0]")
	}
	add := jsFunc(t, js, "function yarsFilesAdd(host, files)", "\n}\n")
	for _, want := range []string{"YARS_FILES_AT_ONCE", "yarsFileQ.push(", "yarsFilesNext()", " left out"} {
		if !strings.Contains(add, want) {
			t.Errorf("yarsFilesAdd lacks %q:\n%s", want, add)
		}
	}
	next := jsFunc(t, js, "function yarsFilesNext()", "\n}\n")
	for _, want := range []string{
		"if (yarsFileBusy || yarsRx) return;", // one at a time: each upload is a commit and redraws the strip
		"host.querySelector('.attstrip')",     // the strip as it is now, never the node of the upload before
		// the size check of one file, per file: 10 MB for a picture, the
		// server's limit for any other
		"var max = image ? YARS_PICTURE_MAX : Number(strip.getAttribute('data-max'));",
		"if (f.size > max) { yarsToast(f.name + ': larger than ' + Math.floor(max / 1048576) + ' MB', true); done(); return; }",
		"/^image\\/(png|jpeg|gif|webp|bmp)$/", // the type test of one file, per file
		"yarsRedactOpen({",                    // every image and every text through Redact
	} {
		if !strings.Contains(next, want) {
			t.Errorf("yarsFilesNext lacks %q:\n%s", want, next)
		}
	}
	// an image reaches the server only from the Redact dialog: the queue's
	// own upload is of a file that is no image, nor a text Redact takes
	if i := strings.Index(next, "yarsRedactOpen({"); i < 0 || strings.Contains(next[:i], "yarsUpload(") || strings.Count(next, "yarsUpload(") != 1 {
		t.Errorf("yarsFilesNext uploads before Redact, or in more than one place:\n%s", next)
	}
	// the three ways in all go through the queue
	for _, want := range []string{
		"document.addEventListener('paste', yarsFilesPaste);",
		"document.addEventListener('drop', yarsFilesDrop);",
		"document.addEventListener('dragover', yarsFilesOver);",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
	paste := jsFunc(t, js, "function yarsFilesPaste(evt)", "\n}\n")
	for _, want := range []string{"textarea[name=body]", "cd.getData('text/plain')", "evt.preventDefault()", "yarsFilesAdd("} {
		if !strings.Contains(paste, want) {
			t.Errorf("yarsFilesPaste lacks %q:\n%s", want, paste)
		}
	}
	// the text check comes before the paste is taken over
	if strings.Index(paste, "cd.getData('text/plain')") > strings.Index(paste, "evt.preventDefault()") {
		t.Errorf("yarsFilesPaste takes the paste before it looks for text:\n%s", paste)
	}
	drop := jsFunc(t, js, "function yarsFilesDrop(evt)", "\n}\n")
	for _, want := range []string{"yarsDropHost(evt)", "evt.preventDefault()", "isDirectory", "yarsFilesAdd("} {
		if !strings.Contains(drop, want) {
			t.Errorf("yarsFilesDrop lacks %q:\n%s", want, drop)
		}
	}
	change := js[strings.Index(js, "// Add file: every picked file"):]
	change = change[:strings.Index(change, "\n});")]
	// the files are copied before the input is cleared (clearing empties the live list)
	if c, v := strings.Index(change, "Array.prototype.slice.call(inp.files"), strings.Index(change, "inp.value = ''"); c < 0 || v < c || !strings.Contains(change, "yarsFilesAdd(") {
		t.Errorf("the change handler:\n%s", change)
	}
	// the links of a queue go one after the other where the caret was: a
	// Redact dialog that closes gives the text box its focus back with the
	// caret at the start, so the insert keeps the end of the link it put in
	// last while the text is as it left it, and a click or a key forgets it
	ins := jsFunc(t, js, "function yarsInsert(form, text, late)", "\n}\n")
	for _, want := range []string{"ta.yarsAfter && ta.yarsAfter.v === v", "ta.yarsAfter = {v: ta.value, at: "} {
		if !strings.Contains(ins, want) {
			t.Errorf("yarsInsert lacks %q:\n%s", want, ins)
		}
	}
	if !strings.Contains(js, "['pointerdown', 'keydown'].forEach(") || !strings.Contains(js, "evt.target.yarsAfter = null;") {
		t.Error("a click or a key in the text box does not forget the caret kept by the insert")
	}
	cl := jsFunc(t, js, "function yarsRedactClose()", "\n}\n")
	if c, k := strings.Index(cl, "yarsRx.dlg.close()"), strings.Index(cl, "ta.yarsAfter.at"); c < 0 || k < c {
		t.Errorf("yarsRedactClose does not put the caret back after the close:\n%s", cl)
	}
	// the dialog's slot for the images still waiting
	page := e.do(t, "alice", "GET", fshort, nil, nil).Body.String()
	if !strings.Contains(page, `<span class="mono rcount" data-redact-left></span>`) {
		t.Errorf("the Redact dialog has no slot for the count:\n%s", between(page, `<dialog class="redact"`, `</dialog>`))
	}
}
