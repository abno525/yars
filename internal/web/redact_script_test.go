package web

import (
	"regexp"
	"strings"
	"testing"
)

// appJS is the pages' script. Only its text is checked: it runs in a browser.
func (e *env) appJS(t *testing.T) string {
	t.Helper()
	return e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
}

// inOrder reports the first of wants that s does not have after the one
// before it.
func inOrder(t *testing.T, what, s string, wants ...string) {
	t.Helper()
	at := 0
	for _, w := range wants {
		i := strings.Index(s[at:], w)
		if i < 0 {
			t.Errorf("%s lacks %q, or has it too early:\n%s", what, w, s)
			return
		}
		at += i + len(w)
	}
}

// The Redact dialog has a place for a picture and one for a text, and shows
// one of them. The text's box has one size, whatever is in it, and scrolls.
func TestRedactDialogHasTextStage(t *testing.T) {
	e := setup(t)
	page := e.do(t, "alice", "GET", fshort, nil, nil).Body.String()
	dlg := between(page, `<dialog class="redact"`, `</dialog>`)
	wantAll(t, "the dialog", dlg, `<div class="rstage"><canvas data-redact-canvas></canvas><pre data-redact-text hidden></pre></div>`,
		`<span class="mono rcount" data-redact-count>0</span>`,
		`<span class="pstate error" role="alert" data-redact-error></span>`) // the toast, which is read out too, is out of reach under the dialog
	rule := jsFunc(t, e.do(t, "alice", "GET", "/static/style.css", nil, nil).Body.String(), ".rstage pre {", "}")
	wantAll(t, ".rstage pre", rule, "width: 100%;", "height: 64vh;", "margin: 0;", "overflow-y: auto;", "scrollbar-gutter: stable;",
		"white-space: pre-wrap;", "overflow-wrap: anywhere;") // a HAR has lines of megabytes
	if strings.Contains(rule, "display:") {
		t.Errorf("the rule shows a hidden box: %s", rule)
	}
}

// A text opens Redact before it goes up, as a picture does. What is selected
// is masked everywhere in the file, also past the part the dialog shows.
func TestTextRedactScript(t *testing.T) {
	e := setup(t)
	js := e.appJS(t)
	wantAll(t, "app.js", js, "var YARS_TEXT_MAX = 50 * 1024 * 1024;", "var YARS_TEXT_SHOWN = 1024 * 1024;", "var YARS_REDACTED = '[REDACTED]';")

	// the queue: the dialog for a text of at most 50 MB, a toast above it
	next := jsFunc(t, js, "function yarsFilesNext()", "\n}\n")
	inOrder(t, "yarsFilesNext", next, "if (image) { redact(false); return; }", "yarsIsText(f).then(function (text) {",
		"if (text && f.size <= YARS_TEXT_MAX) { redact(true); return; }",
		"if (text) yarsToast(f.name + ': over 50 MB, sent without Redact', true);",
		"yarsUpload(host, url, f, f.name, true).then(done);",
		// not known to be no text: it is not sent
		"yarsToast(f.name + ': cannot be read', true); done();")

	// a text is told as the server tells it (http.DetectContentType)
	wantAll(t, "yarsIsText", jsFunc(t, js, "function yarsIsText(blob)", "\n}\n"), "blob.slice(0, 512).arrayBuffer()",
		"if (yarsBOM(b)) return true;", "=== '%PDF-') return false;",
		"return !b.some(function (c) { return c < 9 || c === 11 || c > 13 && c < 27 || c > 27 && c < 32; });")
	wantAll(t, "yarsBOM", jsFunc(t, js, "function yarsBOM(b)", "\n}\n"),
		"if (b[0] === 0xEF && b[1] === 0xBB && b[2] === 0xBF) return 'utf-8';",
		"if (b[0] === 0xFF && b[1] === 0xFE) return 'utf-16le';",
		"if (b[0] === 0xFE && b[1] === 0xFF) return 'utf-16be';")
	inOrder(t, "yarsTextOf", jsFunc(t, js, "function yarsTextOf(blob)", "\n}\n"),
		"if (by) text = new TextDecoder(by).decode(a);",
		"new TextDecoder('utf-8', {fatal: true}).decode(a)", "new TextDecoder('windows-1252').decode(a)",
		"while (text.indexOf(String.fromCharCode(c)) >= 0) c++;", // the mask's character is not in the file
		"text.split(YARS_REDACTED).join(mark)",
		"bom: by ? String.fromCharCode(0xFEFF) : ''") // the copy is UTF-8 and keeps the mark: "BM" without one is a picture

	// the masks: from the original each time, in the whole text
	masked := jsFunc(t, js, "function yarsMasked(r)", "\n}\n")
	wantAll(t, "yarsMasked", masked, "return r.boxes.reduce(function (t, m) { return t.split(m).join(r.mark); }, r.text);")
	draw := jsFunc(t, js, "function yarsRedactDraw()", "\n}\n")
	inOrder(t, "yarsRedactDraw", draw, "var at = r.pre.scrollTop;",
		"r.shown = yarsSpelled(r, yarsMasked(r).slice(0, YARS_TEXT_SHOWN)", // masked, then cut
		"r.pre.textContent = r.shown;", "r.pre.scrollTop = at;", "(n === 1 ? ' mask' : ' masks')")
	if n := strings.Count(js, "YARS_TEXT_SHOWN"); n != 2 {
		t.Errorf("the part that is shown is used in %d places, want where it is set and where it is drawn", n)
	}

	// the mask is read from the text that is shown, by the selection's places
	mark := jsFunc(t, js, "function yarsRedactMark(evt)", "\n}\n")
	inOrder(t, "yarsRedactMark", mark, "!g.intersectsNode(node)", "g.startContainer === node ? g.startOffset : 0",
		"g.endContainer === node ? g.endOffset : node.length",
		"yarsTextPlace(node, x, y)", // released outside the box
		"s.removeAllRanges();",
		"if (r.shown.slice(from, to).trim().length < 3) return;",
		"r.shown.lastIndexOf(YARS_REDACTED, from)", "r.shown.lastIndexOf(YARS_REDACTED, to - 1)",
		"r.shown.slice(from, to).split(YARS_REDACTED).join(r.mark).trim()",
		"r.boxes.push(m);", "yarsRedactDraw();")
	for _, bad := range []string{"s.toString()", "g.toString()", "String(s)", "String(g)"} {
		if strings.Contains(mark, bad) {
			t.Errorf("the mask is the selection's own text (%s):\n%s", bad, mark)
		}
	}

	dlg := jsFunc(t, js, "var yarsRx = null;", "\n// Destinations: ")
	wantAll(t, "the dialog's script", dlg, "yarsRx.marking = evt.target === yarsRx.pre && evt.button === 0;",
		"if (!yarsRx || !yarsRx.marking) return;", "cv.hidden = !r.cv;", "pre.hidden = !r.pre;")
	if strings.Contains(dlg, "innerHTML") {
		t.Error("the dialog writes HTML")
	}

	// the dialog has the file itself beside what it decoded of it
	wantAll(t, "yarsFilesNext", next, "yarsRedactOpen({file: f, text: text, ")
	wantAll(t, "yarsRedactOpen", jsFunc(t, js, "function yarsRedactOpen(o)", "\n}\n"),
		"if (o.text) return yarsTextOf(blob).then(function (r) { r.pre = pre; show(r); });")
	if strings.Contains(dlg, ".file =") {
		t.Error("the dialog puts something in the place of the file")
	}

	// Save: a new file without masks as it is, a stored text without masks not
	// at all, else the whole text as UTF-8
	save := jsFunc(t, js, "var save = evt.target.closest('[data-redact-save]');", "\n});")
	inOrder(t, "Save", save, "if (r.pre && !r.o.upload && r.boxes.length === 0) { yarsRedactClose(); return; }", "r.saving = true;",
		"if (r.o.upload && r.boxes.length === 0) { yarsUpload(r.o.host, r.o.url, r.o.file, r.o.name, true, say, save).then(done); return; }",
		"if (r.pre) yarsMaskedCopy(r).then(send, function () { send(null); });",
		"else r.cv.toBlob(send, r.o.type || 'image/png', 0.92);")
	// the copy is looked at as the file was: what the masks moved into its first
	// 512 bytes can make it no text for the server (TestMaskedCopyStaysText)
	inOrder(t, "yarsMaskedCopy", jsFunc(t, js, "function yarsMaskedCopy(r)", "\n}\n"),
		"var copy = new Blob([r.bom + yarsSpelled(r, yarsMasked(r))], {type: 'text/plain'});",
		"return yarsIsText(copy).then(function (text) {",
		"return text ? copy : new Blob([String.fromCharCode(0xFEFF), copy], {type: 'text/plain'});")
}

// A stored file comes with its version in one answer, and Save names it: the
// server refuses the copy when the file has changed since (TestRedactStale409).
func TestRedactSendsVersion(t *testing.T) {
	e := setup(t)
	js := e.appJS(t)
	get := jsFunc(t, js, "function yarsRedactGet(o)", "\n}\n")
	inOrder(t, "yarsRedactGet", get, "fetch(o.src, {credentials: 'same-origin', cache: 'no-store', headers: {'HX-Request': 'true'}})",
		"if (r.status === 401) { yarsFileQ = []; yarsExpired(true); return null; }", // as yarsUpload
		"if (!r.ok) return r.text()",
		"var base = r.headers.get('X-Yars-Version');",
		"if (!base) {", // evidence has taken the name: nothing to redact
		"o.url += '?base=' + encodeURIComponent(base);",
		"o.text = !/^image\\//.test(r.headers.get('Content-Type') || '');", // by the bytes, not by the name
		"return r.blob();")
	open := jsFunc(t, js, "function yarsRedactOpen(o)", "\n}\n")
	wantAll(t, "yarsRedactOpen", open, "(o.file ? Promise.resolve(o.file) : yarsRedactGet(o)).then(function (blob) {", "URL.createObjectURL(blob)")
	// a picture is not asked for a second time, or it could be another version
	if strings.Contains(js, "img.src = objURL ||") || strings.Count(js, "o.src") != 1 {
		t.Error("the dialog shows a file by another request than the one that names its version")
	}
	// the copy goes to the address as it is then, with the version
	wantAll(t, "Save", jsFunc(t, js, "var send = function (blob) {", "\n  };"), "yarsUpload(r.o.host, r.o.url, blob, r.o.name, r.o.upload, say, save).then(done);")

	// without an answer the script asks the panel: the address of a redaction
	// has no GET, with a version or without
	why := jsFunc(t, js, "function yarsWhy(url)", "\n}\n")
	end := regexp.MustCompile(strings.ReplaceAll(between(why, "url.replace(/", "/, '')")[len("url.replace(/"):], `\/`, `/`))
	for _, u := range []string{redactAt("req.txt", "0123456789abcdef"), fpath + "/attachments/redact/redact", fpath + "/attachments"} {
		if got := end.ReplaceAllString(u, ""); got != fpath+"/attachments" {
			t.Errorf("%s: the script asks %s", u, got)
		}
	}
}

// A toast is drawn under the open dialog, so the dialog says itself why a Save
// was refused.
func TestRedactDialogSaysWhy(t *testing.T) {
	e := setup(t)
	js := e.appJS(t)
	up := jsFunc(t, js, "function yarsUpload(host, url, blob, name, insert, say, save)", "\n}\n")
	wantAll(t, "yarsUpload", up, "var why = t.trim() || 'Error ' + r.status;", "if (!r.ok && say) say(why);", "if (say) say('Connection lost');")
	// the slot cuts a long reason: its title has it all
	wantAll(t, "yarsRedactSay", jsFunc(t, js, "function yarsRedactSay(dlg, why)", "\n}\n"),
		"var at = dlg.querySelector('[data-redact-error]');", "at.textContent = at.title = why;")
	wantAll(t, "yarsRedactOpen", jsFunc(t, js, "function yarsRedactOpen(o)", "\n}\n"), "yarsRedactSay(dlg, '');")
	save := jsFunc(t, js, "var save = evt.target.closest('[data-redact-save]');", "\n});")
	inOrder(t, "Save", save, "var say = function (why) { yarsRedactSay(r.dlg, why); };",
		"say('');", // the refusal of the Save before
		"if (!blob) { say('Not saved'); done(false); return; }")
	if u, s := strings.Count(save, "yarsUpload("), strings.Count(save, ", say, save).then(done)"); u != 2 || s != u {
		t.Errorf("%d of %d uploads of the dialog say why they are refused:\n%s", s, u, save)
	}
}

// Add file's percent is under the open dialog too, and a text of up to 50 MB
// goes up from there: without a number the dialog stands still for minutes. Save
// shows it in the place of its word, as a button that runs does elsewhere, and
// has its word again when the request ends.
func TestRedactSaveShowsThePercent(t *testing.T) {
	e := setup(t)
	js := e.appJS(t)
	inOrder(t, "yarsPercent", jsFunc(t, js, "function yarsPercent(host, size, save)", "\n}\n"),
		"var now = part === null ? '' : Math.floor(part * 100) + ' %';",
		"if (!save) return;", "save.textContent = now || 'Save';", "save.classList.toggle('checking', !!now);")
	page := e.do(t, "alice", "GET", fshort, nil, nil).Body.String()
	wantAll(t, "the dialog", between(page, `<dialog class="redact"`, `</dialog>`),
		`<button type="button" class="btn primary sm w112" data-redact-save>Save</button>`)
}

// The next file's dialog opens within milliseconds, with its buttons in the
// same place: the second click of a double click would drop that file, or send
// it without a look at it. Undo takes every click.
func TestRedactClickIsOneFiles(t *testing.T) {
	e := setup(t)
	js := e.appJS(t)
	inOrder(t, "the dialog's clicks", jsFunc(t, js, "if (evt.target.closest('[data-redact-undo]'))", "\n});"),
		"yarsRedactDraw(); return; }", "if (evt.detail > 1) return;",
		"if (evt.target.closest('[data-redact-cancel]'))", "evt.target.closest('[data-redact-save]');")
}

// A press masks what it selects itself. What was selected before (Ctrl+A, the
// browser's find) goes with the press, or a plain click on it would mask it all;
// with Shift a selection of the text goes on to the click.
func TestRedactClickMasksNothing(t *testing.T) {
	e := setup(t)
	js := e.appJS(t)
	press := jsFunc(t, js, "document.addEventListener('pointerdown', function (evt) {\n  if (!yarsRx) return;", "\n});")
	inOrder(t, "a press in the dialog", press, "yarsRx.marking = evt.target === yarsRx.pre && evt.button === 0;",
		"if (!yarsRx.marking) return;", "var s = window.getSelection();",
		"if (!evt.shiftKey || s.anchorNode !== yarsRx.pre.firstChild) s.removeAllRanges();")
}

// The dialog is one file's from the moment its file is read, not from the
// moment it shows: a click on Redact meanwhile would take it from a file of
// the queue, which then never ends. A file that cannot be shown gives the
// place back and the queue goes on.
func TestRedactOneFileAtATime(t *testing.T) {
	e := setup(t)
	js := e.appJS(t)
	open := jsFunc(t, js, "function yarsRedactOpen(o)", "\n}\n")
	inOrder(t, "yarsRedactOpen", open, "var end = function () { yarsRx = null; if (o.done) o.done(); else yarsFilesNext(); };",
		"yarsRx = {};", "yarsRedactGet(o)", "fail('not an image')", ".catch(function () { fail('cannot be read'); });")
	inOrder(t, "a click on Redact", jsFunc(t, js, "var b = evt.target.closest && evt.target.closest('[data-insert], [data-redact]');", "\n});"),
		"yarsInsert(", "if (yarsRx) return;", "yarsRedactOpen({")
	next := jsFunc(t, js, "function yarsFilesNext()", "\n}\n")
	inOrder(t, "yarsFilesNext", next, "if (yarsFileBusy || yarsRx) return;", "yarsRx = {};", "yarsIsText(f)", "yarsRx = null;", "redact(true)", "yarsRx = null;")
	// Stop while the file is looked at: it is not sent after all
	wantAll(t, "yarsFilesStop", jsFunc(t, js, "function yarsFilesStop()", "\n}\n"), "yarsFilesRun++;")
	inOrder(t, "yarsFilesNext", next, "var run = yarsFilesRun;", "if (run !== yarsFilesRun) { done(); return; }", "yarsUpload(")
}
