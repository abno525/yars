package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
)

// A large upload says how much of it is sent, in the place of Add file's
// words. fetch cannot tell that, so the file goes by XMLHttpRequest, as the
// same request, and yarsUpload reads the same answer. Only the script's text
// is checked: it runs in a browser.
func TestUploadScriptProgress(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", js, "var YARS_PICTURE_MAX = 10 * 1024 * 1024;")
	post := jsFunc(t, js, "function yarsPost(url, fd, progress)", "\n}\n")
	wantAll(t, "yarsPost", post,
		"new XMLHttpRequest()", "x.open('POST', url);",
		"x.setRequestHeader('HX-Request', 'true');", // or an expired session answers with the login page
		"if (progress) x.upload.onprogress = function (evt) {", "evt.lengthComputable", "progress(evt.loaded / evt.total)",
		// the four things yarsUpload reads of an answer
		"ok: x.status >= 200 && x.status < 300", "status: x.status",
		"text: function () { return Promise.resolve(x.responseText); }",
		"headers: {get: function (n) { return x.getResponseHeader(n); }}",
		"x.onerror = function () { end(); ", "x.send(fd);")
	// the words are back before the answer is read: a refused file leaves the
	// strip that is there
	wantAll(t, "the end of a request", jsFunc(t, post, "var end = function () {", "\n    };\n"), "if (progress) progress(null);")
	if end, res := strings.Index(post, "x.onload = function () {\n      end();"), strings.Index(post, "resolve({"); end < 0 || res < end {
		t.Errorf("yarsPost does not end the progress before it answers:\n%s", post)
	}
	up := jsFunc(t, js, "function yarsUpload(", "\n}\n")
	wantAll(t, "yarsUpload", up, "return yarsPost(url, fd, yarsPercent(host, blob.size, save)).then(function (r) {", "yarsToast('Connection lost', true)")
	if strings.Contains(up, "fetch(") {
		t.Errorf("yarsUpload sends with fetch:\n%s", up)
	}
	wantAll(t, "yarsPercent", jsFunc(t, js, "function yarsPercent(host, size, save)", "\n}\n"),
		"if (size <= YARS_PICTURE_MAX) return null;", // a small file is gone before a number is read
		"var now = part === null ? '' : Math.floor(part * 100) + ' %';",
		"host.querySelector('.addtext')", "if (at) at.textContent = now || 'Add file';")
}

// The gates answer without reading the file (a stranger's is not taken), and
// the connection then closes under a browser that still sends: it reports no
// status. So after a lost connection the script asks the same gates with a GET
// of the Attachments panel, whose refusal is the upload's: yarsUpload then says
// "Session expired" and drops the files that wait.
func TestUploadScriptAsksForTheReason(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "yarsWhy", jsFunc(t, js, "function yarsWhy(url)", "\n}\n"),
		// a redaction's address has no GET: the panel's is the part before it
		`return fetch(url.replace(/\/[^\/]+\/redact(\?.*)?$/, ''), {credentials: 'same-origin', headers: {'HX-Request': 'true'}}).then(function (r) {`,
		// a refusal of the gates only: not a proxy's 502 while the server is down
		"if (r.status >= 400 && r.status < 500) return r;", "throw new Error('no answer');")
	wantAll(t, "yarsPost", jsFunc(t, js, "function yarsPost(url, fd, progress)", "\n}\n"),
		"x.onerror = function () { end(); yarsWhy(url).then(resolve, reject); };")
}

// What the script asks then: the panel answers as the upload would, for every
// gate before the handler.
func TestUploadGatesAnswerThePanelToo(t *testing.T) {
	e := setup(t)
	e.addUser(t, config.User{Username: "pen2", Role: "pentester"}) // on no team
	if _, err := e.srv.Store.DB().Exec("UPDATE users SET must_change = 1 WHERE username = 'carol'"); err != nil {
		t.Fatal(err)
	}
	e.srv.Auth.Logout(e.toks["alice"])
	body, ct := uploadForm(t, "", "cap.pcap", fileWith(pcapHead, 5000))
	for _, c := range []struct {
		user  string
		code  int
		words string
	}{
		{"alice", http.StatusUnauthorized, "Session expired"},
		{"carol", http.StatusForbidden, "Set a new password first"},
		{"pen2", http.StatusNotFound, "not found"},
	} {
		up := httptest.NewRecorder()
		e.h.ServeHTTP(up, e.uploadReq(c.user, ct, bytes.NewReader(body)))
		why := e.do(t, c.user, "GET", fpath+"/attachments", nil, map[string]string{"HX-Request": "true"})
		for what, rec := range map[string]*httptest.ResponseRecorder{"the upload": up, "the panel": why} {
			if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.words) {
				t.Errorf("%s, %s: %d %.200s", c.user, what, rec.Code, rec.Body.String())
			}
		}
		if up.Body.String() != why.Body.String() {
			t.Errorf("%s: the upload is answered %q, the panel %q", c.user, up.Body.String(), why.Body.String())
		}
	}
	e.nothingStored(t)
}

// Two answers can replace one strip: a redaction saved while a large file
// goes up, or a file that is stored while Redact is open. So each keeps the
// strip's host, taken when it starts, and looks the strip up in it: an answer
// for a node that left the page would be lost, with the file's tile and link.
func TestUploadScriptFindsTheStripOfNow(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", js, "function yarsHost(strip) { return strip.closest('form') || strip.parentNode; }",
		"yarsFilesAdd(yarsHost(strip), files);",
		"name: name, type: type, host: yarsHost(b.closest('.attstrip')),") // Redact on a stored picture
	up := jsFunc(t, js, "function yarsUpload(host, url, blob, name, insert, say, save)", "\n}\n")
	wantAll(t, "yarsUpload", up, "strip = host.querySelector('.attstrip');", "if (fresh && strip) {", "strip.replaceWith(fresh);", "yarsInsert(host, md")
	if a, l := strings.Index(up, ".then(function (r) {"), strings.Index(up, "host.querySelector('.attstrip')"); a < 0 || l < a {
		t.Errorf("the strip is looked up before the answer is there:\n%s", up)
	}
	wantAll(t, "yarsFilesNext", jsFunc(t, js, "function yarsFilesNext()", "\n}\n"), "host: host, url: url, upload: true", "yarsUpload(host, url, f, f.name, true)")
	// no one hands a strip on
	for _, old := range []string{"yarsUpload(strip", "o.strip", "strip: strip", "strip: b."} {
		if strings.Contains(js, old) {
			t.Errorf("app.js keeps a strip: %s", old)
		}
	}
	if n := strings.Count(js, "yarsUpload(o.host, o.url,") + strings.Count(js, "yarsUpload(r.o.host, r.o.url,"); n != 3 {
		t.Errorf("%d uploads of Redact go by the host, want 3", n)
	}
}

// A large file ends minutes after it was added, while the person does something
// else. Its link goes after a selection, never over it, and the selection
// stays; the focus moves to the text box only when nothing else has it. Who
// clicked or typed in the box since the file was added writes there: the link
// goes below the caret's line, and the caret stays. The Insert button is the
// person's own act: it replaces the selection, as a paste.
func TestUploadScriptLinkDisturbsNobody(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	ins := jsFunc(t, js, "function yarsInsert(form, text, late)", "\n}\n")
	wantAll(t, "yarsInsert", ins,
		"var typing = late && ta.yarsTyping;",
		"var s = late ? to : from, e = to;",
		"if (typing) s = e = v.indexOf('\\n', to) + 1 || v.length;",
		"|| typing && s === to ? '\\n' : '';",
		"ta.value = v.slice(0, s) + pre + text + '\\n' + v.slice(e);",
		"var keep = late && (typing || from < to) && s >= to;",
		"ta.setSelectionRange(keep ? from : end, keep ? to : end);",
		"var at = document.activeElement;\n",
		// the box is as high as its text: its caret can be far from the files
		"  if (!late || !at || at === document.body) ta.focus({preventScroll: true});")
	if strings.Count(ins, ".focus(") != 1 {
		t.Errorf("yarsInsert takes the focus in another way too:\n%s", ins)
	}
	wantAll(t, "yarsUpload", jsFunc(t, js, "function yarsUpload(", "\n}\n"), "if (insert && md) yarsInsert(host, md, true);")
	wantAll(t, "app.js", js, "yarsInsert(b.closest('form'), b.getAttribute('data-insert')); return;",
		"    evt.target.yarsAfter = null;\n    evt.target.yarsTyping = true;\n")
	wantAll(t, "yarsFilesAdd", jsFunc(t, js, "function yarsFilesAdd(", "\n}\n"), "if (ta) ta.yarsTyping = false;")
}

// An editor saved or cancelled while a file goes up takes its waiting files
// with it. The page says how many, as for files over ten, and the files of
// another editor go on.
func TestUploadScriptSaysWhatIsLeftOut(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "yarsFilesGone", jsFunc(t, js, "function yarsFilesGone()", "\n}\n"),
		"var stay = yarsFileQ.filter(function (q) { return q.host.isConnected && q.host.querySelector('.attstrip'); });",
		"var n = yarsFileQ.length - stay.length;", "yarsFileQ = stay;",
		"if (n) yarsToast(n + (n === 1 ? ' file' : ' files') + ' left out', true);")
	// at once, and before the next file whatever took the editor away
	wantAll(t, "app.js", js, "document.addEventListener('htmx:afterSwap', yarsFilesGone);")
	next := jsFunc(t, js, "function yarsFilesNext()", "\n}\n")
	if g, s := strings.Index(next, "yarsFilesGone();"), strings.Index(next, "yarsFileQ.shift()"); g < 0 || s < g {
		t.Errorf("yarsFilesNext takes a file before it looks for the editors that are gone:\n%s", next)
	}
	if strings.Contains(next, "yarsFileQ = [];") {
		t.Errorf("yarsFilesNext drops the files of every editor:\n%s", next)
	}
}

// While a file goes up, or waits for its turn, leaving the page asks. A plain
// form asks in the page's own dialog before it is marked as sent, as with
// unsaved text: after Cancel its button works.
func TestUploadScriptWarnsOnLeave(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "yarsFilesOut", jsFunc(t, js, "function yarsFilesOut()", "\n"), "return yarsFileBusy || yarsFileQ.length > 0;")
	leave := jsFunc(t, js, "window.addEventListener('beforeunload', function (evt) {", "\n});")
	// the page's own dialog asked already: first, whatever else is true
	wantAll(t, "beforeunload", leave, "{\n  if (yarsLeaving || !(yarsDirty(document) || yarsFilesOut())) return;\n  evt.preventDefault();")
	send := jsFunc(t, js, "document.addEventListener('submit', function (evt) {\n  var f = evt.target, by = evt.submitter;", "\n});")
	ask := jsFunc(t, send, "if (!yarsLeaving && !yarsSentFile(f, by) && yarsFilesOut()) {", "\n  }\n")
	wantAll(t, "a plain form", ask, "evt.preventDefault();", "yarsConfirm('Stop the upload?', 'Stop', function () {",
		"if (!f.isConnected) return;", "yarsLeaving = true;", "f.requestSubmit(by);", "}, true, function () { yarsChoiceBack(f); });", "return;")
	if a, m := strings.Index(send, ask), strings.Index(send, "f.setAttribute('data-sent', '');"); m < a {
		t.Errorf("the form is marked as sent before the page asks:\n%s", send)
	}
}

// Stop stops: a plain form that goes, after whichever question or a key, first
// ends the upload under way and forgets the files that wait. The page lives on
// until the form's answer, and a file stored in that time would come after it
// (and drop the sign-offs of a Submit). A stopped upload is no lost connection.
func TestUploadScriptStops(t *testing.T) {
	e := setup(t)
	js := e.do(t, "alice", "GET", "/static/app.js", nil, nil).Body.String()
	wantAll(t, "app.js", js, "var yarsPosts = [];", "var yarsStopped = new Error('stopped');")
	stop := jsFunc(t, js, "function yarsFilesStop()", "\n}\n")
	// the queue first: the end of one upload starts the next file
	if q, a := strings.Index(stop, "yarsFileQ = [];"), strings.Index(stop, "yarsPosts.slice().forEach(function (x) { x.abort(); });"); q < 0 || a < q {
		t.Errorf("yarsFilesStop:\n%s", stop)
	}
	post := jsFunc(t, js, "function yarsPost(url, fd, progress)", "\n}\n")
	wantAll(t, "yarsPost", post, "yarsPosts = yarsPosts.filter(function (o) { return o !== x; });",
		"x.onabort = function () { end(); reject(yarsStopped); };", "yarsPosts.push(x);\n    x.send(fd);")
	wantAll(t, "yarsUpload", jsFunc(t, js, "function yarsUpload(", "\n}\n"),
		".catch(function (err) {\n    if (err === yarsStopped) return false;\n    yarsToast('Connection lost', true);\n")
	send := jsFunc(t, js, "document.addEventListener('submit', function (evt) {\n  var f = evt.target, by = evt.submitter;", "\n});")
	ask, s, m := strings.Index(send, "yarsConfirm('Stop the upload?'"), strings.Index(send, "\n  if (!yarsSentFile(f, by)) yarsFilesStop();"), strings.Index(send, "\n  f.setAttribute('data-sent', '');")
	if ask < 0 || s < ask || m < s {
		t.Errorf("the form goes without a stop, or the stop comes before the question:\n%s", send)
	}
}
