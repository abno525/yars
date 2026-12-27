// Files of an editor: adding, sending and redacting them, and their links in
// the text. Loaded after app.js, whose toasts and dialogs it uses; app.js asks
// it whether a file is still on its way (yarsFilesOut) before a page is left.

// Attachments: Add file uploads into the finding's attachments/ (images and
// texts go through Redact first, so a redacted original never reaches the
// server); Insert puts the Markdown link at the cursor.
// A Redact dialog that closes gives the text box its focus back with the
// caret at the start, so the next file of a queue would land on top: the
// insert keeps the end of the link it put in last (yarsAfter) and goes on
// from there while the text is as it left it. A click or a key in the box
// forgets it: the caret is the writer's again.
// late: an upload ended, which can be minutes after the file was added. The
// link then goes after a selection, not over it, the selection stays, and the
// focus is taken from nothing that has it. After a click or a key in the box
// since the file was added (yarsTyping) someone writes there: the link goes
// below the line of the caret, and the caret stays where it is. It waits for the
// word an input method is writing there.
function yarsInsert(form, text, late) {
  var ta = form && form.querySelector('textarea[name=body]');
  if (!ta) return;
  if (late && ta === yarsComposing) {
    ta.addEventListener('compositionend', function () { setTimeout(function () { yarsInsert(form, text, late); }, 0); }, {once: true});
    return;
  }
  var from = ta.selectionStart || 0, to = ta.selectionEnd || 0, v = ta.value;
  var typing = late && ta.yarsTyping;
  var s = late ? to : from, e = to;
  if (typing) s = e = v.indexOf('\n', to) + 1 || v.length; // the next line, or the end
  if (ta.yarsAfter && ta.yarsAfter.v === v) s = e = ta.yarsAfter.at;
  var pre = s > 0 && v.charAt(s - 1) !== '\n' || typing && s === to ? '\n' : '';
  var at = document.activeElement;
  // the page stays at the file: the caret can be a long text away from it
  if (!late || !at || at === document.body) ta.focus({preventScroll: true});
  yarsPut(ta, s, e, pre + text + '\n');
  var end = s + pre.length + text.length + 1;
  var keep = late && (typing || from < to) && s >= to;
  ta.setSelectionRange(keep ? from : end, keep ? to : end);
  ta.yarsAfter = {v: ta.value, at: end};
  form.classList.add('dirty');
  if (window.htmx) htmx.trigger(ta, 'keyup');
}
['pointerdown', 'keydown'].forEach(function (n) {
  document.addEventListener(n, function (evt) {
    if (!evt.target.matches || !evt.target.matches('textarea[name=body]')) return;
    evt.target.yarsAfter = null;
    evt.target.yarsTyping = true;
  });
});
// The most a picture may have, and the size up to which a text goes into git.
var YARS_PICTURE_MAX = 10 * 1024 * 1024;
// yarsPost sends the form fd as fetch would, and says how much of it is gone:
// fetch cannot. It resolves to what yarsUpload reads of fetch's answer.
// progress (null: not asked for) gets the part that is sent, 0 to 1, and null
// once it ends, answered or not. yarsPosts are the requests under way; one that
// yarsFilesStop ends is rejected with yarsStopped. headers are the request's
// own, by name.
var yarsPosts = [];
var yarsStopped = new Error('stopped');
function yarsPost(url, fd, progress, headers) {
  return new Promise(function (resolve, reject) {
    var x = new XMLHttpRequest();
    var end = function () {
      yarsPosts = yarsPosts.filter(function (o) { return o !== x; });
      if (progress) progress(null);
    };
    x.open('POST', url);
    x.setRequestHeader('HX-Request', 'true');
    Object.keys(headers).forEach(function (k) { x.setRequestHeader(k, headers[k]); });
    if (progress) x.upload.onprogress = function (evt) { if (evt.lengthComputable) progress(evt.loaded / evt.total); };
    x.onload = function () {
      end();
      resolve({
        ok: x.status >= 200 && x.status < 300, status: x.status,
        text: function () { return Promise.resolve(x.responseText); },
        headers: {get: function (n) { return x.getResponseHeader(n); }}
      });
    };
    x.onerror = function () { end(); yarsWhy(url).then(resolve, reject); };
    x.onabort = function () { end(); reject(yarsStopped); };
    yarsPosts.push(x);
    x.send(fd);
  });
}
// yarsWhy asks why an upload to url got no answer. Without a session, or off the
// team, the server answers before it takes the file and closes the connection,
// and a browser that still sends tells no status. The Attachments panel's GET
// (the address without a redaction's end) passes the same checks: its refusal
// is the upload's. Any other answer, or none: the connection was lost.
function yarsWhy(url) {
  return fetch(url.replace(/\/[^\/]+\/redact(\?.*)?$/, ''), {credentials: 'same-origin', headers: {'HX-Request': 'true'}}).then(function (r) {
    if (r.status >= 400 && r.status < 500) return r;
    throw new Error('no answer');
  });
}
// yarsHost is what holds a strip: the editor's form. An answer replaces the
// strip, so what takes time (an upload, the Redact dialog) keeps the host and
// looks the strip up in it at its end.
function yarsHost(strip) { return strip.closest('form') || strip.parentNode; }
// yarsPercent shows the progress of a large file in the place of Add file's
// words. They are looked up each time: a redaction saved meanwhile replaces
// the strip. save is the Redact dialog's button, when the file goes up from
// there: the dialog covers the strip, so the button shows it too.
function yarsPercent(host, size, save) {
  if (size <= YARS_PICTURE_MAX) return null;
  return function (part) {
    var now = part === null ? '' : Math.floor(part * 100) + ' %';
    var at = host.querySelector('.addtext');
    if (at) at.textContent = now || 'Add file';
    if (!save) return;
    save.textContent = now || 'Save';
    save.classList.toggle('checking', !!now); // as a button that runs looks
  };
}
// say gets the words of a refusal too: the Redact dialog covers the toast.
// save: yarsPercent.
function yarsUpload(host, url, blob, name, insert, say, save) {
  var fd = new FormData();
  fd.append('file', blob, name);
  return yarsPost(url, fd, yarsPercent(host, blob.size, save), yarsOpened(host)).then(function (r) {
    return r.text().then(function (t) {
      var why = t.trim() || 'Error ' + r.status;
      if (!r.ok && say) say(why);
      // nothing more can be stored: the files still waiting are dropped
      if (r.status === 401) yarsFileQ = [];
      if (r.status === 401) { yarsExpired(true); return false; }
      if (!r.ok) { yarsToast(name + ': ' + why, true); return false; }
      // the server's own template output (all values escaped)
      var tmp = document.createElement('div');
      tmp.innerHTML = t;
      var fresh = tmp.querySelector('.attstrip'), strip = host.querySelector('.attstrip');
      if (fresh && strip) {
        strip.replaceWith(fresh);
        if (window.htmx) htmx.process(fresh);
        // a redacted copy has a new ?v=: images of it elsewhere on the page
        // (preview, other sections) follow, so the original is not shown
        fresh.querySelectorAll('.thumb img').forEach(function (n) {
          var src = n.getAttribute('src') || '', path = src.split('?')[0];
          document.querySelectorAll('img').forEach(function (i) {
            var s = i.getAttribute('src') || '';
            if (i !== n && s !== src && s.split('?')[0] === path) i.setAttribute('src', src);
          });
        });
      }
      // the Report tab has no stream: its answer brings the Attachments panel
      var panel = tmp.querySelector('#attachments'), old = document.getElementById('attachments');
      if (panel && old) {
        old.replaceWith(panel);
        if (window.htmx) htmx.process(panel);
      }
      var md = r.headers.get('X-Yars-Insert');
      if (insert && md) yarsInsert(host, md, true);
      // a redaction that left a retest's copy as it was (archived, locked)
      // says so; the server escapes it
      var left = r.headers.get('X-Yars-Unredacted');
      if (left) yarsToast(name + ': ' + decodeURIComponent(left), true);
      return true;
    });
  }).catch(function (err) {
    if (err === yarsStopped) return false;
    yarsToast('Connection lost', true);
    if (say) say('Connection lost');
    return false;
  });
}

// A file deleted in the Attachments panel leaves the strips of the open
// editors: its Insert there would link nothing.
function yarsFileDeleted(evt) {
  var name = evt.detail.xhr && evt.detail.xhr.getResponseHeader('X-Yars-Deleted');
  if (!name) return;
  document.querySelectorAll('.attstrip .att').forEach(function (a) {
    if (a.getAttribute('data-file-name') === name) a.remove();
  });
}
document.addEventListener('htmx:afterRequest', yarsFileDeleted);

// Several files at once (picked, pasted or dropped) wait in a queue and go
// one after the other, each as one file went before: the size and type
// checks, Redact for an image or a text, one request. Each upload is a
// commit and redraws the strip, so never two at a time; a refused file is a
// toast with its name and the next one goes. host is what holds the strip
// (the editor's form): the strip is looked up again for every file, since an
// upload replaces the node.
var YARS_FILES_AT_ONCE = 10;
var yarsFileQ = [];
var yarsFileBusy = false;
// yarsFilesOut: a file goes up or waits; leaving the page would lose it
function yarsFilesOut() { return yarsFileBusy || yarsFileQ.length > 0; }
// yarsFilesStop forgets the files that wait and ends the upload under way, in
// this order: the end of one upload sends the next file. yarsFilesRun tells a
// file that is looked at meanwhile that it is not to go.
var yarsFilesRun = 0;
function yarsFilesStop() {
  yarsFilesRun++;
  yarsFileQ = [];
  yarsPosts.slice().forEach(function (x) { x.abort(); });
}
function yarsFilesAdd(host, files) {
  var over = files.length - YARS_FILES_AT_ONCE, ta = host.querySelector('textarea[name=body]');
  if (ta) ta.yarsTyping = false; // from here on (yarsInsert)
  files.slice(0, YARS_FILES_AT_ONCE).forEach(function (f) { yarsFileQ.push({host: host, file: f}); });
  if (over > 0) yarsToast(over + (over === 1 ? ' file' : ' files') + ' left out · ' + YARS_FILES_AT_ONCE + ' at once', true);
  yarsFilesNext();
}
// yarsFilesGone leaves out the waiting files of an editor that is not there any
// more (saved or cancelled while another file went up) and says how many; those
// of another editor stay.
function yarsFilesGone() {
  var stay = yarsFileQ.filter(function (q) { return q.host.isConnected && q.host.querySelector('.attstrip'); });
  var n = yarsFileQ.length - stay.length;
  yarsFileQ = stay;
  if (n) yarsToast(n + (n === 1 ? ' file' : ' files') + ' left out', true);
}
document.addEventListener('htmx:afterSwap', yarsFilesGone);
function yarsFilesNext() {
  // one at a time, and never under a Redact dialog that is open for a stored
  // file: its close goes on with the queue
  if (yarsFileBusy || yarsRx) return;
  yarsFilesGone();
  var it = yarsFileQ.shift();
  if (!it) return;
  var host = it.host, f = it.file, strip = host.querySelector('.attstrip');
  var url = strip.getAttribute('data-upload');
  var done = function () { yarsFileBusy = false; yarsFilesNext(); };
  yarsFileBusy = true;
  var image = /^image\/(png|jpeg|gif|webp|bmp)$/.test(f.type);
  var max = image ? YARS_PICTURE_MAX : Number(strip.getAttribute('data-max'));
  if (f.size > max) { yarsToast(f.name + ': larger than ' + Math.floor(max / 1048576) + ' MB', true); done(); return; }
  // an image and a text are sent from the Redact dialog only; done runs when
  // it ends (saved, cancelled, closed, or not an image after all)
  var redact = function (text) {
    yarsRedactOpen({file: f, text: text, name: f.name, type: f.type, host: host, url: url, upload: true, done: done, left: yarsFileQ.length});
  };
  if (image) { redact(false); return; }
  var run = yarsFilesRun;
  yarsRx = {}; // the dialog is this file's while it is looked at
  // the report's strip takes pictures only, and the browser goes by the name:
  // one called scan or scan.txt has no picture's type. accept does not hold
  // for a paste or a drop
  if (strip.hasAttribute('data-pictures')) {
    yarsIsPicture(f).then(function (picture) {
      yarsRx = null;
      if (run !== yarsFilesRun) { done(); return; }
      if (picture) { redact(false); return; }
      yarsToast(f.name + ': report pictures are PNG, JPEG, GIF, WebP or BMP', true); done();
    }, function () { yarsRx = null; yarsToast(f.name + ': cannot be read', true); done(); });
    return;
  }
  yarsIsText(f).then(function (text) {
    yarsRx = null;
    if (run !== yarsFilesRun) { done(); return; }
    if (text && f.size <= YARS_TEXT_MAX) { redact(true); return; }
    if (text) yarsToast(f.name + ': over 50 MB, sent without Redact', true);
    yarsUpload(host, url, f, f.name, true).then(done);
  }, function () { yarsRx = null; yarsToast(f.name + ': cannot be read', true); done(); });
}
// Add file: every picked file. The list is copied before the input is
// cleared: clearing empties the live one.
document.addEventListener('change', function (evt) {
  var inp = evt.target;
  if (!inp.matches || !inp.matches('input[data-file]')) return;
  var strip = inp.closest('.attstrip');
  var files = Array.prototype.slice.call(inp.files || []);
  inp.value = '';
  if (!strip || !files.length) return;
  yarsFilesAdd(yarsHost(strip), files);
});
// A paste of files into a section's text (a screenshot, files copied in a
// file manager). Text with a picture beside it (cells of a spreadsheet, a
// word processor's selection) is pasted as text: that is what was meant.
function yarsFilesPaste(evt) {
  var ta = evt.target;
  if (!ta.matches || !ta.matches('textarea[name=body]')) return;
  var form = ta.closest('form'), cd = evt.clipboardData;
  if (!form || !form.querySelector('.attstrip') || !cd || !cd.files || !cd.files.length) return;
  if (cd.getData('text/plain')) return;
  evt.preventDefault();
  yarsFilesAdd(form, Array.prototype.slice.call(cd.files));
}
document.addEventListener('paste', yarsFilesPaste);
// A drop of files on a section's editor. Anywhere else, and a drag that
// carries no file, is the browser's own.
function yarsDropHost(evt) {
  var dt = evt.dataTransfer;
  if (!dt || !dt.types || Array.prototype.indexOf.call(dt.types, 'Files') < 0) return null;
  var form = evt.target.closest && evt.target.closest('form');
  return form && form.querySelector('textarea[name=body]') && form.querySelector('.attstrip') ? form : null;
}
function yarsFilesOver(evt) {
  if (yarsDropHost(evt)) evt.preventDefault(); // or the drop never arrives
}
function yarsFilesDrop(evt) {
  var host = yarsDropHost(evt);
  if (!host) return;
  evt.preventDefault();
  var files = [];
  Array.prototype.forEach.call(evt.dataTransfer.items || [], function (i) {
    if (i.kind !== 'file') return;
    var en = i.webkitGetAsEntry ? i.webkitGetAsEntry() : null;
    if (en && en.isDirectory) return; // a folder: skipped, the files beside it go
    var f = i.getAsFile();
    if (f) files.push(f);
  });
  yarsFilesAdd(host, files);
}
document.addEventListener('dragover', yarsFilesOver);
document.addEventListener('drop', yarsFilesDrop);
document.addEventListener('click', function (evt) {
  var b = evt.target.closest && evt.target.closest('[data-insert], [data-redact]');
  if (!b) return;
  if (b.hasAttribute('data-insert')) { yarsInsert(b.closest('form'), b.getAttribute('data-insert')); return; }
  if (yarsRx) return; // the dialog is about to open for another file
  var name = b.getAttribute('data-name') || '';
  var type = /\.jpe?g$/i.test(name) ? 'image/jpeg' : /\.webp$/i.test(name) ? 'image/webp' : 'image/png';
  yarsRedactOpen({src: b.getAttribute('data-src'), name: name, type: type, host: yarsHost(b.closest('.attstrip')), url: b.getAttribute('data-redact'), upload: false});
});

// Redact: draw black boxes on the image in a canvas, or select in a text what
// is to be masked; Save sends the redacted copy (or, for a new file without
// boxes or masks, the file itself).
// yarsRx is the dialog, with cv for an image and pre for a text. It is empty
// while its file is still read, so that no other file takes the dialog.
var yarsRx = null;
var YARS_TEXT_MAX = 50 * 1024 * 1024; // a larger text goes up without Redact
var YARS_TEXT_SHOWN = 1024 * 1024; // how much of a text the dialog shows
var YARS_REDACTED = '[REDACTED]';
// yarsBOM is the encoding a byte order mark at the start names, '' without one.
function yarsBOM(b) {
  if (b[0] === 0xEF && b[1] === 0xBB && b[2] === 0xBF) return 'utf-8';
  if (b[0] === 0xFF && b[1] === 0xFE) return 'utf-16le';
  if (b[0] === 0xFE && b[1] === 0xFF) return 'utf-16be';
  return '';
}
// yarsIsText tells a text by its first 512 bytes, as the server does: a byte
// order mark, or no control character that a text does not have. A PDF can
// start without one and is no text.
function yarsIsText(blob) {
  return blob.slice(0, 512).arrayBuffer().then(function (a) {
    var b = new Uint8Array(a);
    if (yarsBOM(b)) return true;
    if (String.fromCharCode.apply(null, b.subarray(0, 5)) === '%PDF-') return false;
    return !b.some(function (c) { return c < 9 || c === 11 || c > 13 && c < 27 || c > 27 && c < 32; });
  });
}
// yarsIsPicture tells a PNG, JPEG, GIF, WebP or BMP by its first bytes, as the
// server does.
function yarsIsPicture(blob) {
  return blob.slice(0, 14).arrayBuffer().then(function (a) {
    return /^(\x89PNG\r\n\x1A\n|\xFF\xD8\xFF|GIF8[79]a|RIFF[\s\S]{4}WEBPVP|BM)/.test(String.fromCharCode.apply(null, new Uint8Array(a)));
  });
}
// yarsTextOf reads a text: by its byte order mark, else as UTF-8, else as
// windows-1252, which has a character for every byte. In the dialog a mask is
// one character, mark, that the file does not have: a later mask takes it
// whole or not at all, never a part of its word. A [REDACTED] the file came
// with is one too. bom keeps the byte order mark for the copy, which is UTF-8.
function yarsTextOf(blob) {
  return blob.arrayBuffer().then(function (a) {
    var by = yarsBOM(new Uint8Array(a)), text;
    if (by) text = new TextDecoder(by).decode(a);
    else {
      try { text = new TextDecoder('utf-8', {fatal: true}).decode(a); }
      catch (err) { text = new TextDecoder('windows-1252').decode(a); }
    }
    var c = 0xE000; // from here on characters have no meaning of their own
    while (text.indexOf(String.fromCharCode(c)) >= 0) c++;
    var mark = String.fromCharCode(c);
    return {text: text.split(YARS_REDACTED).join(mark), mark: mark, bom: by ? String.fromCharCode(0xFEFF) : ''};
  });
}
// yarsMasked is the whole text with its masks (boxes): from the original each
// time, one after the other, each wherever its text stands. yarsSpelled
// writes the masks out.
function yarsMasked(r) {
  return r.boxes.reduce(function (t, m) { return t.split(m).join(r.mark); }, r.text);
}
function yarsSpelled(r, t) { return t.split(r.mark).join(YARS_REDACTED); }
// yarsMaskedCopy is the file Save sends for a text with masks. A mask is shorter
// than what it hides, so a control character from further on can come into the
// first 512 bytes, and the server would refuse the copy as no text. A byte order
// mark says that it is one.
function yarsMaskedCopy(r) {
  var copy = new Blob([r.bom + yarsSpelled(r, yarsMasked(r))], {type: 'text/plain'});
  return yarsIsText(copy).then(function (text) {
    return text ? copy : new Blob([String.fromCharCode(0xFEFF), copy], {type: 'text/plain'});
  });
}
function yarsRedactDraw() {
  var r = yarsRx, n = r.boxes.length, count = r.dlg.querySelector('[data-redact-count]');
  if (r.pre) {
    var at = r.pre.scrollTop;
    // the cut does not leave half a character
    r.shown = yarsSpelled(r, yarsMasked(r).slice(0, YARS_TEXT_SHOWN).replace(/[\uD800-\uDBFF]$/, ''));
    r.pre.textContent = r.shown;
    r.pre.scrollTop = at;
    count.textContent = n + (n === 1 ? ' mask' : ' masks');
    return;
  }
  var ctx = r.cv.getContext('2d');
  ctx.drawImage(r.img, 0, 0);
  ctx.fillStyle = '#000000';
  r.boxes.forEach(function (b) { ctx.fillRect(b.x, b.y, b.w, b.h); });
  if (r.drag) {
    ctx.strokeStyle = getComputedStyle(document.documentElement).getPropertyValue('--accent').trim() || '#F26B1D';
    ctx.lineWidth = Math.max(2, r.cv.width / 400);
    ctx.setLineDash([8, 6]);
    ctx.strokeRect(r.drag.x, r.drag.y, r.drag.w, r.drag.h);
    ctx.setLineDash([]);
  }
  count.textContent = n + (n === 1 ? ' box' : ' boxes');
}
// yarsRedactSay shows in the dialog why a Save was refused, '' for nothing.
// The slot cuts a long reason, its title does not.
function yarsRedactSay(dlg, why) {
  var at = dlg.querySelector('[data-redact-error]');
  at.textContent = at.title = why;
}
function yarsRedactClose() {
  if (!yarsRx) return;
  var o = yarsRx.o;
  if (yarsRx.objURL) URL.revokeObjectURL(yarsRx.objURL);
  if (yarsRx.dlg.open) yarsRx.dlg.close();
  // the close gave the text box its focus back with the caret at the start:
  // it goes back after the link put in last (yarsInsert)
  var ta = document.activeElement;
  if (ta && ta.yarsAfter && ta.yarsAfter.v === ta.value) ta.selectionStart = ta.selectionEnd = ta.yarsAfter.at;
  yarsRx = null;
  // saved, cancelled or closed: the next waiting file
  if (o.done) o.done();
  else yarsFilesNext();
}
// yarsRedactGet fetches a stored file: null, with a toast, when there is none
// to show. Its bytes and their version come in one answer, and Save names the
// version: the server refuses a copy of a file that has changed since.
function yarsRedactGet(o) {
  return fetch(o.src, {credentials: 'same-origin', cache: 'no-store', headers: {'HX-Request': 'true'}}).then(function (r) {
    if (r.status === 401) { yarsFileQ = []; yarsExpired(true); return null; }
    if (!r.ok) return r.text().then(function (t) { yarsToast(o.name + ': ' + (t.trim() || 'Error ' + r.status), true); return null; });
    var base = r.headers.get('X-Yars-Version');
    // evidence has none: it took the name since the page was drawn
    if (!base) { yarsToast(o.name + ': Changed since opened', true); return null; }
    o.url += '?base=' + encodeURIComponent(base);
    o.text = !/^image\//.test(r.headers.get('Content-Type') || '');
    return r.blob();
  }).catch(function () { yarsToast('Connection lost', true); return null; });
}
// o is a file of the queue (file) or a stored one (src), an image or a text.
// o.done (a file of the queue) runs once it is dealt with; o.left is how many
// files still wait, shown in the head's slot.
function yarsRedactOpen(o) {
  var dlg = document.getElementById('redact');
  var end = function () { yarsRx = null; if (o.done) o.done(); else yarsFilesNext(); };
  if (!dlg || !dlg.showModal) {
    if (o.upload) yarsUpload(o.host, o.url, o.file, o.name, true).then(end);
    else end();
    return;
  }
  var cv = dlg.querySelector('[data-redact-canvas]'), pre = dlg.querySelector('[data-redact-text]');
  var fail = function (why) { yarsToast(o.name + ': ' + why, true); end(); };
  var show = function (r) {
    r.o = o;
    r.dlg = dlg;
    r.boxes = [];
    yarsRx = r;
    cv.hidden = !r.cv;
    pre.hidden = !r.pre;
    dlg.querySelector('[data-redact-name]').textContent = o.name;
    var left = dlg.querySelector('[data-redact-left]');
    if (left) left.textContent = o.left ? o.left + ' more' : '';
    yarsRedactSay(dlg, '');
    dlg.querySelector('[data-redact-save]').disabled = false;
    yarsRedactDraw();
    dlg.showModal();
    if (r.pre) r.pre.scrollTop = 0; // where the text before was left
  };
  yarsRx = {};
  (o.file ? Promise.resolve(o.file) : yarsRedactGet(o)).then(function (blob) {
    if (!blob) { end(); return null; }
    if (o.text) return yarsTextOf(blob).then(function (r) { r.pre = pre; show(r); });
    var img = new Image(), objURL = URL.createObjectURL(blob);
    img.onload = function () {
      cv.width = img.naturalWidth;
      cv.height = img.naturalHeight;
      show({img: img, cv: cv, objURL: objURL});
    };
    img.onerror = function () { URL.revokeObjectURL(objURL); fail('not an image'); };
    img.src = objURL;
    return null;
  }).catch(function () { fail('cannot be read'); });
}
function yarsRedactPoint(evt) {
  var cv = yarsRx.cv, rect = cv.getBoundingClientRect();
  return {x: (evt.clientX - rect.left) * cv.width / rect.width, y: (evt.clientY - rect.top) * cv.height / rect.height};
}
document.addEventListener('pointerdown', function (evt) {
  // while a save runs a new box would not be in the file that was sent
  if (!yarsRx || yarsRx.saving || evt.target !== yarsRx.cv) return;
  var p = yarsRedactPoint(evt);
  yarsRx.start = p;
  yarsRx.drag = {x: p.x, y: p.y, w: 0, h: 0};
  yarsRx.cv.setPointerCapture(evt.pointerId);
});
document.addEventListener('pointermove', function (evt) {
  if (!yarsRx || !yarsRx.drag) return;
  var p = yarsRedactPoint(evt), s = yarsRx.start;
  yarsRx.drag = {x: Math.min(s.x, p.x), y: Math.min(s.y, p.y), w: Math.abs(p.x - s.x), h: Math.abs(p.y - s.y)};
  yarsRedactDraw();
});
document.addEventListener('pointerup', function () {
  if (!yarsRx || !yarsRx.drag) return;
  var d = yarsRx.drag;
  yarsRx.drag = null;
  if (!yarsRx.saving && d.w > 2 && d.h > 2) yarsRx.boxes.push(d);
  yarsRedactDraw();
});
// A text is masked where it is selected, once the button is released.
// yarsTextPlace is the place in the text node nearest to a point of the
// window, -1 when there is none.
function yarsTextPlace(node, x, y) {
  var p = document.caretPositionFromPoint ? document.caretPositionFromPoint(x, y) : null;
  if (p) return p.offsetNode === node ? p.offset : -1;
  var g = document.caretRangeFromPoint ? document.caretRangeFromPoint(x, y) : null;
  return g && g.startContainer === node ? g.startOffset : -1;
}
function yarsRedactMark(evt) {
  var r = yarsRx, node = r.pre.firstChild, s = window.getSelection();
  var g = s.rangeCount ? s.getRangeAt(0) : null;
  if (r.saving || !node || !g || g.collapsed || !g.intersectsNode(node)) return;
  var from = g.startContainer === node ? g.startOffset : 0;
  var to = g.endContainer === node ? g.endOffset : node.length;
  // released outside the box: up to the nearest place in view. The browser's
  // selection may go on into the foot, and with it to the end of the text
  var box = r.pre.getBoundingClientRect(), left = box.left + r.pre.clientLeft, top = box.top + r.pre.clientTop;
  var x = Math.max(left + 1, Math.min(evt.clientX, left + r.pre.clientWidth - 1));
  var y = Math.max(top + 1, Math.min(evt.clientY, top + r.pre.clientHeight - 1));
  if (s.anchorNode === node && (x !== evt.clientX || y !== evt.clientY)) {
    var at = yarsTextPlace(node, x, y);
    if (at >= 0) { from = Math.min(s.anchorOffset, at); to = Math.max(s.anchorOffset, at); }
  }
  s.removeAllRanges();
  // the text that is shown, not the selection's: a browser may change its
  // line breaks
  if (r.shown.slice(from, to).trim().length < 3) return;
  // an end inside a [REDACTED] takes the whole of it
  var n = YARS_REDACTED.length, i = r.shown.lastIndexOf(YARS_REDACTED, from);
  if (i >= 0 && from < i + n) from = i;
  i = r.shown.lastIndexOf(YARS_REDACTED, to - 1);
  if (i >= 0 && to < i + n) to = i + n;
  // without the blanks at its ends: a double click can take the one after the
  // word, and the word would stay where another character follows it
  var m = r.shown.slice(from, to).split(YARS_REDACTED).join(r.mark).trim();
  if (!m.split(r.mark).join('').trim()) return; // masked already
  r.boxes.push(m);
  yarsRedactDraw();
}
document.addEventListener('pointerdown', function (evt) {
  if (!yarsRx) return;
  yarsRx.marking = evt.target === yarsRx.pre && evt.button === 0;
  if (!yarsRx.marking) return;
  // what was selected before (Ctrl+A, the browser's find) is not this press's:
  // the browser keeps it until the click is over, and it would be masked. With
  // Shift a selection of the text goes on to here
  var s = window.getSelection();
  if (!evt.shiftKey || s.anchorNode !== yarsRx.pre.firstChild) s.removeAllRanges();
});
document.addEventListener('pointerup', function (evt) {
  if (!yarsRx || !yarsRx.marking) return;
  yarsRx.marking = false;
  yarsRedactMark(evt);
});
document.addEventListener('click', function (evt) {
  if (!yarsRx || !evt.target.closest) return;
  if (evt.target.closest('[data-redact-undo]')) { yarsRx.boxes.pop(); yarsRedactDraw(); return; }
  // a save is in flight: the dialog is that file's until the answer. Ending
  // it now would open the next waiting file under a running upload
  if (yarsRx.saving) return;
  // the second click of a double click: the first one can have ended the file
  // before, and this dialog has its buttons in the same place
  if (evt.detail > 1) return;
  if (evt.target.closest('[data-redact-cancel]')) { yarsRedactClose(); return; }
  var save = evt.target.closest('[data-redact-save]');
  if (!save) return;
  var r = yarsRx;
  // a stored text without masks: nothing to store
  if (r.pre && !r.o.upload && r.boxes.length === 0) { yarsRedactClose(); return; }
  var say = function (why) { yarsRedactSay(r.dlg, why); };
  var done = function (ok) {
    r.saving = false; save.disabled = false;
    // the answer closes the dialog it started from, never another file's
    if (yarsRx !== r) return;
    if (ok) yarsRedactClose();
  };
  r.saving = true;
  save.disabled = true;
  say('');
  if (r.o.upload && r.boxes.length === 0) { yarsUpload(r.o.host, r.o.url, r.o.file, r.o.name, true, say, save).then(done); return; }
  var send = function (blob) {
    if (!blob) { say('Not saved'); done(false); return; }
    yarsUpload(r.o.host, r.o.url, blob, r.o.name, r.o.upload, say, save).then(done);
  };
  if (r.pre) yarsMaskedCopy(r).then(send, function () { send(null); });
  else r.cv.toBlob(send, r.o.type || 'image/png', 0.92);
});
// Esc while a save is in flight does not close the dialog.
document.addEventListener('cancel', function (evt) {
  if (yarsRx && evt.target === yarsRx.dlg && yarsRx.saving) evt.preventDefault();
}, true);
document.addEventListener('close', function (evt) {
  // Esc closed it. Not the close of the file before, arriving once the
  // next file's dialog is open: that one stays
  if (!yarsRx || evt.target !== yarsRx.dlg || yarsRx.dlg.open) return;
  // closed under a running save all the same (a browser lets a second Esc
  // through): it opens again and waits for the answer
  if (yarsRx.saving) { yarsRx.dlg.showModal(); return; }
  yarsRedactClose();
}, true);
