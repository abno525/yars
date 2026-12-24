// Theme: the account's choice (Settings › Preferences) is set on <html> by
// the server and kept in localStorage for the pages before login; without
// one the system setting applies. Runs in <head>, so the theme is set before
// the page paints.
(function () {
  var root = document.documentElement;
  try {
    var server = root.getAttribute('data-theme');
    if (server === 'light' || server === 'dark') { localStorage.setItem('yars-theme', server); return; }
    // the account follows the system: a choice left in this browser is stale
    if (root.hasAttribute('data-theme-save')) { localStorage.removeItem('yars-theme'); return; }
    var t = localStorage.getItem('yars-theme');
    if (t === 'light' || t === 'dark') root.setAttribute('data-theme', t);
  } catch (e) { /* storage blocked: follow the server or the system */ }
})();

// Hide chat (the finding page): the choice lives in localStorage and is set
// on <html> as data-chat before the page paints, so the panels take the
// whole width without a jump.
(function () {
  try {
    if (localStorage.getItem('yars-chat') === 'hidden') document.documentElement.setAttribute('data-chat', 'hidden');
  } catch (e) { /* storage blocked: the chat is shown */ }
})();

// yarsChat shows (true) or hides (false) the chat column and remembers it.
function yarsChat(show) {
  var root = document.documentElement;
  if (show) root.removeAttribute('data-chat'); else root.setAttribute('data-chat', 'hidden');
  try {
    if (show) localStorage.removeItem('yars-chat'); else localStorage.setItem('yars-chat', 'hidden');
  } catch (e) { /* not remembered */ }
  yarsChatState();
}

// yarsChatHidden tells whether the chat column is hidden.
function yarsChatHidden() {
  return document.documentElement.getAttribute('data-chat') === 'hidden';
}

// yarsChatState tells the toggle whether the chat is shown.
function yarsChatState() {
  var shown = yarsChatHidden() ? 'false' : 'true';
  Array.prototype.forEach.call(document.querySelectorAll('[data-chat-toggle]'), function (b) { b.setAttribute('aria-expanded', shown); });
}
document.addEventListener('DOMContentLoaded', yarsChatState);

// yarsListIdle tells whether the findings board may refresh itself: not
// while rows are picked or more rows were loaded (both would be lost).
function yarsListIdle() {
  var list = document.getElementById('findings');
  if (!list) return false;
  if (list.querySelector('input[name="id"]:checked')) return false;
  var shown = list.querySelectorAll('tbody tr[data-fid]').length;
  return shown <= Number(list.getAttribute('data-rows') || 0);
}

// yarsInboxIdle tells whether the Inbox's queues may refresh themselves: not
// while a row or a reviewer is ticked, a bar menu or the reason panel is
// open, a run's summary or its tinted rows are shown, a run is out, or more
// rows were loaded (all would be lost).
function yarsInboxIdle() {
  var box = document.getElementById('inbox-live');
  if (!box) return false;
  if (box.querySelector('input[name=id]:checked, input[name=reviewer]:checked')) return false;
  if (box.querySelector('[data-bulk-menu][aria-expanded=true], .bdlg:not([hidden]), tr.skip, .htmx-request')) return false;
  var sum = box.querySelector('.bsum');
  if (sum && sum.textContent.trim() !== '') return false;
  var shown = box.querySelectorAll('tbody tr:not(.more):not(.emptyrow)').length;
  return shown <= Number(box.getAttribute('data-rows') || 0);
}

// yarsToast shows a short message in #toasts; click or wait to dismiss. It
// hands the toast back: in the page while it shows.
function yarsToast(text, err) {
  var box = document.getElementById('toasts');
  if (!box) return null;
  var t = document.createElement('div');
  t.className = 'toast' + (err ? ' err' : '');
  t.setAttribute('role', err ? 'alert' : 'status');
  t.textContent = text;
  t.addEventListener('click', function () { t.remove(); });
  box.appendChild(t);
  while (box.children.length > 4) box.firstChild.remove();
  setTimeout(function () { t.remove(); }, err ? 8000 : 4000);
  return t;
}

// Errors that htmx does not swap (403, 500, …) become visible as a toast.
document.addEventListener('htmx:responseError', function (evt) {
  var xhr = evt.detail.xhr;
  if (xhr && xhr.status === 401) { yarsExpired(yarsOwn(evt.detail)); return; }
  var text = (xhr && xhr.responseText || '').trim();
  if (/^\s*</.test(text)) {
    // DOMParser runs no scripts or handlers; only the text is kept
    var doc = new DOMParser().parseFromString(text, 'text/html');
    text = (doc.body && doc.body.textContent || '').trim();
  }
  if (text.length > 300) text = text.slice(0, 300) + '…';
  text = text || ('Error ' + (xhr ? xhr.status : ''));
  // a server error names its request, as the service log does
  var req = xhr && xhr.status >= 500 && xhr.getResponseHeader('X-Request-ID');
  if (req && text.indexOf(req) < 0) text += '\nRequest ' + req;
  yarsToast(text, true);
});
// yarsOwn: the user sent the request of an htmx event's detail. A live event's
// (sse:poll, sse:chat, …) and one without an event (every 2s) are the page's.
function yarsOwn(detail) {
  var ev = detail.requestConfig && detail.requestConfig.triggeringEvent;
  return !!ev && String(ev.type).indexOf('sse:') !== 0;
}
// No answer at all: said once for the page's own requests until one is answered
// again; a request of the user's says it again unless the toast still shows.
var yarsLostSaid = false, yarsLostToast = null;
function yarsLost(own) {
  var shown = yarsLostToast && yarsLostToast.isConnected;
  if (own ? shown : yarsLostSaid) return;
  yarsLostSaid = true;
  yarsLostToast = yarsToast('Connection lost', true);
}
document.addEventListener('htmx:sendError', function (evt) { yarsLost(yarsOwn(evt.detail)); });

// A picker's head counts its ticked rows ("2 of 5"); the head comes before the
// table, so it is counted here rather than in CSS.
function yarsPickCount(panel) {
  var out = panel && panel.querySelector('.selof');
  if (!out) return;
  var n = panel.querySelectorAll('tbody input[type=checkbox]:checked').length;
  out.textContent = n + ' of ' + out.getAttribute('data-of');
  var every = panel.querySelector('[data-pick-every]');
  if (!every) return;
  every.checked = n > 0 && n === Number(out.getAttribute('data-of'));
  every.indeterminate = n > 0 && !every.checked;
}
document.addEventListener('change', function (evt) {
  // the box in a picker's head ticks every row that can be ticked, or none
  if (evt.target.matches('[data-pick-every]')) {
    var to = evt.target.checked;
    evt.target.closest('table').querySelectorAll('tbody input[type=checkbox]:not(:disabled)').forEach(function (c) { c.checked = to; });
  }
  if (evt.target.type === 'checkbox') yarsPickCount(evt.target.closest('.pickpanel'));
});
// boxes the browser restores itself (reload, back/forward) fire no change
function yarsPickCountAll() {
  document.querySelectorAll('.pickpanel').forEach(yarsPickCount);
}
document.addEventListener('DOMContentLoaded', yarsPickCountAll);
window.addEventListener('pageshow', yarsPickCountAll);

// A select marked data-choose acts on an explicit choice only: a click on
// an option, or Enter. Moving through the options with the keyboard
// changes the value without acting. Its form is submitted, or one with
// hx-trigger="yars:choose" is sent by htmx; a select with a request of its
// own (the CVSS editor's severity) sends that one. A plain form goes through
// the submit event, so unsaved text elsewhere on the page is asked about.
function yarsChoose(sel) {
  if (sel.hasAttribute('hx-post')) { htmx.trigger(sel, 'yars:choose'); return; }
  var form = sel.form;
  if (!form) return;
  if (form.hasAttribute('hx-post') || form.hasAttribute('hx-get')) htmx.trigger(form, 'yars:choose');
  else form.requestSubmit();
}
// yarsChoiceBack: a form that a choice sends was not sent after all: its
// selects and radios show the saved choice again.
function yarsChoiceBack(form) {
  form.querySelectorAll('select[data-choose]').forEach(yarsSelectReset);
  form.querySelectorAll('input[type=radio][data-choose]').forEach(function (x) { x.checked = x.defaultChecked; });
}
document.addEventListener('keydown', function (e) {
  var s = e.target;
  if (!s.matches || !s.matches('select[data-choose]')) return;
  if (e.key === 'Enter') {
    e.preventDefault();
    s.removeAttribute('data-keyed');
    yarsChoose(s);
  } else if (e.altKey || e.key === ' ' || e.key === 'F4') {
    // keys that open the list: an option picked there is a choice
    s.removeAttribute('data-keyed');
  } else if (e.key !== 'Tab' && e.key !== 'Shift' && e.key !== 'Control' && e.key !== 'Meta' && !((e.ctrlKey || e.metaKey) && e.key.length === 1)) {
    // Tab leaves the flag to focusout, which restores the saved value; a
    // shortcut (Ctrl+S) moves nothing, so a value just picked stays picked
    s.setAttribute('data-keyed', '');
  }
});
// a value moved through with the keys and never chosen does not stay: on
// leaving the select it shows what the page holds again
document.addEventListener('focusout', function (e) {
  var s = e.target;
  if (!s.matches || !s.matches('select[data-choose]') || !s.hasAttribute('data-keyed')) return;
  s.removeAttribute('data-keyed');
  yarsSelectReset(s);
});
// yarsUnkeyed does the same for the selects of a form about to be saved by
// a key (Ctrl+S, Ctrl+Shift+S): the focus is still on the select then
function yarsUnkeyed(scope) {
  Array.prototype.forEach.call(scope.querySelectorAll('select[data-choose][data-keyed]'), function (s) {
    s.removeAttribute('data-keyed');
    yarsSelectReset(s);
  });
}
document.addEventListener('pointerdown', function (e) {
  var s = e.target.closest && e.target.closest('select[data-choose]');
  if (s) s.removeAttribute('data-keyed');
});
document.addEventListener('change', function (e) {
  var s = e.target;
  if (!s.matches || !s.matches('select[data-choose]')) return;
  if (s.hasAttribute('data-keyed')) return; // moved with the keys: not chosen yet
  yarsChoose(s);
});
// Back to a page: the engagement picker shows the server's choice again, not
// the one picked to leave (the browser's saved state or cache), so picking
// the shown engagement is a change and opens it
function yarsPickerBack() { document.querySelectorAll('.engpick select').forEach(yarsSelectReset); }
window.addEventListener('pageshow', yarsPickerBack);

// Radios marked data-choose (the retest result) act the same way: a click,
// Space or Enter chooses; the arrow keys move the selection without
// acting, and on leaving the group unchosen it shows the saved one again.
// The keyed flag sits on the radios' form (one per group); their change
// events never act.
var yarsArrows = ['ArrowDown', 'ArrowUp', 'ArrowLeft', 'ArrowRight'];
// A keyboard save reloads the page (the retest result feeds the workflow
// bar): the group's name is kept for the next page, which puts the focus
// back on its checked radio.
var yarsRadioFocus = 'yars-radio-focus';
document.addEventListener('DOMContentLoaded', function () {
  var name = null;
  try { name = sessionStorage.getItem(yarsRadioFocus); sessionStorage.removeItem(yarsRadioFocus); } catch (e) { return; }
  if (!name) return;
  var r = document.querySelector('input[type=radio][data-choose][name="' + name + '"]:checked');
  if (r) r.focus();
});
function yarsRadio(t) {
  return t && t.matches && t.matches('input[type=radio][data-choose]') ? t : null;
}
document.addEventListener('keydown', function (e) {
  var r = yarsRadio(e.target);
  if (!r || !r.form) return;
  if (e.key === ' ' || e.key === 'Enter') {
    // Space on the radio already checked by the arrows fires no change:
    // choose here, and keep the browser from choosing a second time
    e.preventDefault();
    r.checked = true;
    r.form.removeAttribute('data-keyed');
    try { sessionStorage.setItem(yarsRadioFocus, r.name); } catch (err) { /* focus not kept */ }
    yarsChoose(r);
  } else if (yarsArrows.indexOf(e.key) >= 0) {
    r.form.removeAttribute('data-pointer');
    r.form.setAttribute('data-keyed', '');
  }
});
// a click chooses, the one already checked included (after the arrows);
// the click browsers send for an arrow key has no pointer before it
document.addEventListener('pointerdown', function (e) {
  var l = e.target.closest && e.target.closest('label');
  var r = yarsRadio(e.target) || (l && yarsRadio(l.querySelector('input')));
  if (r && r.form) r.form.setAttribute('data-pointer', '');
});
document.addEventListener('click', function (e) {
  var r = yarsRadio(e.target);
  if (!r || !r.form || !r.form.hasAttribute('data-pointer')) return;
  r.form.removeAttribute('data-pointer');
  r.form.removeAttribute('data-keyed');
  yarsChoose(r);
});
document.addEventListener('focusout', function (e) {
  var r = yarsRadio(e.target);
  if (!r || !r.form || !r.form.hasAttribute('data-keyed')) return;
  if (e.relatedTarget && r.form.contains(e.relatedTarget)) return; // still in the group
  r.form.removeAttribute('data-keyed');
  r.form.querySelectorAll('input[type=radio][data-choose]').forEach(function (x) { x.checked = x.defaultChecked; });
});

// Login lockout: the alert counts down (m:ss) from the seconds the server
// gave (not the browser's clock); at 0 it goes and the form works again,
// without a reload. Another username is not locked: the form works for it.
function yarsLockout() {
  var box = document.querySelector('[data-lock-secs]');
  var form = document.querySelector('form[data-locked]');
  if (!box || !form) return;
  var end = performance.now() + 1000 * Number(box.getAttribute('data-lock-secs'));
  var name = box.getAttribute('data-lock-name');
  var left = box.querySelector('[data-lock-left]');
  var user = form.querySelector('input[name="username"]');
  var done = false;
  function locked(on) {
    box.hidden = !on;
    form.querySelectorAll('input[name="password"], input[name="code"], button').forEach(function (el) { el.disabled = on; });
  }
  // the code's page has no name to change
  if (user) user.addEventListener('input', function () { if (!done) locked(user.value === name); });
  function tick() {
    var s = Math.max(0, Math.round((end - performance.now()) / 1000));
    left.textContent = Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0');
    if (s > 0) { setTimeout(tick, 1000); return; }
    done = true;
    locked(false);
    box.remove();
  }
  tick();
}
document.addEventListener('DOMContentLoaded', yarsLockout);
document.addEventListener('htmx:afterSettle', yarsPickCountAll);

document.addEventListener('click', function (evt) {
  var el = evt.target.closest && evt.target.closest('[data-copy], [data-check-all]');
  if (!el) return;
  if (el.hasAttribute('data-check-all')) {
    // "Add everyone": tick every box of that name in the form
    var form = el.closest('form');
    if (form) form.querySelectorAll('input[type=checkbox][name="' + el.getAttribute('data-check-all') + '"]').forEach(function (c) { c.checked = true; });
    return;
  }
  var src = document.getElementById(el.getAttribute('data-copy'));
  if (src) yarsCopy(el, src);
});

// yarsCopy puts src's text on the clipboard for the Copy button el and says
// how it went. A page on a plain http address (not localhost) has no
// Clipboard API, and the API can refuse: then the old way (yarsCopyOld).
// When neither worked the text is selected, so Ctrl+C takes it. The text
// can be a secret (a token, a temporary password): it goes into no toast,
// log line or attribute.
function yarsCopy(el, src) {
  var text = src.textContent.trim();
  var done = function (ok) {
    if (ok) { yarsToast('Copied'); return; }
    yarsToast('Copy failed', true);
    var s = window.getSelection ? window.getSelection() : null;
    if (s) s.selectAllChildren(src);
  };
  var old = function () { done(yarsCopyOld(text, el)); };
  if (!navigator.clipboard || !navigator.clipboard.writeText) { old(); return; }
  navigator.clipboard.writeText(text).then(function () { done(true); }).catch(old);
}
// yarsCopyOld copies text with execCommand from a text box that is in the
// page for the length of the call only (beside the button: under a modal
// dialog the rest of the page takes no selection); the focus goes back to
// the button. True when the browser says it copied.
function yarsCopyOld(text, el) {
  var ta = document.createElement('textarea');
  ta.className = 'sr';
  ta.setAttribute('readonly', '');
  ta.setAttribute('aria-hidden', 'true');
  ta.value = text;
  (el.closest('dialog') || document.body).appendChild(ta);
  var ok = false;
  try {
    ta.select();
    ok = document.execCommand('copy');
  } catch (e) {
    ok = false;
  } finally { ta.remove(); }
  if (el.focus) el.focus({preventScroll: true});
  return ok;
}

// Double submit: a plain form (method post, not htmx's) is sent once. A
// sent form is marked (data-sent) and its second submit is stopped. Its
// submit buttons are disabled only after the event: a button disabled
// inside it would be left out of the form's data (name="op", "all", "dest",
// a formaction). The mark stays until the answer is a page: a POST that
// takes long (a slow commit, a push to Jira, a large restore) is not sent a
// second time. It goes on pageshow (Back shows the page from the browser's
// cache), and after a few seconds only for a form that answers with a file
// (yarsSentFile): its page stays, and no event tells that the file came.
var yarsSentMs = 3000;
// yarsSentFile: the form f, sent by the button by, answers with a file: a
// Download button of the export page (name="download") or a form marked
// data-file (Download backup).
function yarsSentFile(f, by) {
  return f.hasAttribute('data-file') || !!(by && by.name === 'download');
}
function yarsSentButtons(form) {
  return Array.prototype.filter.call(form.elements, function (el) {
    return el.tagName === 'BUTTON' && el.type === 'submit';
  });
}
function yarsSentClear(form) {
  if (!form.hasAttribute('data-sent')) return;
  form.removeAttribute('data-sent');
  yarsSentButtons(form).forEach(function (b) {
    if (!b.yarsSent) return;
    b.yarsSent = false;
    b.disabled = false;
    // the pressed button lost the focus when it was disabled
    if (b.yarsSentFocus && (!document.activeElement || document.activeElement === document.body)) b.focus({preventScroll: true});
    b.yarsSentFocus = false;
  });
}
document.addEventListener('submit', function (evt) {
  var f = evt.target, by = evt.submitter;
  if (!f || f.tagName !== 'FORM' || evt.defaultPrevented) return;
  var method = String((by && by.getAttribute('formmethod')) || f.getAttribute('method') || 'get').toLowerCase();
  if (method !== 'post' || f.hasAttribute('hx-post')) return;
  if (f.hasAttribute('data-sent')) { evt.preventDefault(); return; }
  // unsaved text: ask before the form is marked. After the browser's own
  // leave question no event tells that the person stayed, and the button
  // would stay disabled
  if (!yarsLeaving && !yarsSentFile(f, by) && yarsDirtyBeside(f)) {
    evt.preventDefault();
    yarsConfirm('Discard changes?', 'Discard', function () {
      // drawn anew meanwhile by an answer of the person's own (a live refresh
      // waits, yarsAsking): this one sends nothing
      if (!f.isConnected) return;
      yarsLeaving = true;
      // what is discarded here is not offered again as a draft
      document.querySelectorAll('form[data-guard]').forEach(function (g) { if (yarsDirty(g)) yarsDraftDrop(g); });
      f.requestSubmit(by);
    }, true, function () { yarsChoiceBack(f); });
    return;
  }
  // a file on its way up: asked here too, for the same reason
  if (!yarsLeaving && !yarsSentFile(f, by) && yarsFilesOut()) {
    evt.preventDefault();
    yarsConfirm('Stop the upload?', 'Stop', function () {
      if (!f.isConnected) return;
      yarsLeaving = true;
      f.requestSubmit(by);
    }, true, function () { yarsChoiceBack(f); });
    return;
  }
  // its own text is what it saves: the browser does not ask about it
  if (f.hasAttribute('data-guard')) yarsLeaving = true;
  // the page lives on until the form's answer: an upload would go on, and be
  // stored after what the form does (a Submit: its sign-offs would drop)
  if (!yarsSentFile(f, by)) yarsFilesStop();
  f.setAttribute('data-sent', '');
  setTimeout(function () {
    if (!f.hasAttribute('data-sent')) return;
    var a = document.activeElement;
    yarsSentButtons(f).forEach(function (b) { if (!b.disabled) { b.disabled = true; b.yarsSent = true; b.yarsSentFocus = b === a; } });
  }, 0);
  if (yarsSentFile(f, by)) setTimeout(function () { yarsSentClear(f); }, yarsSentMs);
});
window.addEventListener('pageshow', function () { document.querySelectorAll('form[data-sent]').forEach(yarsSentClear); });

// yarsComment points the chat composer at a section and focuses it (showing
// the chat first when it is hidden).
function yarsComment(section) {
  var sel = document.getElementById('chat-section');
  var txt = document.getElementById('chat-text');
  if (!sel || !txt) return;
  if (yarsChatHidden()) yarsChat(true);
  sel.value = section;
  txt.focus({preventScroll: true});
  txt.scrollIntoView({block: 'nearest', behavior: 'smooth'}); // not when it is in view
}

// yarsConfirm asks text in the page's own dialog (#confirm), its OK button
// labelled ok, and runs done when that is pressed; Cancel or Esc keep things
// as they are (a click outside does nothing: the second click of a
// double-click would land there). A page without the dialog (none signed
// in) falls back to the browser's. safe: the question came up while typing
// (the team board's search) or by an Enter that may be pressed twice (a
// plain form), so the next key lands on Cancel, not OK. no, if given, runs
// on Cancel or Esc.
function yarsConfirm(text, ok, done, safe, no) {
  var d = document.getElementById('confirm');
  if (!d || !d.showModal) {
    if (window.confirm(text)) done(); else if (no) no();
    return;
  }
  yarsAsking = true;
  d.querySelector('[data-confirm-text]').textContent = text;
  var b = d.querySelector('[data-confirm-ok]');
  b.textContent = ok || 'OK';
  d.returnValue = '';
  d.onclose = function () { d.onclose = null; if (d.returnValue === 'ok') done(); else if (no) no(); };
  // after the event that asked: an Esc that cancelled an editor would close
  // a dialog opened during it
  var f = safe ? d.querySelector('button[value=cancel]') || b : b;
  setTimeout(function () { d.showModal(); f.focus(); }, 0);
}
// yarsAsking: the dialog asks. A live refresh of the workflow bar waits for
// the answer, which may send the form that was pressed there; one that was
// held (yarsBarHeld) is asked for again after it, unless the page is left.
var yarsAsking = false, yarsBarHeld = false;
document.addEventListener('close', function (evt) {
  if (evt.target.id !== 'confirm') return;
  yarsAsking = false;
  if (!yarsBarHeld) return;
  yarsBarHeld = false;
  setTimeout(function () {
    var bar = document.getElementById('workflow');
    if (bar && !yarsLeaving) htmx.trigger(bar, 'sse:resync');
  }, 0);
}, true); // close does not bubble

// Comment buttons and confirm buttons are wired here (no inline handlers:
// the page's script policy allows none). A data-confirm button asks first
// and is pressed again once confirmed.
document.addEventListener('click', function (evt) {
  if (!evt.target.closest) return;
  var c = evt.target.closest('[data-comment]');
  if (c) { yarsComment(c.getAttribute('data-comment')); return; }
  if (evt.target.closest('[data-chat-toggle]')) { yarsChat(yarsChatHidden()); return; }
  c = evt.target.closest('[data-confirm]');
  if (!c) return;
  if (c.yarsConfirmed) { c.yarsConfirmed = false; return; }
  evt.preventDefault();
  yarsConfirm(c.getAttribute('data-confirm'), c.textContent.trim(), function () { c.yarsConfirmed = true; c.click(); });
});
// The findings list refreshes itself on a live event only while idle
// (nothing ticked, no extra rows loaded): see yarsListIdle.
document.addEventListener('htmx:beforeRequest', function (evt) {
  var el = evt.detail.elt;
  var ev = evt.detail.requestConfig && evt.detail.requestConfig.triggeringEvent;
  if (el && el.id === 'findings' && ev && String(ev.type).indexOf('sse:') === 0 && !yarsListIdle()) evt.preventDefault();
  // the Inbox's queues the same: see yarsInboxIdle
  if (el && el.id === 'inbox-live' && ev && String(ev.type).indexOf('sse:') === 0 && !yarsInboxIdle()) evt.preventDefault();
});
// The search box of the findings list, the Search page and Scans keeps what is
// typed in it when the part it sits in (yarsBoxes: its id, the box's) is
// swapped: the answer echoes the search as it was sent (or a live refresh
// echoes the last one), and a letter typed since must not be lost, nor a
// word typed right before a filter was used, when the box has the focus no
// more. Restored at once after the swap (not after the settle delay, when
// the next key may already be in the new box).
var yarsBoxes = {findings: 'fq', search: 'sq', scans: 'sc-q'};
var yarsBox = null;
// yarsBoxIn is the search box of the part el, null for any other element.
function yarsBoxIn(el) { return document.getElementById(el && yarsBoxes[el.id] || ''); }
// yarsBare is a search without the space around it. It cuts all the server
// does when it trims, so two texts that differ there only are one search.
function yarsBare(s) { return s.replace(/^[\s\u0085]+|[\s\u0085]+$/g, ''); }
document.addEventListener('htmx:beforeSwap', function (evt) {
  var b = yarsBoxIn(evt.detail.target), on = b === document.activeElement;
  yarsBox = b && (on || b.value !== b.defaultValue) ?
    {id: b.id, value: b.value, on: on, start: b.selectionStart, end: b.selectionEnd} : null;
});
document.addEventListener('htmx:afterSwap', function () {
  var was = yarsBox;
  var b = was && document.getElementById(was.id);
  yarsBox = null;
  if (!b) return;
  if (b.value !== was.value) b.value = was.value;
  if (!was.on) return;
  if (document.activeElement !== b) b.focus();
  try { b.setSelectionRange(was.start, was.end); } catch (e) {}
});
// The new box's trigger is wired once the swap settled. A text in it that is
// not the answer's search, kept or typed since the swap, is searched now (its
// "search" trigger: "input changed" took the text as unchanged).
document.addEventListener('htmx:afterSettle', function (evt) {
  var b = yarsBoxIn(evt.target);
  if (b && yarsBare(b.value) !== yarsBare(b.defaultValue)) b.dispatchEvent(new Event('search', {bubbles: true}));
});
// yarsBoxWaits: the Search page has one request out at a time, the last
// choice aborts the one before (hx-sync on #search). The box sends its text
// late and must not abort a filter or the select used meanwhile: the search d
// waits, and the new box of their answer sends the kept text.
function yarsBoxWaits(d) {
  var b = d.target && d.target.id === 'search' ? yarsBoxIn(d.target) : null;
  if (!b || d.elt !== b.form) return false;
  var out = d.target.querySelector('[hx-target="#search"].htmx-request');
  return !!out && out !== b.form;
}
// The Search page opens with the caret in its box, after a text Go to
// brought, and without a scroll: Back comes to the row it left. By script,
// not by an autofocus attribute: htmx would obey that at every answer and
// take the focus off a status filter.
document.addEventListener('DOMContentLoaded', function () {
  var sq = document.getElementById('sq');
  if (!sq) return;
  sq.focus({preventScroll: true});
  sq.setSelectionRange(sq.value.length, sq.value.length);
});
// Each pick in the CVSS calculator draws it again, with a reason row more or
// less under the metrics. The browser's scroll anchoring then holds the
// panels below it and moves the metrics on the screen: it is off until the
// new calculator is laid out, so the row just used stays where it is.
function yarsCalcHold(evt) {
  var p = evt.detail.pathInfo;
  if (p && /\/cvss\/calc$/.test(p.requestPath)) yarsNoAnchor();
}
// yarsNoAnchor switches the scroll anchoring off until what changes now is
// laid out.
function yarsNoAnchor() {
  var root = document.documentElement;
  root.style.overflowAnchor = 'none';
  requestAnimationFrame(function () {
    requestAnimationFrame(function () { root.style.overflowAnchor = ''; });
  });
}
document.addEventListener('htmx:beforeSwap', yarsCalcHold);
// The answer to Save or Cancel takes the open editor's place. The browser
// would hold on to the text box the key was pressed in, which goes with the
// editor, and leave the page a panel's height further down: the editor is
// never what it holds on to. A closed panel that is then out of view is
// brought back, and a Save refused with its message out of view takes the
// focus to the editor's first field. A class, not a style: htmx copies the
// attributes to the new panel until it settles, and the page's policy blocks
// a style attribute with an error in the console.
function yarsPanelHold(evt) {
  var x = evt.detail.xhr, t = evt.detail.target, p = evt.detail.pathInfo;
  if (!x || !t || !t.matches || !t.matches('[data-kpanel].editing')) return;
  if (p && /\/cvss\/calc$/.test(p.requestPath)) return; // yarsCalcHold
  t.classList.add('noanchor');
  x.yarsPanel = t.id;
}
function yarsPanelSeen(evt) {
  var x = evt.detail.xhr;
  var p = x && x.yarsPanel && document.getElementById(x.yarsPanel);
  if (!p) return;
  x.yarsPanel = '';
  if (p.classList.contains('editing')) {
    var err = p.querySelector('p.error');
    if (err && !yarsOnScreen(err) && !p.querySelector('[autofocus]')) yarsFirstField(p);
    return;
  }
  var r = p.getBoundingClientRect(), bar = document.querySelector('.topbar');
  if (r.bottom <= (bar ? bar.getBoundingClientRect().bottom : 0) || r.top >= window.innerHeight) {
    p.scrollIntoView({block: 'nearest', behavior: 'instant'});
  }
}
document.addEventListener('htmx:beforeSwap', yarsPanelHold);
document.addEventListener('htmx:afterSettle', yarsPanelSeen);
// Enter in a [data-enter] box sends it (yars:enter) instead of submitting
// the form; a click on a [data-rowclick] row opens it (yars:rowclick),
// except on a link or a tick box inside it. htmx evaluates no trigger filters.
document.addEventListener('keydown', function (evt) {
  if (evt.key !== 'Enter' || !evt.target.matches || !evt.target.matches('[data-enter]')) return;
  evt.preventDefault();
  if (window.htmx) htmx.trigger(evt.target, 'yars:enter');
});
// Enter in a New box of Admin › Structure presses its own Add, not the form's
// first button (Save).
document.addEventListener('keydown', function (evt) {
  if (evt.key !== 'Enter' || !evt.target.matches || !evt.target.matches('.sadd input')) return;
  evt.preventDefault();
  if (evt.target.value.trim()) evt.target.closest('.sadd').querySelector('button').click();
});
document.addEventListener('click', function (evt) {
  if (!evt.target.closest || evt.target.closest('a, input')) return;
  var row = evt.target.closest('[data-rowclick]');
  if (row && window.htmx) htmx.trigger(row, 'yars:rowclick');
});
// Scans: opening an issue swaps the preview alone; the row it is of is marked
// here (the rows of a Load more too). The list is as long as its rows: a preview
// opened from far down starts 24 px under the top bar, not at the list's top.
// The place is a variable on the root (style.css): htmx takes a style off a
// swapped element with an id, the preview's and the list's, when it settles.
// A new list is measured without the old place, which would hold the page open
// under a short one.
function yarsScanInSight(open, newList) {
  var root = document.documentElement.style, bar = document.querySelector('.topbar');
  var top = (bar ? bar.offsetHeight : 0) + 24;
  if (newList) root.setProperty('--scan-top', '0px');
  root.setProperty('--scan-top', Math.max(0, top - open.parentNode.getBoundingClientRect().top) + 'px');
}
document.addEventListener('htmx:afterSwap', function (evt) {
  var open = document.getElementById('scan-open');
  if (!open) return;
  var into = evt.detail.target ? evt.detail.target.id : '';
  if (into === 'scan-open' || into === 'scans') yarsScanInSight(open, into === 'scans');
  var id = open.getAttribute('data-issue');
  document.querySelectorAll('.sctable tr[data-issue]').forEach(function (tr) { tr.classList.toggle('cur', tr.getAttribute('data-issue') === id); });
});
// Contents beside the preview stays under the top bar; longer than the window, it
// goes up with the page until its end is seen, 24 px over the window's.
function yarsTocTop() {
  var toc = document.querySelector('.toc');
  if (toc) document.documentElement.style.setProperty('--toc-top', Math.min(88, window.innerHeight - toc.offsetHeight - 24) + 'px');
}
document.addEventListener('DOMContentLoaded', yarsTocTop);
window.addEventListener('resize', yarsTocTop);
// A scanner's file over the limit is refused before anything is sent.
document.addEventListener('change', function (evt) {
  var i = evt.target;
  if (!i.matches || !i.matches('input[type=file][data-max]')) return;
  var big = Array.prototype.some.call(i.files, function (f) { return f.size > Number(i.getAttribute('data-max')); });
  i.setCustomValidity(big ? 'the file is larger than 1 GB' : '');
  if (big) i.reportValidity();
});

// Live refreshes must never wipe a half-typed reply or reason: skip the
// background refresh of #chat-list or #workflow while a text box inside has
// focus or text, the reviewer picker is open or the page's dialog asks
// (yarsAsking). Posting a reply/resolve still swaps, because that request is
// a POST. On the chat list only a request a live event sent is held: the
// user's own GET (Show older) swaps, and the typed replies are kept through
// it (yarsRepliesKeep).
document.addEventListener('htmx:beforeSwap', function (evt) {
  var t = evt.detail.target;
  if (!t || (t.id !== 'chat-list' && t.id !== 'workflow' && t.id !== 'checks') || evt.detail.requestConfig.verb !== 'get') return;
  var ev = evt.detail.requestConfig.triggeringEvent;
  if (t.id === 'chat-list' && !(ev && String(ev.type).indexOf('sse:') === 0)) return;
  var busy = Array.prototype.some.call(t.querySelectorAll('input[name=text], input[name=reason], textarea'), function (i) {
    // a closed edit box of a chat message holds the stored text, not a typed one
    if (i.closest('.msg-edit[hidden]')) return false;
    return i.value !== '' || i === document.activeElement;
  }) || (t.id === 'workflow' && !!t.querySelector('details[open], .wfpanel:not([hidden])')) ||
    (t.id === 'checks' && !!t.querySelector('details[open] .dismissrow:not([hidden])'));
  if (t.id === 'workflow' && yarsAsking) yarsBarHeld = busy = true;
  if (busy) evt.detail.shouldSwap = false;
});

// Half-typed replies are kept through every swap of the chat list or of the
// whole chat: a reply sent in another thread, Resolve, Reopen, Hide, Show, a
// new message and Show older all answer with every reply box drawn empty.
// Before the swap each reply box with text is noted by its id
// (reply-<thread id>, the same in every answer), with the focused one and
// its selection; right after the swap the text goes back into the box of the
// same id (not after the settle delay: the next key may already land in the
// new box). Kept for the length of one swap, nowhere else. The box whose own
// reply was just sent and taken (2xx) is left out, so it comes back empty; a
// refused reply's text comes back from the server. A box that is gone (its
// thread was resolved) takes its text with it.
var yarsReplies = null;
function yarsRepliesKeep(evt) {
  yarsReplies = null;
  var t = evt.detail.target;
  if (!t || (t.id !== 'chat-list' && t.id !== 'chat')) return;
  var x = evt.detail.xhr, cfg = evt.detail.requestConfig, form = cfg && cfg.elt;
  var sent = form && form.querySelector && x && x.status >= 200 && x.status < 300 ? form.querySelector('[name=text]') : null;
  var kept = {texts: {}, edits: {}, focus: null};
  Array.prototype.forEach.call(document.querySelectorAll('#chat-list textarea[name=text][id^="reply-"]'), function (i) {
    if (i === sent) return;
    if (i.value !== '') kept.texts[i.id] = i.value;
    if (i === document.activeElement) kept.focus = {id: i.id, start: i.selectionStart, end: i.selectionEnd};
  });
  // an open edit box of an own message (edit-<message id>), the same way: a
  // saved one comes back closed with the new text, a refused one open
  Array.prototype.forEach.call(document.querySelectorAll('#chat-list .msg-edit:not([hidden]) textarea[id^="edit-"]'), function (i) {
    if (i === sent) return;
    kept.edits[i.id] = i.value;
    if (i === document.activeElement) kept.focus = {id: i.id, start: i.selectionStart, end: i.selectionEnd};
  });
  yarsReplies = kept;
}
function yarsRepliesBack() {
  var was = yarsReplies;
  yarsReplies = null;
  if (!was) return;
  Object.keys(was.texts).forEach(function (id) {
    var i = document.getElementById(id);
    // a box the server filled (a refused reply) keeps the server's text
    if (i && i.name === 'text' && i.value === '') i.value = was.texts[id];
  });
  Object.keys(was.edits).forEach(function (id) {
    var i = document.getElementById(id);
    if (!i || i.name !== 'text' || !i.form) return; // gone: deleted, or its thread was resolved
    i.value = was.edits[id];
    i.form.hidden = false;
  });
  var f = was.focus && document.getElementById(was.focus.id);
  if (!f) return;
  if (document.activeElement !== f) f.focus({preventScroll: true});
  try { f.setSelectionRange(was.focus.start, was.focus.end); } catch (e) { /* no selection to set */ }
}
document.addEventListener('htmx:beforeSwap', yarsRepliesKeep);
document.addEventListener('htmx:afterSwap', yarsRepliesBack);

// Edit under an own chat message opens its edit box in the page, and Cancel
// (the same mark) closes it with the stored text back in it. No request: the
// box is in the list, hidden, for the writer's own messages only.
function yarsMsgEdit(evt) {
  var b = evt.target.closest && evt.target.closest('[data-msg-edit]');
  if (!b) return;
  var f = document.getElementById('editf-' + b.getAttribute('data-msg-edit'));
  var box = f && f.elements.text;
  if (!box) return;
  f.hidden = !f.hidden;
  if (f.hidden) box.value = box.defaultValue;
  else box.focus();
}
document.addEventListener('click', yarsMsgEdit);

// Checks strip: the server opens it while a check runs or the author's
// draft has errors; a click on its head is the user's choice, kept for this
// finding in this tab and re-applied after live refreshes (never against a
// running check or fix, which stays open).
function yarsChecksKey() { return 'yars-checks:' + location.pathname; }
function yarsChecksApply() {
  var d = document.querySelector('#checks > details');
  if (!d || d.parentNode.hasAttribute('data-running')) return;
  var want = null;
  try { want = sessionStorage.getItem(yarsChecksKey()); } catch (e) { return; }
  if (want === 'open') d.open = true;
  if (want === 'closed') d.open = false;
}
document.addEventListener('click', function (evt) {
  var s = evt.target.closest && evt.target.closest('#checks > details > summary');
  if (!s) return;
  // the click toggles after this handler: the state it leads to
  try { sessionStorage.setItem(yarsChecksKey(), s.parentNode.open ? 'closed' : 'open'); } catch (e) { /* not kept */ }
});
// D3: the bar's state ("2 errors to fix") opens the strip where they are
// listed, and that is kept as the user's choice
document.addEventListener('click', function (evt) {
  var b = evt.target.closest && evt.target.closest('[data-open-checks]');
  if (!b) return;
  var d = document.querySelector('#checks > details');
  if (!d) return;
  d.open = true;
  try { sessionStorage.setItem(yarsChecksKey(), 'open'); } catch (e) { /* not kept */ }
  d.parentNode.scrollIntoView({block: 'nearest'});
});
// a Dismiss or Restore sent from the open strip keeps it open: its answer
// may have no errors left, which the server would show closed
document.addEventListener('submit', function (evt) {
  var d = evt.target.closest && evt.target.closest('#checks > details');
  if (!d || !d.open) return;
  try { sessionStorage.setItem(yarsChecksKey(), 'open'); } catch (e) { /* not kept */ }
});
// Retest: the Original starts closed; the user's choice is kept for this
// finding in this tab (setting the result reloads the page)
function yarsOrigKey() { return 'yars-orig:' + location.pathname; }
function yarsOrigApply() {
  var d = document.querySelector('#retest .orig > details');
  if (!d) return;
  try { if (sessionStorage.getItem(yarsOrigKey()) === 'open') d.open = true; } catch (e) { /* not kept */ }
}
document.addEventListener('toggle', function (evt) {
  var d = evt.target;
  if (!d.matches || !d.matches('#retest .orig > details')) return;
  try { sessionStorage.setItem(yarsOrigKey(), d.open ? 'open' : 'closed'); } catch (e) { /* not kept */ }
}, true); // toggle does not bubble
document.addEventListener('DOMContentLoaded', yarsOrigApply);
document.addEventListener('htmx:afterSwap', function (evt) {
  if (evt.detail.target && evt.detail.target.id === 'retest') yarsOrigApply();
});
document.addEventListener('DOMContentLoaded', yarsChecksApply);
document.addEventListener('htmx:afterSwap', function (evt) {
  // the strip's own swap, or the copy sent out of band with the bar (Check,
  // Retry), whose event carries the bar's request
  if ((evt.detail.target && evt.detail.target.id === 'checks') || (evt.target && evt.target.id === 'checks')) yarsChecksApply();
});

// Team board: a live refresh (sse:…) waits while something is being typed
// or a menu is open there; the user's own clicks always swap.
document.addEventListener('htmx:beforeSwap', function (evt) {
  var t = evt.detail.target;
  var ev = evt.detail.requestConfig && evt.detail.requestConfig.triggeringEvent;
  if (!t || t.id !== 'board' || !ev || String(ev.type).indexOf('sse:') !== 0) return;
  var busy = Array.prototype.some.call(t.querySelectorAll('textarea, input:not([type=hidden]), select'), function (i) {
    // text the server sent back with an error is unsaved too (yarsChanged)
    return i === document.activeElement || (i.value !== undefined && i.defaultValue !== undefined && yarsChanged(i));
  }) || !!t.querySelector('details[open]');
  if (busy) evt.detail.shouldSwap = false;
});
// Team board: Back (or Forward) while a reply or new lead is typed asks
// first. htmx restores the board in its popstate handler with no event
// before it to cancel, so that handler is wrapped once htmx set it (htmx's
// DOMContentLoaded runs first: it loads before this file). Discard lets
// htmx restore; Cancel keeps the board and puts its address back
// (yarsHere: the URL the board showed last).
var yarsHere = location.href;
['htmx:pushedIntoHistory', 'htmx:replacedInHistory', 'htmx:historyRestore'].forEach(function (n) {
  document.addEventListener(n, function () { yarsHere = location.href; });
});
document.addEventListener('DOMContentLoaded', function () {
  var restore = window.onpopstate;
  if (!restore) return;
  // a Back that goes through with something typed was confirmed (Discard):
  // the reply or new lead it leaves is not offered again as a draft
  var htmxBack = restore;
  restore = function (evt) {
    var b = document.getElementById('board');
    if (b && yarsDirty(b)) Array.prototype.forEach.call(b.querySelectorAll('form[data-guard]'), yarsDraftDrop);
    htmxBack.call(window, evt);
  };
  window.onpopstate = function (evt) {
    var b = document.getElementById('board');
    if (!evt.state || !evt.state.htmx || !b || !yarsDirty(b)) { restore.call(window, evt); yarsHere = location.href; return; }
    var was = yarsHere;
    yarsConfirm('Discard changes?', 'Discard', function () { yarsLeaving = true; restore.call(window, evt); yarsHere = location.href; },
      false, function () { history.pushState({htmx: true}, '', was); });
  };
});
// Quote request: a request block goes into the reply at the cursor.
document.addEventListener('click', function (evt) {
  var b = evt.target.closest && evt.target.closest('[data-quote]');
  if (!b) return;
  var ta = b.closest('form') && b.closest('form').querySelector('textarea[name=text]');
  if (!ta) return;
  var s = ta.selectionStart || 0, e = ta.selectionEnd || 0, v = ta.value, q = b.getAttribute('data-quote');
  var pre = s > 0 && v.charAt(s - 1) !== '\n' ? '\n' : '';
  ta.value = v.slice(0, s) + pre + q + v.slice(e);
  ta.selectionStart = ta.selectionEnd = s + pre.length + q.length;
  ta.focus();
});

/* ---------- findings list and director inbox: bulk state change ---------- */

// The bar counts the ticked rows, enables Set state and Assign reviewers
// only with a selection, and each Set state entry only when a ticked row
// can take it (the row's data-acts). Each table's select all ticks the
// pickable rows of that table only (the inbox has two).
function yarsBulkSync(form) {
  var picks = Array.prototype.slice.call(form.querySelectorAll('input[name=id]'));
  var on = picks.filter(function (c) { return c.checked; });
  var acts = {};
  picks.forEach(function (c) {
    var tr = c.closest('tr');
    if (!tr) return;
    tr.classList.toggle('sel', c.checked && !tr.classList.contains('skip'));
    if (c.checked) (tr.getAttribute('data-acts') || '').split(' ').forEach(function (a) { if (a) acts[a] = true; });
  });
  var n = form.querySelector('[data-nsel]');
  if (n) n.textContent = on.length + ' selected';
  form.querySelectorAll('[data-bulk-menu]').forEach(function (b) {
    b.disabled = on.length === 0;
    if (b.disabled) yarsBulkMenu(b, false);
  });
  form.querySelectorAll('.bmenu [data-act]').forEach(function (b) { b.disabled = !acts[b.getAttribute('data-act')]; });
  // a bar's own button for one action (Scans)
  form.querySelectorAll('[data-bulk-do]').forEach(function (b) { b.disabled = !acts[b.getAttribute('data-bulk-do')]; });
  // Clear also clears a run's summary and skipped rows
  var sum = form.querySelector('.bsum');
  var ran = (sum && sum.textContent.trim() !== '') || form.querySelector('tr.skip') !== null;
  form.querySelectorAll('[data-bulk-clear]').forEach(function (clear) { clear.disabled = on.length === 0 && !ran; });
  form.querySelectorAll('[data-pick-all]').forEach(function (all) {
    var scope = all.closest('table') || form;
    var mine = scope.querySelectorAll('input[name=id]');
    var ticked = scope.querySelectorAll('input[name=id]:checked').length;
    all.checked = ticked > 0 && ticked === mine.length;
    all.indeterminate = ticked > 0 && ticked < mine.length;
    all.disabled = mine.length === 0;
  });
  if (yarsBulkDlg(form, '')) {
    if (on.length === 0) yarsBulkReason(form, null);
    else yarsBulkHead(form);
  }
}
// Range select (K7): yarsRangeFrom is the row checkbox the user last
// clicked in a bulk list. yarsRange gives cb the state to and, with Shift
// (a Shift+click here, Shift+Space on a focused row in keys.js), every
// checkbox of the same table between the two the same state.
var yarsRangeFrom = null;
function yarsRange(cb, to) {
  var form = cb.closest('.fbulkform');
  if (!form) return;
  cb.checked = to;
  var from = yarsRangeFrom;
  if (from && from !== cb && from.isConnected) {
    var list = Array.prototype.slice.call((cb.closest('table') || form).querySelectorAll('input[name=id]'));
    var a = list.indexOf(from), b = list.indexOf(cb);
    if (a >= 0 && b >= 0) {
      list.slice(Math.min(a, b), Math.max(a, b) + 1).forEach(function (c) { if (!c.disabled) c.checked = to; });
    }
  }
  yarsRangeFrom = cb;
  yarsBulkSync(form);
}
document.addEventListener('click', function (evt) {
  var cb = evt.target;
  if (!cb.matches || !cb.matches('.fbulkform input[name=id]')) return;
  // the box has already flipped: its new state is the range's
  if (evt.shiftKey) yarsRange(cb, cb.checked);
  else yarsRangeFrom = cb;
});
function yarsBulkMenu(btn, open) {
  var menu = btn.parentNode.querySelector('.bmenu');
  if (!menu) return;
  menu.hidden = !open;
  btn.setAttribute('aria-expanded', open ? 'true' : 'false');
}
function yarsBulkCloseMenus(except) {
  document.querySelectorAll('.fbulk [data-bulk-menu][aria-expanded=true]').forEach(function (b) { if (b !== except) yarsBulkMenu(b, false); });
}
// yarsBulkDlg is the bar's reason dialog of the entry act (Withdraw has one of
// its own, data-for), or without act the one that is open.
function yarsBulkDlg(form, act) {
  if (!act) return form.querySelector('.bdlg:not([hidden])');
  return form.querySelector('.bdlg[data-for="' + act + '"]') || form.querySelector('.bdlg:not([data-for])');
}
function yarsBulkHead(form) {
  var dlg = yarsBulkDlg(form, '');
  if (!dlg) return;
  var n = form.querySelectorAll('input[name=id]:checked').length;
  var head = dlg.querySelector('[data-bulk-head]');
  if (head) head.textContent = (dlg.getAttribute('data-verb') || 'Return') + ' ' + n + (n === 1 ? ' finding' : ' findings');
}
// yarsBulkVerbs name the reason panel's action for each entry that needs a
// reason.
var yarsBulkVerbs = {'return': 'Return', 'withdraw': 'Withdraw', 'reopen': 'Revert', 'unreport': 'Revert'};
// yarsBulkReason closes the open reason panel and opens the one of a Return,
// Withdraw or Revert entry (item null: none); a panel's fields only go with
// the form while it is open. Withdraw starts at its type, which decides
// about Duplicate of (yarsDupField).
function yarsBulkReason(form, item) {
  var open = yarsBulkDlg(form, '');
  if (open) {
    open.hidden = true;
    open.querySelectorAll('select, textarea').forEach(function (f) { f.disabled = true; });
  }
  if (!item) return;
  var dlg = yarsBulkDlg(form, item.getAttribute('data-act'));
  if (!dlg) return;
  var go = dlg.querySelector('[data-bulk-go]');
  var verb = yarsBulkVerbs[item.getAttribute('data-act')] || 'Return';
  dlg.setAttribute('data-verb', verb);
  if (go) {
    go.value = item.getAttribute('data-act'); go.textContent = verb;
    // red for Return and Withdraw, secondary for a Revert (as on the bar)
    var red = verb !== 'Revert';
    go.classList.toggle('danger', red);
    go.classList.toggle('secondary', !red);
  }
  dlg.hidden = false;
  yarsBulkHead(form);
  var fields = dlg.querySelectorAll('select, textarea');
  fields.forEach(function (f) { f.disabled = false; });
  var type = dlg.querySelector('select[name=wtype]');
  if (type) yarsDupField(type);
  if (fields.length) fields[0].focus();
}
document.addEventListener('change', function (evt) {
  var form = evt.target.closest && evt.target.closest('.fbulkform');
  if (!form) return;
  if (evt.target.hasAttribute('data-pick-all')) {
    var to = evt.target.checked;
    (evt.target.closest('table') || form).querySelectorAll('input[name=id]').forEach(function (c) { c.checked = to; });
  }
  if (evt.target.matches('input[name=id], [data-pick-all]')) yarsBulkSync(form);
});
document.addEventListener('click', function (evt) {
  if (!evt.target.closest) return;
  var form = evt.target.closest('.fbulkform');
  var menuBtn = evt.target.closest('[data-bulk-menu]');
  yarsBulkCloseMenus(menuBtn || evt.target.closest('.bdd') && evt.target.closest('.bdd').querySelector('[data-bulk-menu]'));
  if (!form) return;
  if (menuBtn) { yarsBulkMenu(menuBtn, menuBtn.getAttribute('aria-expanded') !== 'true'); return; }
  var reason = evt.target.closest('[data-bulk-reason]');
  if (reason) { yarsBulkCloseMenus(null); yarsBulkReason(form, reason); return; }
  if (evt.target.closest('[data-bulk-cancel]')) { yarsBulkReason(form, null); return; }
  if (evt.target.closest('[data-bulk-clear]')) {
    form.querySelectorAll('input[name=id]').forEach(function (c) { c.checked = false; });
    form.querySelectorAll('tr.skip').forEach(function (tr) { tr.classList.remove('skip'); tr.removeAttribute('title'); });
    var sum = form.querySelector('.bsum');
    if (sum) sum.textContent = '';
    yarsBulkReason(form, null);
    yarsBulkSync(form);
  }
});
document.addEventListener('keydown', function (evt) {
  // Esc closes the topmost thing: an open dialog (Go to) is the browser's
  if (evt.key !== 'Escape' || evt.isComposing || document.querySelector('dialog[open]')) return;
  yarsBulkCloseMenus(null);
  document.querySelectorAll('.fbulkform').forEach(function (f) { yarsBulkReason(f, null); });
});
// Enter on a checkbox of a list (a bulk row, Select all, the bulk picker, an
// export pick) or of the workflow bar's reviewer picker, or on a metric of
// the CVSS editor, never submits its form: the browser's implicit
// submission would press the form's first enabled button, the first Set
// state entry, Assign all or Clear vector (keys.js presses the CVSS
// editor's Save instead).
document.addEventListener('keydown', function (evt) {
  // a CVSS metric: with Ctrl or Shift too
  if (evt.key === 'Enter' && evt.target.matches && evt.target.matches('.cvss-seg input[type=radio]')) { evt.preventDefault(); return; }
  // plain Enter only: Ctrl+Enter in the picker presses its Save (keys.js)
  if (evt.key === 'Enter' && !evt.ctrlKey && !evt.metaKey && evt.target.matches && evt.target.matches('.fbulkform input[type=checkbox], input[type=checkbox][data-nav], .picker input[type=checkbox]')) evt.preventDefault();
});
// While a run is out every bar button is disabled (hx-disabled-elt), so a
// double click sends one request; a refused run (403, 422: a toast, no swap)
// gets the bar's own enabling back.
document.addEventListener('htmx:afterRequest', function (evt) {
  var f = evt.detail.elt && evt.detail.elt.closest && evt.detail.elt.closest('.fbulkform');
  if (f && f.isConnected) setTimeout(function () { yarsBulkSync(f); }, 0);
});
document.addEventListener('htmx:load', function (evt) {
  var root = evt.detail.elt;
  if (!root.querySelectorAll) return;
  var forms = root.matches && root.matches('.fbulkform') ? [root] : root.querySelectorAll('.fbulkform');
  Array.prototype.forEach.call(forms, yarsBulkSync);
  // rows from Load more join the form already there
  var f = root.closest && root.closest('.fbulkform');
  if (f) yarsBulkSync(f);
});

/* ---------- Go to (Ctrl-K) ---------- */

// The palette searches findings as you type (htmx fills #goto-results);
// Up and Down move the selection, Enter opens it, Shift+Enter opens the
// Search page with the typed text, Esc closes.
function yarsGotoOpen() {
  var dlg = document.getElementById('goto');
  if (!dlg || !dlg.showModal || dlg.open) return;
  dlg.showModal();
  var btn = document.querySelector('[data-goto]');
  if (btn) btn.setAttribute('aria-expanded', 'true');
  var inp = dlg.querySelector('input[name=q]');
  if (inp) { inp.focus(); inp.select(); }
}
function yarsGotoMove(step) {
  var rows = Array.prototype.slice.call(document.querySelectorAll('#goto-results .res'));
  if (!rows.length) return;
  var i = rows.findIndex(function (r) { return r.classList.contains('sel'); });
  var next = Math.min(rows.length - 1, Math.max(0, i + step));
  yarsGotoSel(rows[next]);
  rows[next].scrollIntoView({block: 'nearest'});
}
// yarsGotoSel selects the row to of Go to's list: the class the page shows
// and aria-selected (the rows are options of a listbox) change together.
function yarsGotoSel(to) {
  document.querySelectorAll('#goto-results .res').forEach(function (r) {
    r.classList.toggle('sel', r === to); r.setAttribute('aria-selected', r === to ? 'true' : 'false');
  });
}
// yarsLetter is the key a shortcut is matched by: evt.key, so every Latin
// layout keeps its own letters (Dvorak, AZERTY). On a layout without Latin
// letters (Cyrillic, Greek) a letter key gives a character no shortcut
// names; it then counts as the Latin letter of its place (evt.code KeyA to
// KeyZ). Not with AltGr: there the character is what was meant.
function yarsLetter(evt) {
  var k = evt.key;
  if (k && k.length === 1 && k.charCodeAt(0) > 127 && /^Key[A-Z]$/.test(evt.code || '') &&
      !(evt.getModifierState && evt.getModifierState('AltGraph'))) return evt.code.charAt(3);
  return k;
}
document.addEventListener('keydown', function (evt) {
  var gk = yarsLetter(evt);
  if ((evt.ctrlKey || evt.metaKey) && !evt.altKey && (gk === 'k' || gk === 'K')) {
    evt.preventDefault();
    yarsGotoOpen();
    return;
  }
  var dlg = document.getElementById('goto');
  if (!dlg || !dlg.open) return;
  if (evt.key === 'ArrowDown' || evt.key === 'ArrowUp') {
    evt.preventDefault();
    yarsGotoMove(evt.key === 'ArrowDown' ? 1 : -1);
  } else if (evt.key === 'Enter') {
    if (evt.isComposing) return; // the Enter that ends an input method's composition
    var sel = dlg.querySelector('#goto-results .res.sel');
    var inp = dlg.querySelector('input[name=q]'), head = dlg.querySelector('#goto-results .gh');
    evt.preventDefault();
    if (evt.shiftKey) {
      var text = inp ? inp.value.trim() : '';
      window.location.href = text ? '/search?q=' + encodeURIComponent(text) : '/search';
      return;
    }
    // the list names the query it answers (data-q): typed on since, the
    // rows are an earlier query's and Enter opens none of them
    if (sel && inp && head && head.getAttribute('data-q') === inp.value) window.location.href = sel.getAttribute('href');
  }
});
document.addEventListener('click', function (evt) {
  if (!evt.target.closest) return;
  if (evt.target.closest('[data-goto]')) { yarsGotoOpen(); return; }
  var dlg = document.getElementById('goto');
  // a click on the backdrop (the dialog box itself, outside its content)
  if (dlg && dlg.open && evt.target === dlg) dlg.close();
});
document.addEventListener('mousemove', function (evt) {
  var r = evt.target.closest && evt.target.closest('#goto-results .res');
  if (r && !r.classList.contains('sel')) yarsGotoSel(r);
});
document.addEventListener('close', function (evt) {
  if (evt.target && evt.target.id === 'goto') {
    var btn = document.querySelector('[data-goto]');
    if (btn) btn.setAttribute('aria-expanded', 'false');
  }
}, true);

/* ---------- finding page ---------- */

// yarsFocusToggle gives focus back to the button that opened the form id
// (the form is hidden, so the field or Cancel that had focus is gone).
function yarsFocusToggle(id) {
  var t = document.querySelector('[aria-controls="' + id + '"]');
  if (t) t.focus();
}

// yarsDupField: a Withdraw form's Duplicate of is needed with the type
// Duplicate, and off and empty with any other.
function yarsDupField(type) {
  var dup = type.form && type.form.querySelector('select[name=wdup]');
  if (!dup) return;
  var on = type.value === 'duplicate';
  dup.disabled = !on;
  dup.required = on;
  if (!on) dup.value = '';
}
document.addEventListener('change', function (evt) {
  if (evt.target.name === 'wtype') yarsDupField(evt.target);
});

// Workflow bar: Return, Withdraw and Revert open their reason form under
// the bar (one at a time); Cancel closes it. A popover (details.pop) closes when
// another opens, on a click outside it, and on an entry of More that acts in
// the page (Rename); not on a click in a dialog over it (Discard changes?).
document.addEventListener('click', function (evt) {
  if (!evt.target.closest) return;
  var tog = evt.target.closest('[data-reason-toggle]');
  var cancel = evt.target.closest('[data-reason-cancel]');
  if (tog || cancel) {
    var id = tog ? tog.getAttribute('aria-controls') : cancel.getAttribute('data-reason-cancel');
    var bar = document.getElementById('workflow');
    if (!bar) return;
    var opening = !!tog && tog.getAttribute('aria-expanded') !== 'true';
    bar.querySelectorAll('.wfpanel').forEach(function (p) { p.hidden = !(opening && p.id === id); });
    bar.querySelectorAll('[data-reason-toggle]').forEach(function (b) {
      b.setAttribute('aria-expanded', opening && b.getAttribute('aria-controls') === id ? 'true' : 'false');
    });
    if (opening) {
      // Withdraw starts at its type (the browser may have kept one: a reload)
      var type = document.querySelector('#' + id + ' select[name=wtype]');
      if (type) yarsDupField(type);
      var first = type || document.querySelector('#' + id + ' textarea');
      if (first) first.focus();
    } else if (cancel) {
      yarsFocusToggle(id);
    }
    return;
  }
  if (evt.target.closest('dialog')) return;
  var inPop = evt.target.closest('details.pop');
  if (inPop && evt.target.closest('.pop.more .poplist button')) inPop = null;
  document.querySelectorAll('details.pop[open]').forEach(function (d) { if (d !== inPop) d.open = false; });
});

// Checks: Dismiss opens the violation's reason form under its row (one at
// a time); Cancel closes it.
document.addEventListener('click', function (evt) {
  if (!evt.target.closest) return;
  var tog = evt.target.closest('[data-dismiss-toggle]');
  var cancel = evt.target.closest('[data-dismiss-cancel]');
  if (!tog && !cancel) return;
  var panel = document.getElementById('checks');
  if (!panel) return;
  var id = tog ? tog.getAttribute('aria-controls') : cancel.getAttribute('data-dismiss-cancel');
  var opening = !!tog && tog.getAttribute('aria-expanded') !== 'true';
  panel.querySelectorAll('.dismissrow').forEach(function (r) { r.hidden = !(opening && r.id === id); });
  panel.querySelectorAll('[data-dismiss-toggle]').forEach(function (b) {
    b.setAttribute('aria-expanded', opening && b.getAttribute('aria-controls') === id ? 'true' : 'false');
  });
  if (opening) {
    var inp = document.querySelector('#' + id + ' input[name=reason]');
    if (inp) inp.focus();
  } else if (cancel) {
    yarsFocusToggle(id);
  }
});

// Rule bench (Run on engagement): a hit marked as a false positive is
// struck through and counted in the head.
document.addEventListener('change', function (evt) {
  var cb = evt.target;
  if (!cb.matches || !cb.matches('input[data-fp]')) return;
  var row = cb.closest('tr');
  if (row) row.classList.toggle('fp', cb.checked);
  var out = cb.closest('.benchout');
  var cnt = out && out.querySelector('[data-fp-count]');
  if (!cnt) return;
  var n = out.querySelectorAll('input[data-fp]:checked').length;
  cnt.textContent = n + (n === 1 ? ' false positive' : ' false positives');
});

// Section editor: Write | Split | Preview. The choice is remembered per
// browser; Split is the default.
function yarsEditorMode(editor, mode) {
  if (['write', 'split', 'preview'].indexOf(mode) < 0) return;
  editor.setAttribute('data-view', mode);
  var form = editor.closest('form');
  if (!form) return;
  form.querySelectorAll('[data-mode]').forEach(function (b) {
    b.setAttribute('aria-pressed', b.getAttribute('data-mode') === mode ? 'true' : 'false');
  });
}
document.addEventListener('click', function (evt) {
  var b = evt.target.closest && evt.target.closest('[data-mode]');
  if (b) {
    var form = b.closest('form');
    var ed = form && form.querySelector('.editor');
    if (!ed) return;
    var mode = b.getAttribute('data-mode');
    yarsEditorMode(ed, mode);
    try { localStorage.setItem('yars-editor-mode', mode); } catch (e) { /* not remembered */ }
    return;
  }
  var th = evt.target.closest && evt.target.closest('[data-theirs]');
  if (th) {
    var box = document.getElementById(th.getAttribute('data-theirs'));
    if (!box) return;
    box.hidden = !box.hidden;
    th.setAttribute('aria-pressed', box.hidden ? 'false' : 'true');
  }
});
document.addEventListener('htmx:load', function (evt) {
  var mode = null;
  try { mode = localStorage.getItem('yars-editor-mode'); } catch (e) { /* default */ }
  if (!mode) return;
  var root = evt.detail.elt;
  var eds = root.matches && root.matches('.editor') ? [root] : root.querySelectorAll ? root.querySelectorAll('.editor') : [];
  Array.prototype.forEach.call(eds, function (ed) { yarsEditorMode(ed, mode); });
});

// The text boxes of a section, the details and the CVSS reasons are as high as
// their text: only the page scrolls. The browser does that (field-sizing in
// style.css). For one that cannot, yarsGrow sets the text's height as the
// box's least one: in Split it still stretches to the preview beside it.
var yarsGrowing = '.editor textarea, .detail-field textarea, .reasons textarea';
var yarsGrows = !(window.CSS && CSS.supports && CSS.supports('field-sizing', 'content'));
function yarsGrow(ta) {
  if (!yarsGrows || !ta.matches || !ta.matches(yarsGrowing) || !ta.offsetWidth) return;
  var y = window.scrollY;
  ta.style.minHeight = '';
  ta.style.height = '0';
  var h = ta.scrollHeight + ta.offsetHeight - ta.clientHeight;
  ta.style.height = '';
  ta.style.minHeight = h + 'px';
  // the page was shorter for a moment
  if (window.scrollY !== y) window.scrollTo({top: y, behavior: 'instant'});
}
if (yarsGrows && window.ResizeObserver) {
  // a new box, and one with another width: the window, the chat, Split
  var yarsWidths = new ResizeObserver(function (all) {
    all.forEach(function (e) {
      if (e.target.yarsWide === e.target.offsetWidth) return;
      e.target.yarsWide = e.target.offsetWidth;
      yarsGrow(e.target);
    });
  });
  document.addEventListener('htmx:load', function (evt) {
    var root = evt.detail.elt;
    if (root.querySelectorAll) root.querySelectorAll(yarsGrowing).forEach(function (ta) { yarsWidths.observe(ta); });
  });
  // keyup: what a script put in (Insert)
  ['input', 'keyup'].forEach(function (n) {
    document.addEventListener(n, function (evt) { yarsGrow(evt.target); });
  });
}

// Unsaved-changes guard for editors (form[data-guard]): a text box differs
// from what the server sent (defaultValue), or a marked select does
// (yarsPicked), or the server returned the
// user's own text after a conflict (data-dirty), or the server says the
// form as drawn is not what is saved (data-unsaved: rows removed).
function yarsDirty(scope) {
  if ((scope.matches && scope.matches('form[data-guard][data-unsaved]')) || scope.querySelector('form[data-guard][data-unsaved]')) return true;
  // an input with no type is a text box too (the team board's new lead)
  return Array.prototype.some.call(scope.querySelectorAll('form[data-guard] textarea, form[data-guard] input[type=text], form[data-guard] input[type=date], form[data-guard] input:not([type])'), function (i) {
    return yarsChanged(i);
  }) || Array.prototype.some.call(scope.querySelectorAll('form[data-guard] select[data-draft]'), yarsPicked);
}
// yarsDirtyBeside: a guarded form other than f, which is being sent, holds
// something unsaved.
function yarsDirtyBeside(f) {
  return Array.prototype.some.call(document.querySelectorAll('form[data-guard]'), function (g) { return g !== f && yarsDirty(g); });
}
// yarsPicked: a select a draft keeps (data-draft: an asset's result) shows
// another choice than the server sent. One moved through with the keys has not
// chosen yet (data-keyed).
function yarsPicked(s) {
  var held = s.options[yarsSelectHeld(s)];
  return !!held && yarsDraftValue(s) !== held.value;
}
// yarsChanged: a text box holds something unsaved. One the server sent back
// (data-dirty: a conflict, a refused reply or new lead) does while any text is
// left in it; emptied (or refused empty) there is nothing to lose.
function yarsChanged(i) {
  return i.hasAttribute('data-dirty') ? i.value.trim() !== '' : i.value !== i.defaultValue;
}
// yarsLeaving: the page's own dialog already asked (a key that leaves the
// page, keys.js yarsPress; a plain form with unsaved text or an upload beside
// it; Back on the team board), so the browser's leave warning does not ask
// again
var yarsLeaving = false;
// Back to a page kept in the browser's cache: its text is there again, so
// leaving it warns again
window.addEventListener('pageshow', function () { yarsLeaving = false; });
window.addEventListener('beforeunload', function (evt) {
  if (yarsLeaving || !(yarsDirty(document) || yarsFilesOut())) return;
  evt.preventDefault();
  evt.returnValue = '';
  // no event tells that the person stayed; the timer runs once they have, and
  // the engagement picker shows this page's engagement again
  setTimeout(yarsPickerBack, 0);
});
// An editor's Cancel with unsaved text, and any hx-confirm (Clear vector,
// Take theirs), ask in the page's dialog; the request goes once confirmed.
document.addEventListener('htmx:confirm', function (evt) {
  if (yarsBoxWaits(evt.detail)) { evt.preventDefault(); return; }
  var el = evt.detail.elt;
  // More › Rename with the title editor open: no new editor (it would take
  // the typed text's place); the open one's box takes the focus
  if (el && el.id === 'rename') {
    var tb = document.querySelector('#fhead.editing input[name=title]');
    if (tb) { evt.preventDefault(); tb.focus(); return; }
  }
  var q = evt.detail.question, ok = el && el.textContent ? el.textContent.trim() : '';
  if (el && el.hasAttribute && el.hasAttribute('data-guard-cancel')) {
    var form = el.closest('form[data-guard]');
    if (form && yarsDirty(form.parentNode)) {
      q = 'Discard changes?';
      ok = 'Discard';
    }
  }
  // the team board's reply or new lead being typed: any request of the
  // user's that swaps the board (a filter, the search, another lead, Cancel,
  // n, Make finding, Dismiss, Set state, the severity) asks first, except
  // posting that text (a POST from the guarded form itself); a live refresh
  // waits instead (htmx:beforeSwap)
  var tg = evt.detail.target, live = evt.detail.triggeringEvent && String(evt.detail.triggeringEvent.type).indexOf('sse:') === 0;
  // every request of the user's passes here first: a question that was
  // cancelled is over
  if (!live) yarsBoardDiscard = null;
  if (!q && tg && tg.id === 'board' && !live && !(evt.detail.verb !== 'get' && el && el.closest && el.closest('form[data-guard]')) && yarsDirty(tg)) {
    q = 'Discard changes?';
    ok = 'Discard';
    yarsBoardDiscard = tg;
  }
  if (!q) return;
  evt.preventDefault();
  // asked while typing in the search box: the next key lands on Cancel
  var typing = evt.detail.triggeringEvent && evt.detail.triggeringEvent.type === 'input';
  // a picked severity shows its saved value again unless confirmed
  var sel = el && el.querySelector && el.tagName === 'FORM' ? el.querySelector('select[data-choose]') : null, chosen = sel ? sel.value : '';
  if (sel) yarsSelectReset(sel);
  yarsConfirm(q, ok, function () { if (sel) sel.value = chosen; evt.detail.issueRequest(true); }, typing);
});
// yarsBoardDiscard is the team board while its Discard changes? is asked.
// The request that follows is the confirmed one: the reply or new lead it
// discards is not offered again as a draft.
var yarsBoardDiscard = null;
document.addEventListener('htmx:beforeRequest', function (evt) {
  // a live refresh that comes while the question is open is not the answer
  var ev = evt.detail.requestConfig && evt.detail.requestConfig.triggeringEvent;
  if (ev && String(ev.type).indexOf('sse:') === 0) return;
  var b = yarsBoardDiscard;
  yarsBoardDiscard = null;
  if (b && evt.detail.target === b) Array.prototype.forEach.call(b.querySelectorAll('form[data-guard]'), yarsDraftDrop);
});

// yarsSelectReset shows a select's value as the server sent it: the option
// yarsSelectHeld finds.
function yarsSelectReset(s) { s.selectedIndex = yarsSelectHeld(s); }
function yarsSelectHeld(s) {
  for (var i = 0; i < s.options.length; i++) {
    if (s.options[i].defaultSelected) return i;
  }
  return 0;
}
// yarsTplBack: a template that was refused for a scan issue, or got no answer,
// is not its template: the select shows the one the draft takes. A lead's
// severity goes back the same way.
function yarsTplBack(evt) {
  var f = evt.detail.elt;
  if (f && f.matches && f.matches('form.sctpl, form.tbsev') && !evt.detail.successful) yarsSelectReset(f.querySelector('select'));
}
document.addEventListener('htmx:afterRequest', yarsTplBack);

/* ---------- section editor states ---------- */

// Unsaved: the editor's heading shows a dot while its text differs.
document.addEventListener('input', function (evt) {
  var form = evt.target.closest && evt.target.closest('form[data-guard]');
  if (form) form.classList.toggle('dirty', yarsDirty(form.parentNode));
});

/* ---------- order of the findings (Report tab) ---------- */

// yarsOrderMoved: row has a new place. The first row's up and the last one's
// down are off, the order is unsaved, and a focused button that went off hands
// the focus to the row's other one.
function yarsOrderMoved(row) {
  var form = row.closest('form'), at = document.activeElement;
  var rows = form.querySelectorAll('[data-order-row]');
  rows.forEach(function (r, i) {
    var b = r.querySelectorAll('[data-order-move]');
    b[0].disabled = i === 0;
    b[1].disabled = i === rows.length - 1;
  });
  if (row.contains(at) && at.disabled) row.querySelector('[data-order-move]:not([disabled])').focus({preventScroll: true});
  form.setAttribute('data-unsaved', '');
  var st = form.querySelector('[data-pstate]');
  st.textContent = st.title = 'Unsaved';
  st.classList.remove('error');
}
// yarsOrderSent: a Save or Reset is on its way. Its answer draws the panel
// anew, so no row moves until then: the move would be lost without a word.
function yarsOrderSent(row) { return row.closest('form').classList.contains('htmx-request'); }
// yarsOrderStep moves row one place. It is the neighbour that goes round it: a
// row taken out of the page would lose the focus.
function yarsOrderStep(row, up) {
  var next = up ? row.previousElementSibling : row.nextElementSibling;
  if (!next || yarsOrderSent(row)) return;
  row.parentNode.insertBefore(next, up ? row.nextElementSibling : row);
  yarsOrderMoved(row);
}
document.addEventListener('click', function (evt) {
  var b = evt.target.closest && evt.target.closest('[data-order-move]');
  if (b) yarsOrderStep(b.closest('[data-order-row]'), b.getAttribute('data-order-move') === '-1');
});
// Alt+Up and Alt+Down move the row the focus is in, held down too, with
// shortcuts on
document.addEventListener('keydown', function (evt) {
  if (yarsKeysOff() || !evt.altKey || evt.ctrlKey || evt.metaKey || evt.shiftKey || (evt.key !== 'ArrowUp' && evt.key !== 'ArrowDown')) return;
  var row = evt.target.closest && evt.target.closest('form[data-order] [data-order-row]');
  if (!row) return;
  evt.preventDefault();
  yarsOrderStep(row, evt.key === 'ArrowUp');
});
// A row is dragged by its ID (data-order-grip). Nothing moves until it is
// dropped: a line shows the place. yarsOrderDrag is the row, and the row whose
// place the pointer is at (over), null at the dragged row's own place.
var yarsOrderDrag = null;
function yarsOrderLine(over) {
  document.querySelectorAll('[data-order-row].dropabove, [data-order-row].dropbelow').forEach(function (r) { r.classList.remove('dropabove', 'dropbelow'); });
  if (over) over.row.classList.add(over.below ? 'dropbelow' : 'dropabove');
}
// yarsOrderAt is the place at the height y: above the first row whose middle
// is below it, else below the last.
function yarsOrderAt(row, y) {
  var rows = Array.prototype.slice.call(row.parentNode.querySelectorAll('[data-order-row]'));
  var i = rows.findIndex(function (r) { var b = r.getBoundingClientRect(); return y < b.top + b.height / 2; });
  if (i < 0) i = rows.length;
  var own = rows.indexOf(row);
  if (i === own || i === own + 1) return null;
  return i === rows.length ? {row: rows[i - 1], below: true} : {row: rows[i], below: false};
}
document.addEventListener('pointerdown', function (evt) {
  var grip = evt.button === 0 && evt.target.closest && evt.target.closest('[data-order-grip]');
  if (!grip) return;
  yarsOrderDrag = {row: grip.closest('[data-order-row]'), over: null};
  yarsOrderDrag.row.classList.add('dragged');
  grip.setPointerCapture(evt.pointerId);
});
document.addEventListener('pointermove', function (evt) {
  var d = yarsOrderDrag;
  if (!d) return;
  d.over = yarsOrderAt(d.row, evt.clientY);
  yarsOrderLine(d.over);
});
function yarsOrderDrop(evt) {
  var d = yarsOrderDrag;
  if (!d) return;
  yarsOrderDrag = null;
  d.row.classList.remove('dragged');
  yarsOrderLine(null);
  // a save's answer may have drawn the panel anew under the pointer
  if (evt.type !== 'pointerup' || !d.over || !d.row.isConnected || yarsOrderSent(d.row)) return;
  d.row.parentNode.insertBefore(d.row, d.over.below ? d.over.row.nextSibling : d.over.row);
  yarsOrderMoved(d.row);
}
document.addEventListener('pointerup', yarsOrderDrop);
document.addEventListener('pointercancel', yarsOrderDrop);

// Presence: an open editor tells the server every 20 s that it is still
// open, in a hidden tab too: the text is as open there. A hidden tab's
// timers run once a minute at most, so the server forgets an editor only
// after 150 s without a beat.
setInterval(function () {
  document.querySelectorAll('form[data-presence]').forEach(function (f) {
    fetch(f.getAttribute('data-presence'), {method: 'POST', credentials: 'same-origin', headers: {'HX-Request': 'true'}})
      .then(function (r) { if (r.status === 401) yarsExpired(); else if (r.ok) yarsExpiredSaid = false; })
      .catch(function () { /* offline: the next beat tries again */ });
  });
}, 20000);

// Drafts: what is typed in a guarded editor (form[data-guard]) is kept in
// this browser's localStorage under "yars-draft:<user>:<save URL>", a
// moment after the last key and at once when the session expired (an htmx
// request or a heartbeat got 401), so a closed or crashed tab loses nothing.
// The editor offers it back (Restore) when it is opened again. A draft is
// never sent anywhere but into the form it came from. The key names the
// account, so another account on this browser is never offered it; with no
// account there is no draft. A saved or cancelled editor drops its draft,
// Log out removes the account's drafts (an expired session does not: that
// is when a draft is written), and a draft older than 14 days goes at the
// next page load, whoever is signed in.
function yarsUser() { return document.documentElement.getAttribute('data-user') || ''; }
// yarsDraftKey is '' for an editor that keeps none (data-nodraft: the order of
// the findings holds no text of the user's, the contacts are personal data, the
// test accounts are the client's), so nothing is written, offered or dropped for
// it.
function yarsDraftKey(form) {
  if (form.hasAttribute('data-nodraft')) return '';
  var u = yarsUser(), to = form.getAttribute('hx-post') || '';
  return u && to ? 'yars-draft:' + u + ':' + to : '';
}
// yarsForget removes the entries whose key starts with prefix from
// localStorage, or from st (sessionStorage) when given.
function yarsForget(prefix, st) {
  try {
    st = st || localStorage;
    for (var i = st.length - 1; i >= 0; i--) {
      var k = st.key(i);
      if (k && k.indexOf(prefix) === 0) st.removeItem(k);
    }
  } catch (e) { /* no storage: nothing kept */ }
}
// Left by an earlier version: htmx's page snapshots (none are kept now:
// historyCacheSize 0) and drafts stored without an account ("yars-draft:"
// followed by the save URL's "/").
try { localStorage.removeItem('htmx-history-cache'); } catch (e) { /* no storage */ }
yarsForget('yars-draft:/');
// A draft is kept 14 days from the time it carries. Each page load removes
// the older ones of every account, so the draft of an account that never
// comes back to this browser does not stay for good.
var yarsDraftDays = 14;
function yarsDraftSweep() {
  try {
    for (var i = localStorage.length - 1; i >= 0; i--) {
      var k = localStorage.key(i);
      if (!k || k.indexOf('yars-draft:') !== 0) continue;
      var d = null;
      try { d = JSON.parse(localStorage.getItem(k)); } catch (e) { /* not a draft: goes */ }
      if (!d || typeof d.at !== 'number' || Date.now() - d.at > yarsDraftDays * 86400000) localStorage.removeItem(k);
    }
  } catch (e) { /* no storage: nothing kept */ }
}
yarsDraftSweep();
document.addEventListener('submit', function (evt) {
  // stopped: Discard changes? is asked first, and Cancel keeps the drafts
  if (evt.defaultPrevented || !evt.target.matches || !evt.target.matches('form[action="/logout"]')) return;
  try { localStorage.removeItem('htmx-history-cache'); } catch (e) { /* no storage */ }
  if (yarsUser()) yarsForget('yars-draft:' + yarsUser() + ':');
  yarsForget('yars-list:' + yarsUser() + ':', sessionStorage);
});

// Findings list: its filter, sort and search are in its address only. The
// list page keeps that query for this tab, account and engagement
// (sessionStorage "yars-list:<user>:<engagement>"), and the links that lead
// back to the list (data-list: the crumb, Findings in the top bar, the
// Findings tab, Cancel of a new finding or retest) get it on every other page. On the list itself they stay
// bare: a click there is the way to the whole list. Log out forgets them.
function yarsListKey(eng) { return 'yars-list:' + yarsUser() + ':' + eng; }
// yarsOnList: the engagement whose findings list this page is, else ''.
function yarsOnList() {
  var m = /^\/e\/([^\/]+)$/.exec(location.pathname);
  return m && document.getElementById('findings') ? m[1] : '';
}
function yarsListKeep() {
  var eng = yarsOnList();
  if (!eng) return;
  try {
    // offset and keep are a page of the list, not the list
    var q = new URLSearchParams(location.search);
    q.delete('offset');
    q.delete('keep');
    var s = q.toString();
    sessionStorage.setItem(yarsListKey(eng), s ? '?' + s : '');
  } catch (e) { /* not kept */ }
}
// the link's own path with the kept query: what is stored never becomes a
// path or another address
function yarsListLinks(root) {
  if (yarsOnList() || !root || !root.querySelectorAll) return;
  Array.prototype.forEach.call(root.querySelectorAll('a[data-list]'), function (a) {
    var s = null;
    try { s = sessionStorage.getItem(yarsListKey(a.getAttribute('data-list'))); } catch (e) { /* none kept */ }
    if (!s || s.charAt(0) !== '?') return;
    a.setAttribute('href', a.pathname + s);
  });
}
document.addEventListener('DOMContentLoaded', function () { yarsListKeep(); yarsListLinks(document); });
['htmx:pushedIntoHistory', 'htmx:replacedInHistory', 'htmx:historyRestore'].forEach(function (n) {
  document.addEventListener(n, yarsListKeep);
});
// the finding's head swaps itself on live events and brings the bare link
document.addEventListener('htmx:load', function (evt) { yarsListLinks(evt.detail.elt && evt.detail.elt.parentNode || document); });
// A draft is {at, f}: the time it was written and the form's fields by
// name. yarsDraftFields picks them by an allow-list: text boxes, the checked
// radio, and of the hidden fields only the bases (what the editor was opened
// with: restored later, the text is saved against them, so a colleague's
// newer value shows as a conflict) and those the template marks data-draft
// (the row count of the assets and Classification editors: without it the
// server draws no row of a restored draft). A select is kept only when so marked (the CVSS editor's
// severity, an asset's result). Never another kind of field, and never one named like a
// secret.
var yarsDraftSecret = /passw|passphrase|token|secret|api.?key/i;
function yarsDraftBase(name) { return name === 'base' || name.indexOf('base:') === 0; }
function yarsDraftFields(form) {
  return Array.prototype.filter.call(form.elements, function (el) {
    if (!el.name || el.disabled || yarsDraftSecret.test(el.name)) return false;
    if (el.tagName === 'TEXTAREA') return true;
    if (el.tagName === 'SELECT') return el.hasAttribute('data-draft');
    if (el.tagName !== 'INPUT') return false;
    if (el.type === 'hidden') return yarsDraftBase(el.name) || el.hasAttribute('data-draft');
    if (el.type === 'radio') return el.checked;
    return el.type === 'text'; // also an input without a type
  });
}
// yarsDraftValue is what a draft keeps of the field el: of a select moved
// through with the keys, the value the page holds, since the one it shows is
// not chosen yet.
function yarsDraftValue(el) {
  return el.hasAttribute('data-keyed') ? el.options[yarsSelectHeld(el)].value : el.value;
}
// yarsDraft reads the form's draft. One kept by an earlier version is the
// section editor's {text, base, at}; without a base it gets one that matches
// no text, so the conflict view decides.
function yarsDraft(form) {
  if (!yarsDraftKey(form)) return null;
  try {
    var d = JSON.parse(localStorage.getItem(yarsDraftKey(form)) || 'null');
    if (!d || typeof d.at !== 'number') return null;
    if (!d.f && typeof d.text === 'string') d.f = {body: d.text, base: typeof d.base === 'string' && d.base ? d.base : 'none'};
    return d.f && typeof d.f === 'object' ? d : null;
  } catch (e) { return null; }
}
// A draft larger than yarsDraftMax characters is not kept while typing (one
// written because the session expired or the account is held is:
// yarsDraftWrite), and an account keeps its yarsDraftKeep newest: the
// browser's storage is small and shared.
var yarsDraftMax = 200000;
var yarsDraftKeep = 20;
function yarsDraftTrim(prefix) {
  var all = [];
  for (var i = 0; i < localStorage.length; i++) {
    var k = localStorage.key(i);
    if (!k || k.indexOf(prefix) !== 0) continue;
    var at = 0;
    try { at = JSON.parse(localStorage.getItem(k)).at || 0; } catch (e) { /* not a draft: the first to go */ }
    all.push({k: k, at: at});
  }
  all.sort(function (a, b) { return b.at - a.at; });
  all.slice(yarsDraftKeep).forEach(function (d) { localStorage.removeItem(d.k); });
}
// yarsDraftWrite keeps the form's unsaved fields. A form that left the page
// (saved or cancelled meanwhile) writes nothing. any: of any size (the
// session expired or the account is held: the text cannot be saved now, and
// the server takes a section larger than the cap); the browser's own limit
// still holds.
function yarsDraftWrite(form, any) {
  var k = yarsDraftKey(form);
  if (!yarsUser() || !k || !form.isConnected || !yarsDirty(form)) return;
  var f = {};
  yarsDraftFields(form).forEach(function (el) { f[el.name] = yarsDraftValue(el); });
  var s = JSON.stringify({at: Date.now(), f: f});
  if (!any && s.length > yarsDraftMax) return;
  try {
    localStorage.setItem(k, s);
    yarsDraftTrim('yars-draft:' + yarsUser() + ':');
  } catch (e) { return; /* storage full or blocked: not kept */ }
  // what is typed now is the draft: an older one that was offered and not
  // taken is replaced, so its Restore goes (the slot stays)
  var b = form.querySelector('[data-draft-restore]');
  if (b) b.classList.add('invisible');
}
// yarsDraftDrop forgets the form's draft and its pending write.
function yarsDraftDrop(form) {
  clearTimeout(form.yarsDraftT);
  var k = yarsDraftKey(form);
  if (!k) return;
  try { localStorage.removeItem(k); } catch (e) { /* none kept */ }
}
// written a moment after the last key or choice in the form
var yarsDraftMs = 800;
function yarsDraftSoon(evt) {
  var form = evt.target.closest && evt.target.closest('form[data-guard]');
  if (!form) return;
  clearTimeout(form.yarsDraftT);
  form.yarsDraftT = setTimeout(function () { yarsDraftWrite(form); }, yarsDraftMs);
}
document.addEventListener('input', yarsDraftSoon);
document.addEventListener('change', yarsDraftSoon);
// yarsDraftDiffers: the draft holds a text or choice the form does not show.
function yarsDraftDiffers(form, d) {
  var cur = {};
  yarsDraftFields(form).forEach(function (el) { cur[el.name] = el.value; });
  return Object.keys(d.f).some(function (n) { return !yarsDraftBase(n) && d.f[n] !== cur[n]; });
}
// yarsDraftPut sets the form's fields from the draft (values only: a draft
// is text another script on this site could have written). The bases become
// the draft's own, not this editor's: the text was written over what they
// name. A base the draft lacks would save unchecked, so it gets one that
// matches nothing.
function yarsDraftPut(form, d) {
  Array.prototype.forEach.call(form.elements, function (el) {
    if (!el.name || yarsDraftSecret.test(el.name)) return;
    var v = d.f[el.name];
    if (el.type === 'hidden') {
      if (yarsDraftBase(el.name)) el.value = typeof v === 'string' && v ? v : 'none';
      return;
    }
    if (typeof v !== 'string') return;
    if (el.type === 'radio') { el.checked = el.value === v; return; }
    if (el.tagName === 'TEXTAREA' || el.type === 'text') { el.value = v; el.setAttribute('data-dirty', ''); yarsGrow(el); }
  });
}
// A 401 nobody asked for (a poll, a presence beat) shows the toast once per
// expiry: a page that polls gets one for each of its live parts every 30 s.
// An answered request (a login in another tab) ends the expiry, so a later
// one is said again. A request the user sent (own) says it again unless the
// toast still shows: the first one may have gone unseen in a hidden tab.
var yarsExpiredSaid = false, yarsExpiredToast = null;
function yarsExpired(own) {
  document.querySelectorAll('form[data-guard]').forEach(function (form) {
    if (!yarsDirty(form)) return;
    yarsDraftWrite(form, true);
    var st = form.querySelector('[data-pstate]');
    if (st) { st.textContent = 'Session expired · not saved'; st.classList.add('error'); }
  });
  var shown = yarsExpiredToast && yarsExpiredToast.isConnected;
  if (own ? shown : yarsExpiredSaid) return;
  yarsExpiredSaid = true;
  yarsExpiredToast = yarsToast('Session expired', true);
}
document.addEventListener('htmx:afterRequest', function (evt) {
  var x = evt.detail.xhr;
  if (x && x.status >= 200 && x.status < 400) yarsExpiredSaid = yarsHeldSaid = false;
  if (x && x.status) yarsLostSaid = false;
});
// An account that has to do something first (set up two-factor login, a new
// password) gets 403 and HX-Redirect for every htmx request, and htmx leaves
// the page for it, whatever sent the request. Only a request of the user's own
// may do that, and only while nothing unsaved is on the page. Else the page
// stays: the text is kept as a draft and the toast says what is to be done. It
// repeats as "Session expired" does.
document.addEventListener('htmx:beforeOnLoad', function (evt) {
  var x = evt.detail.xhr;
  if (!x || x.status !== 403 || !x.getResponseHeader('HX-Redirect')) return;
  var own = yarsOwn(evt.detail);
  if (own && !yarsDirty(document) && !yarsFilesOut()) return;
  evt.preventDefault();
  yarsHeld(own, x.responseText.trim());
});
var yarsHeldSaid = false, yarsHeldToast = null;
function yarsHeld(own, text) {
  document.querySelectorAll('form[data-guard]').forEach(function (form) {
    if (!yarsDirty(form)) return;
    yarsDraftWrite(form, true);
    var st = form.querySelector('[data-pstate]');
    if (st) { st.textContent = 'Not saved'; st.classList.add('error'); }
  });
  var shown = yarsHeldToast && yarsHeldToast.isConnected;
  if (own ? shown : yarsHeldSaid) return;
  yarsHeldSaid = true;
  yarsHeldToast = yarsToast(text, true);
}
function yarsDraftOffer(root) {
  var forms = root.matches && root.matches('form[data-guard]') ? [root] : root.querySelectorAll ? root.querySelectorAll('form[data-guard]') : [];
  Array.prototype.forEach.call(forms, function (form) {
    form.classList.toggle('dirty', yarsDirty(form.parentNode));
    // drawn again with unsaved rows (a CVSS choice, Add row, a restored
    // draft): what it shows is the draft now
    if (form.hasAttribute('data-unsaved')) { yarsDraftWrite(form); return; }
    var btn = form.querySelector('[data-draft-restore]');
    var d = btn && yarsDraft(form);
    if (!d || !yarsDraftDiffers(form, d)) return;
    // the button keeps its place in the footer: shown, nothing moves
    btn.classList.remove('invisible');
    var st = form.querySelector('[data-pstate]');
    if (st && !st.textContent) st.textContent = 'Draft ' + new Date(d.at).toTimeString().slice(0, 5);
  });
}
document.addEventListener('htmx:load', function (evt) { yarsDraftOffer(evt.detail.elt); });
// yarsDraftOffered: the form still offers its draft (Restore shown), not
// taken and with nothing typed over it. Such a draft goes only when it is
// typed over, or on the form's own 2xx or Cancel.
function yarsDraftOffered(form) {
  var b = form.querySelector('[data-draft-restore]');
  return !!b && !b.classList.contains('invisible') && !yarsDirty(form);
}
document.addEventListener('click', function (evt) {
  var b = evt.target.closest && evt.target.closest('[data-draft-restore]');
  if (!b) return;
  var form = b.closest('form');
  var d = form && yarsDraft(form);
  if (!d) return;
  // an editor the server draws (CVSS: the score follows the choices; assets,
  // Classification: a draft may hold more rows than are shown) is drawn again
  // from the draft's fields, bases included; nothing is saved by that
  var via = form.getAttribute('data-draft-via');
  if (via && window.htmx) {
    var vals = {op: 'draw'};
    Object.keys(d.f).forEach(function (n) { if (!yarsDraftSecret.test(n) && typeof d.f[n] === 'string') vals[n] = d.f[n]; });
    htmx.ajax('POST', via, {event: evt, target: form.getAttribute('hx-target'), swap: 'outerHTML', values: vals});
    return;
  }
  yarsDraftPut(form, d);
  form.classList.add('dirty');
  b.classList.add('invisible');
  var ta = form.querySelector('textarea[name=body]');
  if (ta && window.htmx) htmx.trigger(ta, 'keyup');
});
// a saved or cancelled editor drops its draft. The editor is swapped out by
// then, so htmx fires afterRequest on an ancestor: the key rides on the xhr.
// A conflict (409) or a refused text (400) is swapped in and is no error to
// htmx, but the text is still unsaved: only a 2xx answer drops the draft.
document.addEventListener('htmx:beforeRequest', function (evt) {
  var el = evt.detail.elt;
  if (!el || !el.matches || !evt.detail.xhr) return;
  // Save all: the drafts of every editor it sends, but not one an editor
  // still offers (it saves nothing of it)
  if (el.id === 'save-all') {
    evt.detail.xhr.yarsSaveAll = true;
    var forms = yarsSaveAllForms(el);
    forms.forEach(function (form) { clearTimeout(form.yarsDraftT); });
    evt.detail.xhr.yarsDraftKeys = forms.filter(function (form) { return !yarsDraftOffered(form); }).map(yarsDraftKey);
    return;
  }
  var form = el.matches('form[data-guard]') ? el : el.hasAttribute('data-guard-cancel') ? el.closest('form[data-guard]') : null;
  if (!form) return;
  // no write is pending while the answer is out: one that fired after a
  // 2xx would put the draft back
  clearTimeout(form.yarsDraftT);
  evt.detail.xhr.yarsDraftKey = yarsDraftKey(form);
});
document.addEventListener('htmx:afterRequest', function (evt) {
  var x = evt.detail.xhr;
  var keys = x ? [x.yarsDraftKey].concat(x.yarsDraftKeys || []).filter(Boolean) : [];
  if (!keys.length || x.status < 200 || x.status > 299) return;
  keys.forEach(function (k) {
    try { localStorage.removeItem(k); } catch (e) { /* none kept */ }
  });
});

// More › Save all (Ctrl+Shift+S) sends every editor open on the finding
// page in one request: each form's fields under its part's key (the form's
// save address after the finding's: title, details, assets, cvss, refs,
// s/<section>), the keys in part. The answer swaps nothing in the button's
// place: the closed panels (or the refused editors) come out of band.
// Nothing open: nothing is sent. A section in conflict is not sent: its
// Save waits for Keep mine or Take theirs, as Ctrl+S does.
function yarsSaveAllForms(btn) {
  var base = (btn.getAttribute('hx-post') || '').replace(/save-all$/, '');
  return Array.prototype.filter.call(document.querySelectorAll('form#fhead.editing, .finding-main [data-kpanel].editing:not(.conflict) form[data-guard]'), function (form) {
    var to = form.getAttribute('hx-post') || '';
    return base && to.indexOf(base) === 0 && to.length > base.length;
  });
}
document.addEventListener('htmx:configRequest', function (evt) {
  var btn = evt.detail.elt;
  if (!btn || btn.id !== 'save-all') return;
  var forms = yarsSaveAllForms(btn);
  if (!forms.length) { evt.preventDefault(); return; }
  var base = btn.getAttribute('hx-post').replace(/save-all$/, '');
  forms.forEach(function (form) {
    var part = form.getAttribute('hx-post').slice(base.length);
    evt.detail.formData.append('part', part);
    yarsUnkeyed(form);
    new FormData(form).forEach(function (v, k) {
      evt.detail.formData.append(part + '/' + k, v);
    });
  });
});
// A refused Save all (400, 409) brings back the refused editors only, and
// the Details, assets, CVSS and Classification editors have no autofocus, so
// one may come back out of view with nothing on screen changed: the first
// refused editor (top down) takes the focus on its first field, scrolled into
// view, as a single editor's refusal is where the user is.
document.addEventListener('htmx:afterSwap', function (evt) {
  var x = evt.detail.xhr, el = evt.target;
  if (!x || !x.yarsSaveAll || !el || !el.matches || !el.matches('#fhead.editing, [data-kpanel].editing')) return;
  (x.yarsRefused = x.yarsRefused || []).push(el);
});
document.addEventListener('htmx:afterSettle', function (evt) {
  var x = evt.detail.xhr;
  if (!x || !x.yarsRefused || x.yarsRefusedSeen) return;
  x.yarsRefusedSeen = true;
  var ed = Array.prototype.filter.call(document.querySelectorAll('#fhead.editing, .finding-main [data-kpanel].editing'), function (ed) {
    return x.yarsRefused.indexOf(ed) >= 0;
  })[0];
  var f = ed && (ed.querySelector('[autofocus]') || ed.querySelector('textarea, input:not([type=hidden]), select'));
  if (f) f.focus();
});

// More › Edit all (Shift+E) opens every editor of the finding that is
// closed: the title's (Rename) and each panel's (its Edit); one already
// open stays as it is. The selected panel stays where it is on screen, and
// without one the page does: the answers' autofocus
// goes (their requests are marked), and a field on screen takes the focus
// without scrolling, once every answer is in: the selected panel's editor's
// first field, else the first editor's (the title's, else the topmost
// panel's) on screen. With none on screen the focus stays where it was: no
// key goes into a box out of view.
var yarsAllOpening = false, yarsAllFrom = null, yarsAllTop = null, yarsAllLeft = 0;
function yarsEditAll() {
  var btns = [];
  yarsAllLeft = 0;
  yarsAllFrom = document.activeElement;
  var at = document.querySelector('.finding-main [data-kpanel][data-sel]');
  yarsAllTop = at && yarsOnScreen(at) ? at.getBoundingClientRect().top : null;
  var ren = document.getElementById('rename');
  if (ren && !ren.disabled && ren.hasAttribute('hx-get') && !document.querySelector('#fhead.editing')) btns.push(ren);
  Array.prototype.forEach.call(document.querySelectorAll('.finding-main [data-kpanel]:not(.editing) button[aria-keyshortcuts~="E"]:not(:disabled)'), function (b) {
    btns.push(b);
  });
  yarsAllOpening = true;
  try {
    btns.forEach(function (b) { b.click(); });
  } finally {
    yarsAllOpening = false;
  }
}
document.addEventListener('click', function (evt) {
  var b = evt.target.closest && evt.target.closest('#edit-all');
  if (b && !b.disabled) yarsEditAll();
});
document.addEventListener('htmx:beforeRequest', function (evt) {
  if (!yarsAllOpening || !evt.detail.xhr) return;
  evt.detail.xhr.yarsAll = true;
  yarsAllLeft++;
});
// before the swap: once an element with autofocus is in the page the browser
// focuses it and scrolls there, also when the attribute is gone by then. Only
// in the tags, and not in a quoted value: a < of a text is escaped
document.addEventListener('htmx:beforeSwap', function (evt) {
  var x = evt.detail.xhr;
  if (!x || !x.yarsAll) return;
  evt.detail.serverResponse = evt.detail.serverResponse.replace(/<[^>]*>/g, function (tag) {
    return tag.replace(/("[^"]*")|\sautofocus(?=[\s>])/g, function (m, quoted) { return quoted || ''; });
  });
});
// yarsOnScreen: el's top line is on screen, below the sticky top bar
function yarsOnScreen(el) {
  var r = el.getBoundingClientRect();
  var bar = document.querySelector('.topbar');
  var top = bar ? bar.getBoundingClientRect().bottom : 0;
  return r.height > 0 && r.top >= top && r.top + Math.min(r.height, 24) <= window.innerHeight;
}
// an answer is in when it is settled; one that swaps nothing (no answer, an
// error) when its request ends
document.addEventListener('htmx:afterSettle', yarsAllIn);
document.addEventListener('htmx:afterRequest', function (evt) { if (!evt.detail.successful) yarsAllIn(evt); });
function yarsAllIn(evt) {
  var x = evt.detail.xhr;
  if (!x || !x.yarsAll) return;
  x.yarsAll = false; // each counts once
  if (--yarsAllLeft > 0) return;
  // not after the user moved the focus meanwhile
  var a = document.activeElement;
  if (a && a !== document.body && a !== yarsAllFrom) return;
  // the selected panel by its id: a swapped one gets its mark back later
  var sel = yarsSelected();
  if (sel && !sel.matches('.finding-main .editing')) sel = null;
  // the editors above it opened too: it stays where it was
  if (sel && yarsAllTop !== null) window.scrollBy({top: sel.getBoundingClientRect().top - yarsAllTop, behavior: 'instant'});
  var eds = (sel ? [sel] : []).concat(Array.prototype.slice.call(document.querySelectorAll('#fhead.editing, .finding-main [data-kpanel].editing')));
  for (var i = 0; i < eds.length; i++) {
    var f = eds[i].querySelector('textarea, input:not([type=hidden]), select');
    if (f && yarsOnScreen(f)) { f.focus({preventScroll: true}); return; }
  }
}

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
// below the line of the caret, and the caret stays where it is.
function yarsInsert(form, text, late) {
  var ta = form && form.querySelector('textarea[name=body]');
  if (!ta) return;
  var from = ta.selectionStart || 0, to = ta.selectionEnd || 0, v = ta.value;
  var typing = late && ta.yarsTyping;
  var s = late ? to : from, e = to;
  if (typing) s = e = v.indexOf('\n', to) + 1 || v.length; // the next line, or the end
  if (ta.yarsAfter && ta.yarsAfter.v === v) s = e = ta.yarsAfter.at;
  var pre = s > 0 && v.charAt(s - 1) !== '\n' || typing && s === to ? '\n' : '';
  ta.value = v.slice(0, s) + pre + text + '\n' + v.slice(e);
  var end = s + pre.length + text.length + 1;
  var keep = late && (typing || from < to) && s >= to;
  ta.setSelectionRange(keep ? from : end, keep ? to : end);
  ta.yarsAfter = {v: ta.value, at: end};
  var at = document.activeElement;
  // the page stays at the file: the caret can be a long text away from it
  if (!late || !at || at === document.body) ta.focus({preventScroll: true});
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
// yarsFilesStop ends is rejected with yarsStopped.
var yarsPosts = [];
var yarsStopped = new Error('stopped');
function yarsPost(url, fd, progress) {
  return new Promise(function (resolve, reject) {
    var x = new XMLHttpRequest();
    var end = function () {
      yarsPosts = yarsPosts.filter(function (o) { return o !== x; });
      if (progress) progress(null);
    };
    x.open('POST', url);
    x.setRequestHeader('HX-Request', 'true');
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
  return yarsPost(url, fd, yarsPercent(host, blob.size, save)).then(function (r) {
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
// Times: the server writes each as <time datetime="…Z" data-t="shape"> with
// a UTC text; here the text becomes the same shape in the viewer's zone, at
// load and after every swap. The shapes are written by hand, zero-padded,
// so a column is as wide as the server drew it whatever the browser's
// language is.
var YARS_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function yarsPad(n) { return n < 10 ? '0' + n : String(n); }
function yarsTimeText(d, shape, now) {
  var day = d.getFullYear() + '-' + yarsPad(d.getMonth() + 1) + '-' + yarsPad(d.getDate());
  var clock = yarsPad(d.getHours()) + ':' + yarsPad(d.getMinutes());
  var short = yarsPad(d.getDate()) + ' ' + YARS_MONTHS[d.getMonth()];
  // "today" is the viewer's day
  var today = d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate();
  if (shape === 'day') return day;
  if (shape === 'clock') return clock;
  if (shape === 'today') return today ? clock : short;
  if (shape === 'todayfull') return today ? clock : short + ' ' + clock;
  return day + ' ' + clock;
}
function yarsTimes(root) {
  if (!root || !root.querySelectorAll) return;
  var now = new Date();
  var list = Array.prototype.slice.call(root.querySelectorAll('time[data-t]'));
  if (root.matches && root.matches('time[data-t]')) list.push(root);
  list.forEach(function (el) {
    var d = new Date(el.getAttribute('datetime'));
    if (isNaN(d.getTime())) return; // not a time: the server's text stays
    el.textContent = yarsTimeText(d, el.getAttribute('data-t'), now);
  });
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { yarsTimes(document); });
else yarsTimes(document);
document.addEventListener('htmx:load', function (evt) { yarsTimes(evt.detail.elt || document); });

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

// Destinations: Marks reported follows the kind of destination. A service
// (jira, or confluence with an address) marks and a file does not, until the
// box is changed; the hidden mark_for says which kind the box stands for
// (the server does the same for a form saved without this script).
function yarsDestKind(evt) {
  var form = evt.target.closest && evt.target.closest('form.destform');
  if (!form || !evt.target.matches('[name=type], [name=base_url]')) return;
  var e = form.elements, type = e.type.value;
  var kind = type === 'jira' || (type === 'confluence' && e.base_url.value.trim() !== '') ? 'service' : 'file';
  if (!e.mark_for || !e.mark_reported || e.mark_for.value === kind) return;
  e.mark_for.value = kind;
  e.mark_reported.checked = kind === 'service';
}
document.addEventListener('change', yarsDestKind);
document.addEventListener('input', yarsDestKind);
