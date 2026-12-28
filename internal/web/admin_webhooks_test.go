package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/webhook"
)

type hookSink struct {
	mu    sync.Mutex
	codes []int
	got   []string
	sigs  []string
	ts    []int64  // X-YARS-Timestamp
	evs   []string // X-YARS-Event
}

func (h *hookSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.got = append(h.got, string(b))
	h.sigs = append(h.sigs, r.Header.Get("X-YARS-Signature"))
	ts, _ := strconv.ParseInt(r.Header.Get("X-YARS-Timestamp"), 10, 64)
	h.ts = append(h.ts, ts)
	h.evs = append(h.evs, r.Header.Get("X-YARS-Event"))
	code := 200
	if len(h.codes) > 0 {
		code, h.codes = h.codes[0], h.codes[1:]
	}
	h.mu.Unlock()
	w.WriteHeader(code)
}

// Sending to a destination is an export.sent event; marking the finding
// reported on the way is a status change. Downloads send nothing.
func TestExportSentEvent(t *testing.T) {
	e := setupSerial(t)
	e.toComplete(t)
	e.exporters(t, fakePandoc)
	var mu sync.Mutex
	var got []store.Event
	e.srv.Store.OnEvent(func(ev store.Event) { mu.Lock(); got = append(got, ev); mu.Unlock() })
	e.made(t, "alice", "dest", "docx")
	mu.Lock()
	defer mu.Unlock()
	var kinds []string
	for _, ev := range got {
		kinds = append(kinds, ev.Kind)
	}
	if strings.Join(kinds, ",") != "finding.status_changed,export.sent" {
		t.Fatalf("events %v", kinds)
	}
	if ex := got[1]; ex.Destination != "docx" || !ex.OK || ex.Actor != "alice" || len(ex.Findings) != 1 || ex.Findings[0] != "F-001" {
		t.Fatalf("%+v", ex)
	}
	if st := got[0]; st.Action != "report" || st.To != "reported" || st.Destination == "" {
		t.Fatalf("%+v", st)
	}
}

// A webhook switched off after failed deliveries: the admins get a notice
// that names the host only and leads to the webhooks page, and the page says
// why it is off.
func TestWebhookOffNotice(t *testing.T) {
	e := setup(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }))
	defer srv.Close()
	var mu sync.Mutex
	now := time.Now()
	e.srv.Webhooks.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	rec := e.do(t, "dora", "POST", "/admin/webhooks", url.Values{"url": {srv.URL + "/zqhook7f3kq?key=zqkey7f3kq"}, "event": {"chat.posted"}, "all": {"1"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("create %d", rec.Code)
	}
	d := e.srv.Store.DB()
	hooks, _ := d.Webhooks()
	id := strconv.FormatInt(hooks[0].ID, 10)
	for range webhook.DisableAfter {
		if rec := e.do(t, "bob", "POST", "/e/acme/f/001/chat", url.Values{"text": {"hello"}}, map[string]string{"HX-Request": "true"}); rec.Code >= 300 {
			t.Fatalf("chat %d", rec.Code)
		}
		for range webhook.MaxTries {
			if _, err := e.srv.Webhooks.RunDue(); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			now = now.Add(2 * time.Hour)
			mu.Unlock()
		}
	}
	if h, _, _ := d.WebhookByID(hooks[0].ID); h.Enabled {
		t.Fatalf("still enabled: %+v", h)
	}
	l, _ := d.Notifications("dora", 10)
	if len(l) != 1 || l[0].Event != "webhook" || l[0].Title != strings.TrimPrefix(srv.URL, "http://") || l[0].Actor != "yars" || l[0].Eng != "" {
		t.Fatalf("dora's notices %+v", l)
	}
	if l, _ := d.Notifications("bob", 10); len(l) != 0 {
		t.Fatalf("bob is no admin and was told: %+v", l)
	}
	b := e.do(t, "dora", "GET", "/notifications", nil, nil).Body.String()
	if !strings.Contains(b, "Webhook off") || !strings.Contains(b, "5 deliveries given up in a row") || strings.Contains(b, "zq") || strings.Contains(b, " ·  · ") {
		t.Fatalf("notifications page:\n%s", b)
	}
	if b := e.do(t, "dora", "GET", "/inbox", nil, nil).Body.String(); !strings.Contains(b, "Webhook off") || strings.Contains(b, "zq") {
		t.Fatal("the inbox lacks the notice")
	}
	rec = e.do(t, "dora", "POST", "/notifications/"+strconv.FormatInt(l[0].ID, 10), url.Values{}, nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/admin/webhooks?hook="+id {
		t.Fatalf("open %d %q", rec.Code, rec.Header().Get("Location"))
	}
	b = e.do(t, "dora", "GET", "/admin/webhooks?hook="+id, nil, nil).Body.String()
	if !strings.Contains(b, `title="Off after 5 failed deliveries"`) || !strings.Contains(b, ">"+strconv.Itoa(webhook.MaxTries)+"/"+strconv.Itoa(webhook.MaxTries)+"<") {
		t.Fatal("the webhooks page does not say why it is off")
	}
	// Enable starts the count again
	e.do(t, "dora", "POST", "/admin/webhooks/"+id+"/toggle", url.Values{"on": {"1"}}, nil)
	if h, _, _ := d.WebhookByID(hooks[0].ID); !h.Enabled || h.Failures != 0 {
		t.Fatalf("after Enable: %+v", h)
	}
}

// The switch sends the state it is pressed for: from a page that is older than
// another admin's press, Off leaves the webhook off and On leaves it on. A
// press that changes nothing writes no line and keeps the count of failures.
func TestWebhookSwitchOfAnOldPage(t *testing.T) {
	e := setup(t)
	hid, _ := e.hookWith(t, "https://hooks.example")
	d := e.srv.Store.DB()
	path := "/admin/webhooks/" + strconv.FormatInt(hid, 10) + "/toggle"
	page := func() string {
		t.Helper()
		return between(e.do(t, "dora", "GET", "/admin/webhooks", nil, nil).Body.String(), `action="`+path+`"`, "</form>")
	}
	press := func(form url.Values) {
		t.Helper()
		if rec := e.do(t, "dora", "POST", path, form, nil); rec.Code != http.StatusSeeOther {
			t.Errorf("the switch: %d", rec.Code)
		}
	}
	is := func(when string, on bool, failures, lines int) {
		t.Helper()
		var n int
		err := d.QueryRow("SELECT count(*) FROM audit WHERE action IN ('webhook.enable', 'webhook.disable')").Scan(&n)
		h, _, herr := d.WebhookByID(hid)
		if err != nil || herr != nil || h.Enabled != on || h.Failures != failures || n != lines {
			t.Errorf("%s: on %v, %d failures, %d audit lines, want %v, %d, %d (%v %v)", when, h.Enabled, h.Failures, n, on, failures, lines, err, herr)
		}
	}
	old := url.Values{"on": {valueOf(page(), "on")}}
	press(old)
	is("Off", false, 0, 1)
	press(old)
	is("Off again, from the old page", false, 0, 1)

	old = url.Values{"on": {valueOf(page(), "on")}}
	press(old)
	is("On", true, 0, 2)
	if _, err := d.Exec("UPDATE webhooks SET failures = 3"); err != nil {
		t.Fatal(err)
	}
	press(old)
	is("On again, from the old page", true, 3, 2)

	// a page from before an upgrade does not say which: off, as the switch of a rule
	press(nil)
	is("a press that names no state", false, 3, 3)
	press(nil)
	is("another one", false, 3, 3)
}

// A webhook changed while its form was open, by another admin or switched off
// by the server: Save writes nothing over it, neither the old address nor the
// old switch. What was typed stays, and a second Save goes through.
func TestWebhookSaveStale(t *testing.T) {
	e := setup(t)
	hid, _ := e.hookWith(t, "https://hooks.example")
	d := e.srv.Store.DB()
	id := strconv.FormatInt(hid, 10)
	form := func(rec *httptest.ResponseRecorder) string {
		return between(rec.Body.String(), `<form class="hookform flush"`, "</form>")
	}
	open := func() string {
		t.Helper()
		return valueOf(form(e.do(t, "dora", "GET", "/admin/webhooks?edit="+id, nil, nil)), "base")
	}
	save := func(base, to string) (int, string) {
		t.Helper()
		rec := e.do(t, "dora", "POST", "/admin/webhooks/"+id, url.Values{"base": {base}, "url": {to}, "event": {"export.sent"}, "all": {"1"}, "enabled": {"1"}}, nil)
		return rec.Code, form(rec)
	}
	is := func(when, to string, on bool) {
		t.Helper()
		if h, _, err := d.WebhookByID(hid); err != nil || h.URL != to || h.Enabled != on {
			t.Errorf("%s: %s, on %v, want %s, %v (%v)", when, h.URL, h.Enabled, to, on, err)
		}
	}
	const stale = "The webhook changed since you read it"

	old := open()
	if code, _ := save(old, "https://hooks.example/new"); code != http.StatusSeeOther {
		t.Fatalf("the other admin's save: %d", code)
	}
	code, p := save(old, "https://hooks.example/typed")
	is("a save of the old page", "https://hooks.example/new", true)
	if code != http.StatusConflict {
		t.Fatalf("a save of the old page: %d", code)
	}
	wantAll(t, "the refused form", p, " data-unsaved", `title="`+stale+`">`+stale+`</span>`, `value="https://hooks.example/typed"`,
		`value="export.sent" checked`, `name="all" value="1" checked`)
	if now := open(); now == old || valueOf(p, "base") != now {
		t.Errorf("the refused form is on %q, the page now on %q", valueOf(p, "base"), now)
	}
	// an address that is refused does not make the page a newer one
	if code, bad := save(old, "ftp://x"); code != http.StatusBadRequest || valueOf(bad, "base") != old {
		t.Errorf("a refused address: %d, on %q, want %q", code, valueOf(bad, "base"), old)
	}
	// nor is a page without a base taken for a new one: it was opened before an upgrade
	if code, _ := save("", "https://hooks.example/typed"); code != http.StatusConflict {
		t.Errorf("a save without a base: %d", code)
	}
	is("after the refusals", "https://hooks.example/new", true)
	if code, _ := save(valueOf(p, "base"), "https://hooks.example/typed"); code != http.StatusSeeOther {
		t.Errorf("the second save: %d", code)
	}
	is("the second save", "https://hooks.example/typed", true)

	// the server switches it off after failed deliveries
	old = open()
	if err := d.SetWebhookEnabled(hid, false); err != nil {
		t.Fatal(err)
	}
	if code, _ := save(old, "https://hooks.example/typed"); code != http.StatusConflict {
		t.Errorf("a save of a page from before it was switched off: %d", code)
	}
	is("a save of a page from before it was switched off", "https://hooks.example/typed", false)

	// a delivery that failed or a new secret is no change of what the form has
	old = open()
	if _, err := d.Exec("UPDATE webhooks SET failures = 3, last4 = 'abcd'"); err != nil {
		t.Fatal(err)
	}
	if code, _ := save(old, "https://hooks.example/typed"); code != http.StatusSeeOther {
		t.Errorf("a save after a failed delivery: %d", code)
	}
}

func TestAdminWebhooks(t *testing.T) {
	e := setup(t)
	sink := &hookSink{codes: []int{500}}
	srv := httptest.NewServer(sink)
	defer srv.Close()

	// admin only
	for _, p := range []string{"/admin/webhooks"} {
		if rec := e.do(t, "bob", "GET", p, nil, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("%s for bob: %d", p, rec.Code)
		}
	}
	if rec := e.do(t, "bob", "POST", "/admin/webhooks", url.Values{"url": {srv.URL}, "event": {"chat.posted"}}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("create by bob: %d", rec.Code)
	}
	// bad input is shown, nothing stored
	rec := e.do(t, "dora", "POST", "/admin/webhooks", url.Values{"url": {"ftp://x"}, "event": {"chat.posted"}}, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "http or https") {
		t.Fatalf("bad url %d", rec.Code)
	}
	// no engagement, or one there is not: refused, nothing stored
	for _, v := range []url.Values{
		{"url": {srv.URL + "/hook"}, "event": {"chat.posted"}, "payload": {"full"}},
		{"url": {srv.URL + "/hook"}, "event": {"chat.posted"}, "eng": {"zqnone7f3kq"}},
		{"url": {srv.URL + "/hook"}, "event": {"chat.posted"}, "eng": {"acme", "../acme"}},
	} {
		rec := e.do(t, "dora", "POST", "/admin/webhooks", v, nil)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Pick an engagement or All engagements") && !strings.Contains(rec.Body.String(), "Unknown engagement") {
			t.Fatalf("%v: %d", v, rec.Code)
		}
	}
	if l, _ := e.srv.Store.DB().Webhooks(); len(l) != 0 {
		t.Fatalf("stored %+v", l)
	}
	// created: the secret is shown once
	rec = e.do(t, "dora", "POST", "/admin/webhooks", url.Values{"url": {srv.URL + "/hook"}, "event": {"chat.posted", "finding.status_changed"}, "eng": {"acme"}, "payload": {"full"}}, nil)
	secRe := regexp.MustCompile(`whsec_[0-9a-f]{48}`)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/admin/webhooks?hook=") ||
		secRe.MatchString(rec.Header().Get("Location")) || secRe.MatchString(rec.Body.String()) {
		t.Fatalf("create %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// Activity lists its events as the other lists there read: "a, b", then
	// its engagements and its payload
	if log, _ := e.srv.Store.DB().AuditLog(1); len(log) != 1 || log[0].Action != "webhook.add" || log[0].Detail != "finding.status_changed, chat.posted · acme · full" {
		t.Fatalf("audit %+v", log)
	}
	first := e.do(t, "dora", "GET", rec.Header().Get("Location"), nil, nil)
	sec := secRe.FindString(first.Body.String())
	if sec == "" || first.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("secret not shown after the redirect")
	}
	b := e.do(t, "dora", "GET", rec.Header().Get("Location"), nil, nil).Body.String()
	if secRe.MatchString(b) {
		t.Fatal("secret shown on the second visit")
	}
	b = e.do(t, "dora", "GET", "/admin/webhooks", nil, nil).Body.String()
	if strings.Contains(b, sec) || !strings.Contains(b, "…"+sec[len(sec)-4:]) || !strings.Contains(b, srv.URL+"/hook") || !strings.Contains(b, "<thead>") {
		t.Fatal("list shows the secret or lacks the hook")
	}
	if strings.Contains(b, ` style="`) {
		t.Fatal("inline style")
	}
	for _, ev := range []string{store.EventMoved, store.EventDeleted} {
		if !strings.Contains(b, `value="`+ev+`"`) || strings.Contains(b, `value="`+ev+`" checked`) {
			t.Fatalf("%s is not in the form, unticked", ev)
		}
	}
	// the table says what it is sent; the new webhook's form starts with no
	// engagement and the metadata
	if !strings.Contains(b, `<th class="c-sends">Sends</th>`) || !strings.Contains(b, `<span title="acme">1 engagement</span><span class="mono">Full</span>`) ||
		!strings.Contains(b, `<input type="checkbox" name="eng" value="acme"><span class="mono">acme</span>`) || !strings.Contains(b, `<option value="meta" selected>Metadata</option>`) ||
		// a box per engagement: a click on one in a list of several never
		// takes the others off, as a plain click in a multiple select does
		strings.Contains(b, `multiple`) ||
		strings.Contains(b, `name="all" value="1" checked`) {
		t.Fatalf("the table or the form lacks the engagements and the payload:\n%s", b)
	}
	hooks, _ := e.srv.Store.DB().Webhooks()
	if len(hooks) != 1 || hooks[0].AllEngs || len(hooks[0].Engs) != 1 || hooks[0].Engs[0] != "acme" || !hooks[0].Full {
		t.Fatalf("hooks %+v", hooks)
	}
	id := strconv.FormatInt(hooks[0].ID, 10)

	// an event is delivered, signed; the first try fails, Redeliver resends
	rec = e.do(t, "bob", "POST", "/e/acme/f/001/chat", url.Values{"text": {"hello"}}, map[string]string{"HX-Request": "true"})
	if rec.Code >= 300 {
		t.Fatalf("chat %d", rec.Code)
	}
	if _, err := e.srv.Webhooks.RunDue(); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	if len(sink.got) != 1 || !strings.Contains(sink.got[0], `"event":"chat.posted"`) || sink.ts[0] == 0 || sink.sigs[0] != webhook.Sign(sec, sink.ts[0], []byte(sink.got[0])) {
		t.Fatalf("delivery %v %v", sink.got, sink.sigs)
	}
	sink.mu.Unlock()
	b = e.do(t, "dora", "GET", "/admin/webhooks?hook="+id, nil, nil).Body.String()
	if !strings.Contains(b, "500") || !strings.Contains(b, "Redeliver") {
		t.Fatal("delivery status not listed")
	}
	dl, _ := e.srv.Store.DB().Deliveries(hooks[0].ID, 1)
	rec = e.do(t, "dora", "POST", "/admin/webhooks/deliveries/"+strconv.FormatInt(dl[0].ID, 10)+"/redeliver", url.Values{}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("redeliver %d", rec.Code)
	}
	e.srv.Webhooks.RunDue()
	if last, _ := e.srv.Store.DB().LastDeliveries(); last[hooks[0].ID].State != db.DeliveryOK {
		t.Fatalf("after redeliver %+v", last)
	}

	// the edit form shows what it is sent
	b = e.do(t, "dora", "GET", "/admin/webhooks?edit="+id+"&hook="+id, nil, nil).Body.String()
	if !strings.Contains(b, `<input type="checkbox" name="eng" value="acme" checked><span class="mono">acme</span>`) || !strings.Contains(b, `<option value="full" selected>Full</option>`) {
		t.Fatalf("the edit form:\n%s", b)
	}
	// edit: URL, events, every engagement, a post without a payload reads as
	// the metadata; the toggle turns it off
	rec = e.do(t, "dora", "POST", "/admin/webhooks/"+id, url.Values{"base": {hooks[0].Base()}, "url": {srv.URL + "/v2"}, "event": {"export.sent"}, "enabled": {"1"}, "all": {"1"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("edit %d %s", rec.Code, rec.Body)
	}
	if h, _, _ := e.srv.Store.DB().WebhookByID(hooks[0].ID); h.URL != srv.URL+"/v2" || len(h.Events) != 1 || !h.Enabled || !h.AllEngs || h.Full {
		t.Fatalf("%+v", h)
	}
	if log, _ := e.srv.Store.DB().AuditLog(1); len(log) != 1 || log[0].Action != "webhook.edit" || log[0].Detail != "export.sent · all engagements · metadata" {
		t.Fatalf("audit %+v", log)
	}
	if b := e.do(t, "dora", "GET", "/admin/webhooks", nil, nil).Body.String(); !strings.Contains(b, `<span>All engagements</span><span class="mono">Metadata</span>`) {
		t.Fatal("the table does not show the edit")
	}
	e.do(t, "dora", "POST", "/admin/webhooks/"+id+"/toggle", url.Values{"on": {"0"}}, nil)
	if h, _, _ := e.srv.Store.DB().WebhookByID(hooks[0].ID); h.Enabled {
		t.Fatal("still enabled")
	}
	e.do(t, "dora", "POST", "/admin/webhooks/"+id+"/delete", url.Values{}, nil)
	if l, _ := e.srv.Store.DB().Webhooks(); len(l) != 0 {
		t.Fatal("not deleted")
	}
	// saved in another tab, whose form was open: it is not there, which is no
	// failure of the server and no line of the audit log
	rec = e.do(t, "dora", "POST", "/admin/webhooks/"+id, url.Values{"url": {srv.URL + "/v3"}, "event": {"export.sent"}, "all": {"1"}}, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("a save of a deleted webhook: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(t, "dora", "POST", "/admin/webhooks/"+id, url.Values{"url": {"ftp://x"}}, nil); rec.Code != http.StatusNotFound {
		t.Errorf("a refused address for a deleted webhook: %d", rec.Code)
	}
	if l := e.log.With("request failed"); len(l) != 0 {
		t.Errorf("logged as an error: %+v", l)
	}
	if log, _ := e.srv.Store.DB().AuditLog(1); len(log) != 1 || log[0].Action != "webhook.delete" {
		t.Errorf("audit %+v", log)
	}
}
