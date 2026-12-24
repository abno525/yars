package webhook

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/store"
)

// marked is an event of kind in eng with a marker in every text field an
// event can carry: a payload that holds "zq" holds text.
func marked(kind, eng string) store.Event {
	return store.Event{Kind: kind, At: time.Date(2026, 11, 5, 14, 12, 9, 0, time.UTC), Actor: "rev1", Eng: eng,
		Dir: "F-001-zqslug7f3kq", Fid: "F-001", Title: "zqtitle7f3kq", Severity: "high", Author: "pen1",
		Action: "return", From: "verification", To: "draft", Reason: "zqreason7f3kq", Changed: []string{"Impact"},
		WithdrawType: "duplicate", DuplicateOf: "F-002",
		MsgID: "m-2", Text: "zqtext7f3kq", Section: "Impact", Reply: "m-1",
		Destination: "jira", URL: "https://jira.example/zqpage7f3kq", Error: "zqerror7f3kq", Findings: []string{"F-001"},
		State: "done", Errors: 1, Warnings: 2, Added: []string{"rev2"}, Removed: []string{"rev3"}, Source: "F-002", Type: "retest", Count: 4}
}

// The events a webhook takes besides a finding's text and status carry
// their own fields; an engagement's event has no finding and links to the
// engagement.
func TestMoreEventPayloads(t *testing.T) {
	s, _, _ := newService(t)
	at := time.Date(2026, 11, 5, 14, 12, 9, 0, time.UTC)
	f := func(kind string) store.Event {
		return store.Event{Kind: kind, At: at, Actor: "dora", Eng: "acme", Dir: "F-003-csrf", Fid: "F-003", Title: "CSRF", Author: "pen1"}
	}
	type wants struct {
		e    store.Event
		want string
	}
	var cases []wants
	add := func(e store.Event, want string) { cases = append(cases, wants{e, want}) }
	e := f(store.EventReviewers)
	e.Added, e.Removed, e.State = []string{"rev1"}, []string{"rev2"}, "verification"
	add(e, `"state":"verification","added":["rev1"],"removed":["rev2"]`)
	e = f(store.EventRetestResult)
	e.State = "not_fixed"
	add(e, `"state":"not_fixed"`)
	e = f(store.EventMerged)
	e.Source = "F-002"
	add(e, `"source":"F-002"`)
	e = f(store.EventResolved)
	e.Action, e.MsgID, e.Reply, e.Section = "reopen", "m-9", "m-1", "Impact"
	add(e, `"action":"reopen","message":{"id":"m-9","section":"Impact","reply":"m-1"}`)
	add(store.Event{Kind: store.EventEngCreated, At: at, Actor: "dora", Eng: "rt", Title: "ACME retest", Type: "retest", Source: "acme"},
		`"engagement":"rt","source":"acme","type":"retest","name":"ACME retest","url":"https://yars.example.com/e/rt"`)
	add(store.Event{Kind: store.EventEngArchived, At: at, Actor: "dora", Eng: "acme", Action: "unarchive"}, `"engagement":"acme","action":"unarchive","url":"https://yars.example.com/e/acme"`)
	add(store.Event{Kind: store.EventTeam, At: at, Actor: "dora", Eng: "acme", Added: []string{"bob"}}, `"engagement":"acme","added":["bob"],"url"`)
	deleted := store.Event{Kind: store.EventEngDeleted, At: at, Actor: "dora", Eng: "acme", Type: "pentest", Count: 4}
	const deletedWant = `"engagement":"acme","type":"pentest","finding_count":4,"url":"https://yars.example.com/engagements?show=deleted"`
	add(deleted, deletedWant)
	if b, _ := json.Marshal(s.build(deleted).meta(s.base())); !strings.Contains(string(b), deletedWant) {
		t.Errorf("metadata of a deletion: %s", b)
	}
	// one without findings says 0
	deleted.Count = 0
	add(deleted, `"finding_count":0`)
	for _, c := range cases {
		b := string(s.Payload(c.e))
		if !strings.Contains(b, c.want) || !strings.Contains(b, `"event":"`+c.e.Kind+`"`) {
			t.Errorf("%s: %s\nwant %s", c.e.Kind, b, c.want)
		}
		if c.e.Fid == "" && strings.Contains(b, `"finding"`) {
			t.Errorf("%s has a finding: %s", c.e.Kind, b)
		}
	}
}

// bodies are the payloads queued for webhook id, oldest first.
func bodies(t *testing.T, d *db.DB, id int64) []map[string]any {
	t.Helper()
	l, err := d.Deliveries(id, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for i := len(l) - 1; i >= 0; i-- {
		var p map[string]any
		if err := json.Unmarshal([]byte(l[i].Payload), &p); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

// A webhook that lists engagements is sent nothing of any other, for every
// event kind; one that takes all engagements gets both.
func TestEngagementListEveryKind(t *testing.T) {
	s, d, _ := newService(t)
	listed, _, err := s.Create("https://hooks.example/a", Events, Scope{Engs: []string{"acme"}, Full: true}, "dora")
	if err != nil {
		t.Fatal(err)
	}
	all, _, _ := s.Create("https://hooks.example/b", Events, everything, "dora")
	for _, kind := range Events {
		s.Handle(marked(kind, "beta"))
		s.Handle(marked(kind, "acme"))
	}
	got := bodies(t, d, listed)
	if len(got) != len(Events) {
		t.Fatalf("the listing webhook got %d deliveries for %d kinds", len(got), len(Events))
	}
	for i, p := range got {
		if p["engagement"] != "acme" || p["event"] != Events[i] {
			t.Fatalf("delivery %d: %v", i, p)
		}
	}
	if n := len(bodies(t, d, all)); n != 2*len(Events) {
		t.Fatalf("the webhook of all engagements got %d", n)
	}
	// no engagement and an empty list are no webhook
	if _, _, err := s.Create("https://hooks.example/c", Events, Scope{Full: true}, "dora"); err == nil {
		t.Fatal("a webhook without an engagement was made")
	}
	if _, _, err := s.Create("https://hooks.example/c", Events, Scope{Engs: []string{"../x"}}, "dora"); err == nil {
		t.Fatal("an engagement that is no ID was taken")
	}
}

// A move is two events: finding.moved names the finding where it is now,
// finding.deleted where it was, as a deletion does. The latter leads to the
// engagement: the finding has no page there. Neither has a new field.
func TestPayloadMoved(t *testing.T) {
	s, _, _ := newService(t)
	e := store.Event{At: time.Date(2026, 11, 5, 14, 12, 9, 0, time.UTC), Actor: "dora", Dir: "F-007-csrf", Fid: "F-007", Title: "CSRF", Severity: "high", Author: "pen1"}
	for _, c := range []struct{ kind, eng, url string }{
		{store.EventMoved, "beta", "https://yars.example.com/e/beta/f/007"},
		{store.EventDeleted, "acme", "https://yars.example.com/e/acme"},
	} {
		e.Kind, e.Eng = c.kind, c.eng
		p := s.build(e)
		p.ID = "evt_1"
		full, _ := json.Marshal(p)
		meta, _ := json.Marshal(p.meta(s.base()))
		head := `{"id":"evt_1","event":"` + c.kind + `","at":"2026-11-05T14:12:09Z","actor":"dora","engagement":"` + c.eng + `","finding":{"id":"F-007",`
		tail := `"severity":"high","author":"pen1"},"url":"` + c.url + `"}`
		if want := head + `"dir":"F-007-csrf","title":"CSRF",` + tail; string(full) != want {
			t.Errorf("full: %s\nwant %s", full, want)
		}
		if want := head + tail; string(meta) != want {
			t.Errorf("metadata: %s\nwant %s", meta, want)
		}
	}
}

// A webhook of one engagement hears its own side of a move only.
func TestMoveWebhookScope(t *testing.T) {
	s, d, _ := newService(t)
	var ids []int64
	for _, eng := range []string{"acme", "beta"} {
		id, _, err := s.Create("https://hooks.example/"+eng, Events, Scope{Engs: []string{eng}, Full: true}, "dora")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	s.Handle(store.Event{Kind: store.EventMoved, Actor: "dora", Eng: "beta", Dir: "F-007-csrf", Fid: "F-007", Title: "CSRF"})
	s.Handle(store.Event{Kind: store.EventDeleted, Actor: "dora", Eng: "acme", Dir: "F-003-csrf", Fid: "F-003", Title: "CSRF"})
	for i, c := range []struct{ kind, fid, other string }{{store.EventDeleted, "F-003", "beta"}, {store.EventMoved, "F-007", "acme"}} {
		got := bodies(t, d, ids[i])
		raw, _ := json.Marshal(got)
		if len(got) != 1 || got[0]["event"] != c.kind || !strings.Contains(string(raw), c.fid) || strings.Contains(string(raw), c.other) {
			t.Errorf("%s: %s", c.kind, raw)
		}
	}
}

// A metadata webhook gets no title, slug, reason, chat text, error or page
// address of any event kind, and keeps the IDs, kinds, account names and
// times; the full payload of the same event has the text (the test sees a
// leak), and both carry one event ID.
func TestMetadataEveryKind(t *testing.T) {
	s, d, _ := newService(t)
	meta, _, _ := s.Create("https://hooks.example/m", Events, Scope{All: true}, "dora")
	full, _, _ := s.Create("https://hooks.example/f", Events, everything, "dora")
	for _, kind := range Events {
		s.Handle(marked(kind, "acme"))
	}
	m, f := bodies(t, d, meta), bodies(t, d, full)
	if len(m) != len(Events) || len(f) != len(Events) {
		t.Fatalf("%d and %d deliveries", len(m), len(f))
	}
	sawText := false
	for i := range m {
		raw, _ := json.Marshal(m[i])
		if strings.Contains(string(raw), "zq") {
			t.Fatalf("metadata of %s holds text: %s", Events[i], raw)
		}
		link := "https://yars.example.com/e/acme/f/001"
		if Events[i] == store.EventEngDeleted {
			link = "https://yars.example.com/engagements?show=deleted"
		} else if Events[i] == store.EventDeleted {
			link = "https://yars.example.com/e/acme"
		}
		fd, _ := m[i]["finding"].(map[string]any)
		if m[i]["id"] == "" || m[i]["id"] != f[i]["id"] || m[i]["event"] != Events[i] || m[i]["engagement"] != "acme" ||
			m[i]["actor"] != "rev1" || m[i]["at"] != "2026-11-05T14:12:09Z" || fd["id"] != "F-001" || fd["author"] != "pen1" ||
			m[i]["url"] != link {
			t.Fatalf("metadata of %s: %s", Events[i], raw)
		}
		fraw, _ := json.Marshal(f[i])
		sawText = sawText || strings.Contains(string(fraw), "zqtitle7f3kq")
	}
	if !sawText {
		t.Fatal("the full payloads hold no title: the test cannot see a leak")
	}
	// a finding whose ID is not of the form F-<n>: the link names the engagement
	e := marked(store.EventCreated, "acme")
	e.Fid, e.Dir = "zqodd7f3kq", "zqodd7f3kq"
	s.Handle(e)
	if l := bodies(t, d, meta); l[len(l)-1]["url"] != "https://yars.example.com/e/acme" {
		t.Fatalf("odd ID: %v", l[len(l)-1])
	}
}

// The address of a deletion is the same at every try: a webhook on metadata
// gets it made again each time, and the engagement's own page is gone.
func TestDeletedEventAddressAtARetry(t *testing.T) {
	s, _, now := newService(t)
	rc := &receiver{statuses: []int{500, 204}}
	srv := httptest.NewServer(rc)
	defer srv.Close()
	if _, _, err := s.Create(srv.URL, Events, Scope{Engs: []string{"acme"}}, "dora"); err != nil {
		t.Fatal(err)
	}
	s.Handle(store.Event{Kind: store.EventEngDeleted, At: *now, Actor: "dora", Eng: "acme", Type: "pentest", Count: 4})
	s.RunDue()
	*now = now.Add(time.Minute)
	s.RunDue()
	if rc.count() != 2 {
		t.Fatalf("%d tries", rc.count())
	}
	for i, r := range rc.reqs {
		if !strings.Contains(string(r.body), `"finding_count":4,"url":"https://yars.example.com/engagements?show=deleted"`) {
			t.Errorf("try %d: %s", i+1, r.body)
		}
	}
}

// A withdrawal's type and the duplicate's target are a code and an ID: the
// metadata has them too, and a payload cut to it at the send keeps them. Only
// the full payload has the reason. A step without a type has neither key.
func TestStatusPayloadKeepsTypeInMeta(t *testing.T) {
	s, _, _ := newService(t)
	full := s.Payload(marked(store.EventStatus, "acme"))
	var p payload
	if err := json.Unmarshal(full, &p); err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(p.meta("https://yars.example.com"))
	const want = `"withdraw_type":"duplicate","duplicate_of":"F-002"`
	if !strings.Contains(string(full), want) || !strings.Contains(string(full), "zqreason7f3kq") {
		t.Errorf("full: %s", full)
	}
	if !strings.Contains(string(meta), want) || strings.Contains(string(meta), "reason") {
		t.Errorf("metadata: %s", meta)
	}
	e := marked(store.EventStatus, "acme")
	e.WithdrawType, e.DuplicateOf = "", ""
	if b := string(s.Payload(e)); strings.Contains(b, "withdraw_type") || strings.Contains(b, "duplicate_of") {
		t.Errorf("without a type: %s", b)
	}
}

// What is queued is checked again at each try: a webhook narrowed to
// metadata is sent the cut of a full payload queued before, and one no
// longer listing the engagement is sent nothing; that drop is no failure.
// Redeliver goes through the same check.
func TestNarrowedWebhookAtSend(t *testing.T) {
	s, d, _ := newService(t)
	rc := &receiver{statuses: []int{204}}
	srv := httptest.NewServer(rc)
	defer srv.Close()
	id, _, _ := s.Create(srv.URL, []string{store.EventStatus}, everything, "dora")
	h, _, _ := d.WebhookByID(id)
	s.Handle(marked(store.EventStatus, "acme"))
	h.AllEngs, h.Engs, h.Full = false, []string{"acme"}, false
	if err := d.UpdateWebhook(h); err != nil {
		t.Fatal(err)
	}
	s.RunDue()
	if rc.count() != 1 || strings.Contains(string(rc.reqs[0].body), "zq") || !strings.Contains(string(rc.reqs[0].body), `"engagement":"acme"`) {
		t.Fatalf("sent %d: %s", rc.count(), rc.reqs[0].body)
	}
	first, _ := d.Deliveries(id, 1)

	// queued for acme, then acme taken off the list
	h.AllEngs, h.Full = true, true
	d.UpdateWebhook(h)
	s.Handle(marked(store.EventStatus, "acme"))
	h.AllEngs, h.Engs = false, []string{"beta"}
	d.UpdateWebhook(h)
	s.RunDue()
	l, _ := d.Deliveries(id, 1)
	if rc.count() != 1 || l[0].State != db.DeliveryFailed || l[0].Error != "engagement not listed" || l[0].Attempts != 1 {
		t.Fatalf("sent %d, %+v", rc.count(), l[0])
	}
	if h, _, _ := d.WebhookByID(id); h.Failures != 0 || !h.Enabled {
		t.Fatalf("a dropped delivery was counted: %+v", h)
	}
	// Redeliver of the full one sent before: not sent while acme is off the list
	if err := s.Redeliver(first[0].ID); err != nil {
		t.Fatal(err)
	}
	s.RunDue()
	if rc.count() != 1 {
		t.Fatalf("redelivered to a webhook that no longer lists the engagement: %s", rc.reqs[len(rc.reqs)-1].body)
	}

	// a test delivery goes to every webhook, whatever it lists
	if ok, err := s.Ping(id); err != nil || !ok {
		t.Fatal(ok, err)
	}
	s.RunDue()
	if rc.count() != 2 || rc.reqs[1].event != EventPing {
		t.Fatalf("ping: %d", rc.count())
	}
}
