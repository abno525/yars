package web

import (
	"net/url"
	"testing"

	"github.com/abno525/yars/internal/events"
)

// A page says up to which event it is drawn, and its first event stream begins
// there: a change made between the two is told at once, and without one the
// stream says nothing.
func TestStreamBeginsWhereThePageEnds(t *testing.T) {
	e := setup(t)
	ts := e.liveServer(t)
	e.lead(t, "alice", "Open redirect", "", "open")
	chat := func() {
		if rec := e.do(t, "bob", "POST", fpath+"/chat", url.Values{"text": {"in between"}}, hxReq); rec.Code != 200 {
			t.Fatal(rec.Code)
		}
	}
	for _, c := range []struct {
		page, stream string
		change       func()
	}{
		{fshort, "eng=acme&f=F-001", chat},
		{"/e/acme", "eng=acme", chat},
		{"/inbox", "", chat},
		{"/e/acme/board", "eng=acme&f=board", func() { e.lead(t, "bob", "Weak TLS", "", "open") }},
	} {
		from := between(e.do(t, "alice", "GET", c.page, nil, nil).Body.String(), `<body data-sse-from="`, `">`)
		if want := `<body data-sse-from="` + e.srv.Events.StreamID(e.srv.Events.Last()); from != want {
			t.Errorf("%s: %s, want %s", c.page, from, want)
			continue
		}
		q := c.stream + "&" + url.Values{"from": {from[len(`<body data-sse-from="`):]}}.Encode()
		// the line after the starting id: a resync, or the end of the block
		first := func() string {
			s := e.openSSE(t, ts, q, nil)
			s.waitFor(t, "id: ")
			return s.waitFor(t, "")
		}
		if l := first(); l != "" {
			t.Errorf("%s: %q with nothing changed", c.page, l)
		}
		c.change()
		if l := first(); l != "event: resync" {
			t.Errorf("%s: %q after a change", c.page, l)
		}
		// a stream that was open already goes by the last event it had
		s := e.openSSE(t, ts, q, map[string]string{"Last-Event-ID": e.srv.Events.StreamID(e.srv.Events.Last())})
		s.waitFor(t, "id: ")
		if l := s.waitFor(t, ""); l != "" {
			t.Errorf("%s: %q for a stream that is up to date", c.page, l)
		}
	}
	// another server's number, after a restart
	s := e.openSSE(t, ts, "eng=acme&from="+events.New().StreamID(1), nil)
	s.waitFor(t, "id: ")
	if l := s.waitFor(t, ""); l != "event: resync" {
		t.Errorf("%q for a page of before a restart", l)
	}
	js := script(t, "sse.js")
	wantAll(t, "sse.js", js, "function connect(from) {", "document.body.getAttribute('data-sse-from')", "'from=' + encodeURIComponent(from)")
	// shown again and back from polling, the page asks for everything itself
	inOrder(t, "onVisibility", jsFunc(t, js, "function onVisibility()", "function start()"), "connect();", "connect();", "fire('resync');")
}
