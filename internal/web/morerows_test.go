package web

import (
	"strconv"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/workflow"
)

// Load more names the rows it adds: a page of them, or what is left of the
// list when that is less.
func TestMoreRowsNamesWhatIsLeft(t *testing.T) {
	e := setup(t)
	a := e.authorOf(wAlice)
	for i := range 4 { // with the fixture's finding, five
		if _, err := e.srv.Store.CreateFinding("acme", "Injection "+strconv.Itoa(i), a); err != nil {
			t.Fatal(err)
		}
	}
	e.srv.pageSize = 3
	if l := e.srv.inboxPage(workflow.InboxReview, make([]inboxRow, 5), 0, 0, nil, false); l.MoreN != 2 {
		t.Errorf("the inbox: Load %d more", l.MoreN)
	}
	for _, p := range []string{"/e/acme", "/search?q=injection"} {
		if b := e.do(t, "alice", "GET", p, nil, nil).Body.String(); !strings.Contains(b, ">Load 2 more<") {
			t.Errorf("%s: %q", p, between(b, ">Load ", "<"))
		}
	}
	e.srv.pageSize = 2
	for _, p := range []string{"/e/acme", "/search?q=injection"} {
		if b := e.do(t, "alice", "GET", p, nil, nil).Body.String(); !strings.Contains(b, ">Load 2 more<") {
			t.Errorf("%s, a whole page left: %q", p, between(b, ">Load ", "<"))
		}
	}
	if b := e.do(t, "alice", "GET", "/e/acme?offset=2", nil, hxReq).Body.String(); !strings.Contains(b, ">Load 1 more<") {
		t.Errorf("the second page: %q", between(b, ">Load ", "<"))
	}
}
