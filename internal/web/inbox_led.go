package web

import (
	"cmp"
	"maps"
	"net/http"
	"slices"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// Led by others: what a lead can approve or mark reported waits for the lead,
// not for every director. A director's Inbox leaves it out and has it behind a
// filter (?led=1). Nothing is refused to a director by this.

// inboxClass says which queue of one account a finding waits in.
type inboxClass struct {
	u        config.User
	in       func(eng string) config.User // the account with its role in eng
	led      map[string][]config.User     // the engagements' leads (Store.Led)
	director bool                         // the account is a director's
}

func (s *Server) inboxClass(u config.User) (inboxClass, error) {
	c := inboxClass{u: u, director: canManage(u)}
	var err error
	if c.in, err = s.Store.InEach(u); err == nil && c.director {
		c.led, err = s.Store.Led()
	}
	return c, err
}

// of is the queue the finding m of eng waits for the account in, by the role
// the account has there. led: it waits for others who lead eng instead. That
// a lead is there is not enough: one must have the finding in the same queue,
// or it would be in nobody's (the only sign-off is the lead's own). A director
// who still has to review the finding keeps it, to review.
func (c inboxClass) of(eng string, m finding.Meta) (k workflow.Inbox, led bool) {
	u := c.in(eng)
	k = workflow.Pending(u, m)
	if !c.director || !inboxPicks(k) {
		return k, false
	}
	for _, l := range c.led[eng] {
		if l.Username == c.u.Username {
			return k, false
		}
		led = led || workflow.Pending(l, m) == k
	}
	if !led {
		return k, false
	}
	u.Role, u.EngRole = "reviewer", ""
	if r := workflow.Pending(u, m); r != workflow.InboxNone {
		return r, false
	}
	return k, true
}

// ledCount is how many findings the filter holds.
func (v inboxView) ledCount() int {
	n := 0
	for _, l := range v.Led {
		n += len(l)
	}
	return n
}

// ledOnly is v through the filter: the two queues others lead, nothing else.
func (v inboxView) ledOnly() inboxView {
	return inboxView{Lists: v.Led, Led: v.Led, LedOnly: true}
}

// alongLed is v with the findings in keys that wait on the other side of the
// filter: a run moved them there while the page showed them, and the next run
// finds them where they were. Along names them.
func (v inboxView) alongLed(all inboxView, keys map[string]bool) inboxView {
	other := all.Led
	if v.LedOnly {
		other = all.Lists
	}
	v.Along = map[string]bool{}
	lists := maps.Clone(v.Lists)
	for _, k := range workflow.QueueOrder {
		if !inboxPicks(k) {
			continue
		}
		rows := slices.Clone(lists[k]) // v's are shared
		for _, r := range other[k] {
			if keys[r.Key] {
				rows = append(rows, r)
				v.Along[r.Key] = true
			}
		}
		slices.SortStableFunc(rows, func(a, b inboxRow) int { return cmp.Compare(a.place, b.place) })
		lists[k] = rows
	}
	v.Lists = lists
	return v
}

// ledFilter is the link in the Inbox's head, for directors.
type ledFilter struct {
	Show, On bool
	Count    int
}

// Query keeps the filter on in an address of the Inbox.
func (f ledFilter) Query() string {
	if f.On {
		return "?led=1"
	}
	return ""
}

// hasLed: u's Inbox has the filter (the simple workflow has no leads).
func (s *Server) hasLed(u config.User) bool { return canManage(u) && !s.flow().Simple }

// ledOn: the request is for u's Inbox with the filter on.
func (s *Server) ledOn(r *http.Request, u config.User) bool {
	return r.URL.Query().Get("led") == "1" && s.hasLed(u)
}
