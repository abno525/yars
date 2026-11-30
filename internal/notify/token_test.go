package notify

import (
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/store"
)

// A notice of a write through a token keeps the token's number, and its mail
// names it after the account; the same notice of a person's own action has
// no mark.
func TestNoticeNamesTheToken(t *testing.T) {
	n, d, m := newNotifier(t)
	d.SetNotify("rev1", Review, "app", true)
	d.SetNotify("rev1", Review, "email", true)
	for _, tok := range []int64{0, 12} {
		e := ev(store.EventStatus)
		e.Actor, e.Action, e.Token = "pen1", "submit", tok
		n.Handle(e)
	}
	n.Wait()
	l, err := d.Notifications("rev1", 10)
	if err != nil || len(l) != 2 || l[1].Token != 0 || l[0].Token != 12 {
		t.Fatalf("notices %+v %v", l, err)
	}
	if len(m.sent) != 2 {
		t.Fatalf("mails %+v", m.sent)
	}
	var heads []string
	for _, x := range m.sent {
		heads = append(heads, strings.SplitN(x.body, "\n", 2)[0])
	}
	slices.Sort(heads) // the mails go out one by one, in no set order
	if got, want := strings.Join(heads, "|"), "Review requested · pen1|Review requested · pen1 via token #12"; got != want {
		t.Fatalf("first lines %q, want %q", got, want)
	}
	for _, x := range m.sent {
		if strings.Contains(x.subject, "token") {
			t.Fatalf("subject %q", x.subject)
		}
	}
}
