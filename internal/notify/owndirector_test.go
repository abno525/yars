package notify

import (
	"testing"

	"github.com/abno525/yars/internal/config"
)

// An admin who made themselves a director is told to the other directors whose
// account is on, in app whatever they chose and never by mail.
func TestOwnDirectorTellsDirectors(t *testing.T) {
	n, d, m := newNotifier(t)
	more := []config.User{{Username: "ann", Role: "director", IsAdmin: true, Email: "ann@acme.example"},
		{Username: "dir9", Role: "director", Email: "dir9@acme.example"}, {Username: "olddir", Role: "director", Disabled: true}}
	for _, u := range more {
		if err := d.AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	n.Users = func() []config.User { return append(more, users...) }
	d.SetNotify("dir9", Returned, "email", true)
	n.OwnDirector("ann")
	n.Wait()
	l, _ := d.Notifications("dir9", 10)
	if len(l) != 1 || l[0].Event != Access || l[0].Title != "ann" || l[0].Actor != "ann" || l[0].Text != "is a director now" || l[0].Eng != "" {
		t.Fatalf("dir9: %+v", l)
	}
	if Target(l[0]) != "/notifications" || Label(Access) != "New director" || LabelFor(Access, true) != "New director" {
		t.Fatalf("target %q label %q", Target(l[0]), Label(Access))
	}
	if l, _ := d.Notifications("dir1", 10); len(l) != 1 {
		t.Errorf("dir1: %+v", l)
	}
	for _, u := range []string{"ann", "olddir", "pen1"} {
		if got := list(t, d, u); got != "" {
			t.Errorf("%s: %s", u, got)
		}
	}
	if len(m.sent) != 0 {
		t.Fatalf("mailed: %+v", m.sent)
	}
	for _, e := range append(EventsFor(false), EventsFor(true)...) {
		if e.Key == Access {
			t.Fatal("the settings list the notice")
		}
	}
}
