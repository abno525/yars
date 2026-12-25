package notify

import (
	"testing"

	"github.com/abno525/yars/internal/store"
)

// A finder is told when they are credited and when the finding is approved, and
// of nothing else; whoever gets a finding to write is told of that.
func TestFinderNotices(t *testing.T) {
	n, d, _ := newNotifier(t)
	e := ev(store.EventCreated)
	e.Actor, e.Finders, e.Credited = "pen1", []string{"rev2"}, []string{"rev2"}
	n.Handle(e)
	e.Kind, e.Finders, e.Credited = store.EventUpdated, []string{"rev2", "dir1", "out", "gone"}, []string{"dir1", "out", "gone"}
	n.Handle(e)
	e.Credited = nil // an edit of something else
	n.Handle(e)
	e.Kind, e.Action, e.Actor = store.EventStatus, "return", "rev1"
	n.Handle(e)
	e.Action = "approve"
	n.Handle(e)
	n.Wait()
	for user, want := range map[string]string{"rev2": "credited:pen1:,approved:rev1:", "dir1": "credited:pen1:,approved:rev1:",
		"pen1": "returned:rev1:,approved:rev1:", "out": "", "gone": ""} {
		if got := list(t, d, user); got != want {
			t.Errorf("%s: %q, want %q", user, got, want)
		}
	}
}

func TestHandOverNotice(t *testing.T) {
	n, d, _ := newNotifier(t)
	e := ev(store.EventHandOver)
	e.Actor, e.Author, e.Assignee = "dir1", "rev2", "rev2"
	n.Handle(e)
	e.Actor = "rev2" // a director who takes it over themselves
	n.Handle(e)
	n.Wait()
	if got := list(t, d, "rev2"); got != "handed_over:dir1:" {
		t.Errorf("rev2: %q", got)
	}
	nobody(t, d, "pen1", "rev1", "dir1")
	if Label(HandedOver) != "Handed to me" || Label(Credited) != "Credited" {
		t.Errorf("labels %q, %q", Label(HandedOver), Label(Credited))
	}
}
