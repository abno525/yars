package db

import (
	"testing"

	"github.com/abno525/yars/internal/config"
)

// A notice keeps the number of the token the write it tells of came
// through; a notice of a database from before reads 0, and the step can run
// again on a database that has the column.
func TestNotificationTokenColumn(t *testing.T) {
	d, _ := open(t)
	if err := d.AddUser(config.User{Username: "bob", Role: "reviewer"}); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, tok := range []int64{0, 12} {
		id, err := d.AddNotification(Notification{User: "bob", Event: "review", Eng: "acme", Fid: "F-001", Title: "XSS", Actor: "alice", Token: tok})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	tokens := func() []int64 {
		t.Helper()
		var out []int64
		for _, id := range ids {
			n, ok, err := d.NotificationByID("bob", id)
			if err != nil || !ok {
				t.Fatalf("notice %d: %v %v", id, ok, err)
			}
			out = append(out, n.Token)
		}
		l, err := d.Notifications("bob", 10)
		if err != nil || len(l) != 2 || l[0].Token != out[1] || l[1].Token != out[0] {
			t.Fatalf("the list %+v %v", l, err)
		}
		return out
	}
	if got := tokens(); got[0] != 0 || got[1] != 12 {
		t.Fatalf("tokens %v", got)
	}
	if _, err := d.Exec("ALTER TABLE notifications DROP COLUMN token"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		rerun(t, d, "037-notification-token")
		if got := tokens(); got[0] != 0 || got[1] != 0 {
			t.Fatalf("after the upgrade: %v", got)
		}
	}
}
