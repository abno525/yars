package db

import (
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
)

// A chat row keeps the number of the token it was written through; a row
// of a database from before reads 0, and the step can run again on a
// database that has the column.
func TestChatTokenColumn(t *testing.T) {
	d, _ := open(t)
	at := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	add := func(m chat.Message) {
		t.Helper()
		if err := d.Tx(func(tx *Tx) error { return tx.AddMessage("acme", "F-001", m) }); err != nil {
			t.Fatal(err)
		}
	}
	add(chat.Message{ID: "web", User: "alice", Text: "by hand", TS: at})
	add(chat.Message{ID: "agent", User: "alice", Text: "by the agent", TS: at, Token: 12})
	tokens := func() []int64 {
		t.Helper()
		msgs, err := d.Messages("acme", "F-001")
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, m := range msgs {
			out = append(out, m.Token)
		}
		return out
	}
	if got := tokens(); len(got) != 2 || got[0] != 0 || got[1] != 12 {
		t.Fatalf("tokens %v", got)
	}
	if _, err := d.Exec("ALTER TABLE chat DROP COLUMN token"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		rerun(t, d, "034-chat-token")
		if got := tokens(); len(got) != 2 || got[0] != 0 || got[1] != 0 {
			t.Fatalf("after the upgrade: %v", got)
		}
	}
}
