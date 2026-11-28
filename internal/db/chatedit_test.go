package db

import (
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
)

// An edit keeps the earlier text and marks the row; a delete empties the row
// in place and removes every kept text. Both change the chat's stamp, which
// counted messages only before: an open page then kept the old text. A row
// is found by engagement, finding and id together.
func TestEditAndDeleteMessage(t *testing.T) {
	d, _ := open(t)
	at := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	add := func(eng, fid string, m chat.Message) {
		t.Helper()
		m.TS = at
		if err := d.Tx(func(tx *Tx) error { return tx.AddMessage(eng, fid, m) }); err != nil {
			t.Fatal(err)
		}
	}
	add("acme", "F-001", chat.Message{ID: "root", User: "alice", Text: "password hunter2"})
	add("acme", "F-001", chat.Message{ID: "r1", User: "bob", Text: "noted", Reply: "root"})
	add("beta", "F-001", chat.Message{ID: "other", User: "alice", Text: "beta's"})
	stamp := func() string {
		t.Helper()
		s, err := d.ChatStamp("acme", "F-001")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s0 := stamp()
	edit := func(eng, fid, id, text string) bool {
		t.Helper()
		var ok bool
		if err := d.Tx(func(tx *Tx) (err error) {
			ok, err = tx.EditMessage(eng, fid, id, text, at.Add(time.Hour))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	del := func(eng, fid, id string) bool {
		t.Helper()
		var ok bool
		if err := d.Tx(func(tx *Tx) (err error) {
			ok, err = tx.DeleteMessage(eng, fid, id, at.Add(2*time.Hour))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	// another engagement's message under this finding's address: nothing
	if edit("acme", "F-001", "other", "x") || del("acme", "F-001", "other") || edit("acme", "F-002", "root", "x") {
		t.Fatal("a message of another engagement or finding was changed")
	}
	if got, _ := d.Messages("beta", "F-001"); len(got) != 1 || got[0].Text != "beta's" || got[0].Deleted || stamp() != s0 {
		t.Fatalf("beta's message: %+v, stamp %s (was %s)", got, stamp(), s0)
	}
	if !edit("acme", "F-001", "root", "password removed") {
		t.Fatal("no edit")
	}
	s1 := stamp()
	msgs, _ := d.Messages("acme", "F-001")
	if s1 == s0 || len(msgs) != 2 || msgs[0].Text != "password removed" || !msgs[0].Edited.Equal(at.Add(time.Hour)) || msgs[0].Edited.Location() != time.UTC || msgs[0].Deleted || !msgs[1].Edited.IsZero() {
		t.Fatalf("after the edit: stamp %s (was %s), %+v", s1, s0, msgs)
	}
	if old, err := d.ChatEdits("acme", "F-001", "root"); err != nil || len(old) != 1 || old[0] != "password hunter2" {
		t.Fatalf("the earlier text: %v %v", old, err)
	}
	if _, err := d.Exec("INSERT INTO users(username, role, created) VALUES ('bob', 'reviewer', '2026-01-01T00:00:00Z')"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AddNotification(Notification{User: "bob", Event: "thread", Eng: "acme", Fid: "F-001", Actor: "alice", Text: "password removed", Thread: "root"}); err != nil {
		t.Fatal(err)
	}
	if !del("acme", "F-001", "root") {
		t.Fatal("no delete")
	}
	msgs, _ = d.Messages("acme", "F-001")
	if stamp() == s1 || len(msgs) != 2 || msgs[0].ID != "root" || msgs[0].Text != "" || !msgs[0].Deleted || msgs[0].User != "alice" || !msgs[0].TS.Equal(at) || msgs[1].Reply != "root" || msgs[1].Text != "noted" {
		t.Fatalf("after the delete: %+v", msgs)
	}
	if old, _ := d.ChatEdits("acme", "F-001", "root"); len(old) != 0 {
		t.Fatalf("the earlier text outlived the delete: %v", old)
	}
	var left int
	if err := d.QueryRow("SELECT count(*) FROM notifications WHERE text LIKE '%password%'").Scan(&left); err != nil || left != 0 {
		t.Fatalf("a notice still holds the text: %d %v", left, err)
	}
	// deleted once: a second delete and an edit change nothing
	s2 := stamp()
	if del("acme", "F-001", "root") || edit("acme", "F-001", "root", "back") || stamp() != s2 {
		t.Fatal("a deleted message was changed again")
	}
}

// A database from before edits reads its messages as never edited and not
// deleted; the step can run again on a database that has the columns.
func TestChatEditMigration(t *testing.T) {
	d, _ := open(t)
	if err := d.Tx(func(tx *Tx) error {
		return tx.AddMessage("acme", "F-001", chat.Message{ID: "root", User: "alice", Text: "hello", TS: time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)})
	}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"DROP INDEX chat_edits_msg", "DROP TABLE chat_edits", "ALTER TABLE chat DROP COLUMN edited", "ALTER TABLE chat DROP COLUMN deleted", "ALTER TABLE chat DROP COLUMN rev"} {
		if _, err := d.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	for range 2 {
		rerun(t, d, "033-chat-edit-delete")
		msgs, err := d.Messages("acme", "F-001")
		if err != nil || len(msgs) != 1 || msgs[0].Text != "hello" || msgs[0].Deleted || !msgs[0].Edited.IsZero() {
			t.Fatalf("after the upgrade: %+v %v", msgs, err)
		}
		if s, err := d.ChatStamp("acme", "F-001"); err != nil || s == "" {
			t.Fatalf("stamp %q %v", s, err)
		}
	}
}
