package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
)

// textOf is the stored message id of the test finding.
func textOf(t *testing.T, s *Store, fd, id string) chat.Message {
	t.Helper()
	msgs, err := s.Chat(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("no message %s", id)
	return chat.Message{}
}

// The writer edits their own message: the text changes, the row is marked
// with a UTC time, the earlier text is kept, the audit log names the message
// and not its text, and the index hears of a chat change.
func TestEditChatByItsWriter(t *testing.T) {
	s, _, fd := newFinding(t)
	root, err := s.PostChat(eng, fd, chat.Message{Text: "the password is hunter2"}, uBob)
	if err != nil {
		t.Fatal(err)
	}
	var changes []Change
	s.OnChange(func(c Change) { changes = append(changes, c) })
	if err := s.EditChat(eng, fd, root.ID, "  the password is in the vault  ", uBob); err != nil {
		t.Fatal(err)
	}
	m := textOf(t, s, fd, root.ID)
	if m.Text != "the password is in the vault" || m.Edited.IsZero() || m.Edited.Location() != time.UTC || m.Deleted {
		t.Fatalf("after the edit: %+v", m)
	}
	fid := load(t, s, fd).F.Meta.ID
	if old, err := s.DB().ChatEdits(eng, fid, root.ID); err != nil || len(old) != 1 || old[0] != "the password is hunter2" {
		t.Fatalf("the earlier text: %v %v", old, err)
	}
	if len(changes) != 1 || changes[0].Kind != ChangeChat || changes[0].Fid != fid {
		t.Fatalf("changes %+v", changes)
	}
	rows, err := s.DB().AuditLog(10)
	if err != nil || len(rows) == 0 || rows[0].Action != "chat.edit" || rows[0].Actor != "bob" || rows[0].Target != eng+"/"+fid || rows[0].Detail != "message "+root.ID {
		t.Fatalf("audit %+v %v", rows, err)
	}
	// the same text again is no edit
	if err := s.EditChat(eng, fd, root.ID, "the password is in the vault", uBob); err != nil {
		t.Fatal(err)
	}
	if old, _ := s.DB().ChatEdits(eng, fid, root.ID); len(old) != 1 || len(changes) != 1 {
		t.Fatalf("an unchanged save was stored: %v, %d changes", old, len(changes))
	}
	// the rules of a new message
	for _, bad := range []string{"", "   ", strings.Repeat("x", chat.MaxText+1)} {
		if err := s.EditChat(eng, fd, root.ID, bad, uBob); !errors.Is(err, ErrInvalidChat) {
			t.Fatalf("edit to %d characters: %v", len(bad), err)
		}
	}
	if err := s.EditChat(eng, fd, "nosuch", "x", uBob); !errors.Is(err, ErrInvalidChat) {
		t.Fatalf("unknown id: %v", err)
	}
	// a resolved thread is reopened first
	if _, err := s.PostChat(eng, fd, chat.Message{Resolves: root.ID}, uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.EditChat(eng, fd, root.ID, "later", uBob); !errors.Is(err, ErrInvalidChat) || textOf(t, s, fd, root.ID).Text != "the password is in the vault" {
		t.Fatalf("edit in a resolved thread: %v", err)
	}
}

// A delete leaves a tombstone in place and nothing of the text anywhere in
// the database the store writes: the row, the kept earlier texts, the
// notices. It works in a resolved thread too.
func TestDeleteChatLeavesNoText(t *testing.T) {
	s, _, fd := newFinding(t)
	if err := s.db.AddMembers(eng, "carol"); err != nil {
		t.Fatal(err)
	}
	fid := load(t, s, fd).F.Meta.ID
	root, err := s.PostChat(eng, fd, chat.Message{Text: "first MARKER-A"}, uBob)
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := s.PostChat(eng, fd, chat.Message{Text: "reply one", Reply: root.ID}, uAlice)
	r2, _ := s.PostChat(eng, fd, chat.Message{Text: "reply two", Reply: root.ID}, uCarol)
	if err := s.EditChat(eng, fd, root.ID, "second MARKER-B", uBob); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PostChat(eng, fd, chat.Message{Resolves: root.ID}, uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteChat(eng, fd, root.ID, uBob); err != nil {
		t.Fatal(err)
	}
	m := textOf(t, s, fd, root.ID)
	if !m.Deleted || m.Text != "" || m.User != "bob" || !m.TS.Equal(root.TS) {
		t.Fatalf("tombstone %+v", m)
	}
	// the thread, its replies and their order stay
	msgs, _ := s.Chat(eng, fd)
	var th *chat.Thread
	for _, it := range chat.Timeline(msgs) {
		if it.Thread != nil && it.Thread.Root.ID == root.ID {
			th = it.Thread
		}
	}
	if th == nil || len(th.Replies) != 2 || th.Replies[0].ID != r1.ID || th.Replies[1].ID != r2.ID || !th.Resolved {
		t.Fatalf("the thread after the delete: %+v", th)
	}
	for _, q := range []string{"SELECT count(*) FROM chat WHERE text LIKE '%MARKER%'", "SELECT count(*) FROM chat_edits WHERE text LIKE '%MARKER%'", "SELECT count(*) FROM audit WHERE detail LIKE '%MARKER%'"} {
		var n int
		if err := s.DB().QueryRow(q).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: %d %v", q, n, err)
		}
	}
	rows, _ := s.DB().AuditLog(10)
	if len(rows) == 0 || rows[0].Action != "chat.delete" || rows[0].Actor != "bob" || rows[0].Target != eng+"/"+fid || rows[0].Detail != "message "+root.ID {
		t.Fatalf("audit %+v", rows)
	}
	// again: no error, no second audit row; an edit of it is refused
	if err := s.DeleteChat(eng, fd, root.ID, uBob); err != nil {
		t.Fatal(err)
	}
	if again, _ := s.DB().AuditLog(10); len(again) != len(rows) {
		t.Fatal("a second delete wrote an audit row")
	}
	if err := s.EditChat(eng, fd, root.ID, "back", uBob); !errors.Is(err, ErrInvalidChat) {
		t.Fatalf("edit of a deleted message: %v", err)
	}
}

// A director and a lead of the engagement delete another account's message, for
// a password whose writer is gone; the row says who did. They do not edit it,
// and a lead of another engagement does neither.
func TestDeleteChatByAManager(t *testing.T) {
	s, _, fd := newFinding(t)
	fid := load(t, s, fd).F.Meta.ID
	post := func() chat.Message {
		t.Helper()
		m, err := s.PostChat(eng, fd, chat.Message{Text: "the password is MARKER"}, uBob)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m := post()
	const refused = "only its writer, a director or a lead of this engagement can delete a message"
	if err := s.DeleteChat(eng, fd, m.ID, uAlice); !denied(err) || err.Error() != refused {
		t.Fatalf("a pentester: %v", err)
	}
	roleOn(t, s, eng, "alice", MemberLead)
	for _, u := range []config.User{uDora, uAlice} {
		m := post()
		if err := s.EditChat(eng, fd, m.ID, "rewritten", u); !denied(err) {
			t.Fatalf("%s edits: %v", u.Username, err)
		}
		if err := s.DeleteChat(eng, fd, m.ID, u); err != nil {
			t.Fatalf("%s: %v", u.Username, err)
		}
		if got := textOf(t, s, fd, m.ID); !got.Deleted || got.Text != "" || got.User != "bob" || got.DeletedBy != u.Username {
			t.Fatalf("%s left %+v", u.Username, got)
		}
		if rows, _ := s.DB().AuditLog(1); len(rows) != 1 || rows[0].Action != "chat.delete" || rows[0].Actor != u.Username || rows[0].Target != eng+"/"+fid || rows[0].Detail != "message "+m.ID {
			t.Fatalf("audit %+v", rows)
		}
	}
	if err := s.DeleteChat(eng, fd, m.ID, uBob); err != nil {
		t.Fatal(err)
	}
	if got := textOf(t, s, fd, m.ID); got.DeletedBy != "bob" {
		t.Fatalf("the writer's own delete: %+v", got)
	}
	a := gitrepo.Author{Name: "alice", Email: "alice@yars.local"}
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "Beta"}, a); err != nil {
		t.Fatal(err)
	}
	if err := s.db.AddMembers("beta", "alice", "bob"); err != nil {
		t.Fatal(err)
	}
	ref, err := s.CreateFinding("beta", "Other", a)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.PostChat("beta", ref.Dir, chat.Message{Text: "beta's"}, uBob)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteChat("beta", ref.Dir, other.ID, uAlice); !denied(err) {
		t.Fatalf("a lead of acme in beta: %v", err)
	}
}

// A message is its writer's to edit: another account is refused, and for a
// workflow event, a resolve marker, a check's thread and an AI reply written
// for the account everybody is, a director too, and so is every change on an
// archived engagement and through another engagement's or finding's address.
// Each refusal leaves the row.
func TestChatEditRights(t *testing.T) {
	s, _, fd := ready(t)
	fid := load(t, s, fd).F.Meta.ID
	root, err := s.PostChat(eng, fd, chat.Message{Text: "bob's question"}, uBob)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	if err := s.DB().TxFor(eng, func(tx *db.Tx) error {
		for _, m := range []chat.Message{
			{ID: "ev1", TS: at, User: "bob", Event: "return", Text: "the reason"},
			{ID: "chk1", TS: at, User: "bob", Kind: chat.KindCheck, Text: "a check's thread"},
			{ID: "ai1", TS: at, User: "bob", Kind: chat.KindAI, Reply: "chk1", Text: "the AI's reply"},
			{ID: "res1", TS: at, User: "bob", Resolves: "chk1"},
		} {
			if err := tx.AddMessage(eng, fid, m); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	same := func(what string) {
		t.Helper()
		msgs, _ := s.Chat(eng, fd)
		want := map[string]string{root.ID: "bob's question", "ev1": "the reason", "chk1": "a check's thread", "ai1": "the AI's reply", "res1": ""}
		for _, m := range msgs {
			if m.Text != want[m.ID] || m.Deleted || !m.Edited.IsZero() {
				t.Fatalf("%s: message %s changed: %+v", what, m.ID, m)
			}
		}
	}
	for _, id := range []string{"ev1", "chk1", "ai1", "res1"} {
		if err := s.EditChat(eng, fd, id, "mine now", uBob); !denied(err) {
			t.Fatalf("edit of %s: %v", id, err)
		}
		if err := s.DeleteChat(eng, fd, id, uBob); !denied(err) {
			t.Fatalf("delete of %s: %v", id, err)
		}
		if err := s.DeleteChat(eng, fd, id, uDora); !denied(err) {
			t.Fatalf("delete of %s by a director: %v", id, err)
		}
		same(id)
	}
	for _, u := range []struct {
		name string
		edit error
		del  error
	}{
		{"alice", s.EditChat(eng, fd, root.ID, "rewritten", uAlice), s.DeleteChat(eng, fd, root.ID, uAlice)},
		{"carol", s.EditChat(eng, fd, root.ID, "rewritten", uCarol), s.DeleteChat(eng, fd, root.ID, uCarol)},
	} {
		if !denied(u.edit) || !denied(u.del) {
			t.Fatalf("%s on bob's message: %v, %v", u.name, u.edit, u.del)
		}
		same(u.name)
	}
	// the id of a message in another engagement, and in another finding
	a := gitrepo.Author{Name: "alice", Email: "alice@yars.local"}
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "Beta"}, a); err != nil {
		t.Fatal(err)
	}
	if err := s.db.AddMembers("beta", "bob"); err != nil {
		t.Fatal(err)
	}
	bref, err := s.CreateFinding("beta", "Other", a)
	if err != nil {
		t.Fatal(err)
	}
	bd := bref.Dir
	other, err := s.PostChat("beta", bd, chat.Message{Text: "beta's message"}, uBob)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EditChat(eng, fd, other.ID, "x", uBob); !errors.Is(err, ErrInvalidChat) {
		t.Fatalf("beta's message through acme: %v", err)
	}
	if err := s.DeleteChat(eng, fd, other.ID, uBob); !errors.Is(err, ErrInvalidChat) {
		t.Fatalf("beta's message deleted through acme: %v", err)
	}
	if got, _ := s.Chat("beta", bd); len(got) != 1 || got[0].Text != "beta's message" || got[0].Deleted {
		t.Fatalf("beta's message: %+v", got)
	}
	// archived: every write is refused, the writer's too
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.EditChat(eng, fd, root.ID, "after the archive", uBob); !errors.Is(err, ErrArchived) {
		t.Fatalf("edit on an archived engagement: %v", err)
	}
	if err := s.DeleteChat(eng, fd, root.ID, uBob); !errors.Is(err, ErrArchived) {
		t.Fatalf("delete on an archived engagement: %v", err)
	}
	same("archived")
}
