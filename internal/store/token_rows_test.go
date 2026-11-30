package store

import (
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/workflow"
)

// withToken is u acting through API token id (an MCP call).
func withToken(u config.User, id int64) config.User {
	u.Token = id
	return u
}

// lastEvent is the newest chat row of the finding with workflow event ev.
func lastEvent(t *testing.T, s *Store, engID, fd, ev string) chat.Message {
	t.Helper()
	msgs, err := s.Chat(engID, fd)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Event == ev {
			return msgs[i]
		}
	}
	t.Fatalf("no %s event in %+v", ev, msgs)
	return chat.Message{}
}

// The chat rows a write through a token leaves name the token: the retest
// result's event, the report event of a send, a resolve marker. The token is
// the account's for the call, never one the caller's message carries.
func TestTokenOnEveryChatRow(t *testing.T) {
	s, _ := srcFixture(t)
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRetestResult("rt", "F-001-sql-injection", "fixed", withToken(uDora, 12)); err != nil {
		t.Fatal(err)
	}
	if m := lastEvent(t, s, "rt", "F-001-sql-injection", "retest"); m.Token != 12 || m.User != "dora" {
		t.Fatalf("retest result event %+v", m)
	}

	s, _, fd := ready(t)
	for _, step := range []struct {
		act workflow.Action
		u   config.User
	}{{workflow.Submit, uAlice}, {workflow.Clear, uBob}, {workflow.Approve, uDora}} {
		if err := s.Transition(eng, fd, step.act, "", step.u); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.MarkExported(eng, fd, "Jira", withToken(uAlice, 13)); err != nil {
		t.Fatal(err)
	}
	if m := lastEvent(t, s, eng, fd, "report"); m.Token != 13 || m.Text != "Jira" {
		t.Fatalf("report event %+v", m)
	}

	root, err := s.PostChat(eng, fd, chat.Message{Text: "Is this right?", Token: 99}, uBob)
	if err != nil {
		t.Fatal(err)
	}
	if root.Token != 0 {
		t.Fatalf("a person's message took the caller's token: %+v", root)
	}
	if _, err := s.PostChat(eng, fd, chat.Message{Resolves: root.ID, Token: 99}, withToken(uBob, 14)); err != nil {
		t.Fatal(err)
	}
	msgs, err := s.Chat(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for _, m := range msgs {
		if m.ID == root.ID || m.Resolves == root.ID {
			got = append(got, m.Token)
		}
	}
	if len(got) != 2 || got[0] != 0 || got[1] != 14 {
		t.Fatalf("message and resolve marker tokens %v, want [0 14]", got)
	}
}
