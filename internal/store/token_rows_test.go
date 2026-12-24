package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// The events a write through a token emits carry its number, so its notices
// can name it: a content edit, an attachment, a new finding, a reviewer
// list, a transition, a chat message. A person's own write carries none.
func TestEventsNameTheToken(t *testing.T) {
	s, _, fd := ready(t)
	rec := &recorder{}
	s.OnEvent(rec.add)
	agent := alice
	agent.Token = 9
	check := func(what, kind string, want int64) {
		t.Helper()
		if e := rec.last(kind); e.Token != want {
			t.Fatalf("%s: %s event %+v, want token %d", what, kind, e, want)
		}
	}
	if err := s.UpdateSection(eng, fd, "Impact", "by hand", "", alice); err != nil {
		t.Fatal(err)
	}
	check("a person's edit", EventUpdated, 0)
	if err := s.UpdateSection(eng, fd, "Impact", "by the agent", "", agent); err != nil {
		t.Fatal(err)
	}
	check("an edit", EventUpdated, 9)
	if _, err := s.AddAttachment(eng, fd, "req.txt", []byte("GET / HTTP/1.1\n"), withToken(uAlice, 10)); err != nil {
		t.Fatal(err)
	}
	check("an attachment", EventUpdated, 10)
	if _, err := s.CreateFinding(eng, "XSS", agent); err != nil {
		t.Fatal(err)
	}
	check("a new finding", EventCreated, 9)
	if err := s.SetReviewers(eng, fd, []string{"bob", "carol"}, withToken(uAlice, 11)); err != nil {
		t.Fatal(err)
	}
	check("a reviewer list", EventReviewers, 11)
	if err := s.Transition(eng, fd, workflow.Submit, "", withToken(uAlice, 12)); err != nil {
		t.Fatal(err)
	}
	check("a transition", EventStatus, 12)
	if _, err := s.PostChat(eng, fd, chat.Message{Text: "@bob have a look"}, withToken(uAlice, 13)); err != nil {
		t.Fatal(err)
	}
	check("a chat message", EventChat, 13)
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
	if err := s.MarkExported(eng, fd, "Jira", "", "", withToken(uAlice, 13)); err != nil {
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

// A dismissal through a token names it on both rows it leaves in the
// result's thread: the reason and the resolve marker.
func TestDismissNamesTheToken(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, checkRules)
	checked(t, s, fd)
	if err := s.DismissWhy(eng, fd, "no-sql", "title", "SQL", "in the glossary", withToken(uBob, 17)); err != nil {
		t.Fatal(err)
	}
	msgs, err := s.Chat(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	var reason, marker int64
	for _, m := range msgs {
		if m.Reply != "" && m.Text == "in the glossary" {
			reason = m.Token
		}
		if m.Resolves != "" {
			marker = m.Token
		}
	}
	if reason != 17 || marker != 17 {
		t.Fatalf("the reason names %d, the marker %d, want 17: %+v", reason, marker, msgs)
	}
}

// A merge through a token names it in both findings: the source's withdraw,
// the target's merge event and commit; and when the merge fails, on the
// event and the chat row that put the source back.
func TestMergeNamesTheToken(t *testing.T) {
	s, dir := withEngagement(t)
	rec := &recorder{}
	s.OnEvent(rec.add)
	dst, _ := s.CreateFinding(eng, "Dst", alice)
	src, _ := s.CreateFinding(eng, "Src", alice)
	s.UpdateSection(eng, src.Dir, "Impact", "Src text.", "", alice)
	fp := filepath.Join(dir, "engagements", eng, "findings", dst.Dir, "finding.md")
	b, err := os.ReadFile(fp)
	if err != nil {
		t.Fatal(err)
	}
	// an unclosed fence in the target makes the merged text invalid
	os.WriteFile(fp, []byte(strings.Replace(string(b), "## Impact\n", "## Impact\n\n```\nopen fence\n", 1)), 0o644)
	if err := s.Merge(eng, src.Dir, dst.Dir, withToken(uDora, 15)); !errors.Is(err, ErrInvalidBody) {
		t.Fatalf("merge into a broken target: %v", err)
	}
	if m := lastEvent(t, s, eng, src.Dir, "revise"); m.Token != 15 {
		t.Errorf("the source put back: %+v", m)
	}
	if e := rec.last(EventStatus); e.Action != "revise" || e.Token != 15 {
		t.Errorf("the event of the source put back: %+v", e)
	}
	os.WriteFile(fp, b, 0o644)
	if err := s.Merge(eng, src.Dir, dst.Dir, withToken(uDora, 16)); err != nil {
		t.Fatal(err)
	}
	if m := lastEvent(t, s, eng, src.Dir, "withdraw"); m.Token != 16 {
		t.Errorf("the source's withdraw: %+v", m)
	}
	if m := lastEvent(t, s, eng, dst.Dir, EventMerge); m.Token != 16 || m.Text != "F-002" {
		t.Errorf("the target's merge event: %+v", m)
	}
}
