package store

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
)

// count is how many events of kind r holds.
func (r *recorder) count(kind string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, e := range r.evs {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

// A retest's starting team (the source's, with the retester) is told as a
// team made on the website is: engagement.created, then engagement.team with
// each name once. A retest with nobody on it tells no team.
func TestRetestTeamEvent(t *testing.T) {
	s, _, fd := newFinding(t)
	canReview(t, s, eng, "bob")
	approve(t, s, eng, fd)
	noTeam(t, s, eng)
	accounts(t, s, []config.User{uCarol, {Username: "dave", Role: "pentester"}}, "alice", "carol")
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "Retest"}, eng, []string{fd}, "dave", uDora); err != nil {
		t.Fatal(err)
	}
	if k := rec.kinds(); !slices.Equal(k, []string{EventEngCreated, EventTeam, EventRetest}) {
		t.Fatalf("events %v", k)
	}
	if e := rec.last(EventTeam); e.Eng != "rt" || e.Actor != "dora" || !slices.Equal(e.Added, []string{"alice", "carol", "dave"}) || len(e.Removed) != 0 {
		t.Fatalf("team %+v", e)
	}
	// the retester on the source's team already is named once
	if err := s.CreateRetest(Engagement{ID: "rt2", Name: "Retest 2"}, eng, []string{fd}, "carol", uDora); err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventTeam); e.Eng != "rt2" || !slices.Equal(e.Added, []string{"alice", "carol"}) || rec.count(EventTeam) != 2 {
		t.Fatalf("team %d %+v", rec.count(EventTeam), e)
	}
	// a source with no team and no retester: no team to tell
	for _, u := range []string{"alice", "carol"} {
		if err := s.RemoveMember(eng, u, uDora); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateRetest(Engagement{ID: "rt3", Name: "Retest 3"}, eng, []string{fd}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if rec.count(EventTeam) != 4 || rec.last(EventTeam).Eng != eng || rec.last(EventEngCreated).Eng != "rt3" {
		t.Fatalf("events %v", rec.kinds())
	}
}

// A dismissal that resolves its result's open thread is told as Resolve is:
// one chat.resolved by the person who dismissed, with the marker, the thread
// and its section. A Check that reopens or resolves its own result threads
// tells none (its check.finished is the event); nor is the dismissal's
// reason a chat.posted.
func TestDismissResolvedEvent(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, checkRules)
	if err := s.UpdateSection(eng, fd, "Impact", "a foo here", "", alice); err != nil {
		t.Fatal(err)
	}
	checked(t, s, fd)
	th := checkThreads(t, s, fd)["Impact"]
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.DismissWhy(eng, fd, "no-foo", "section:Impact", "foo", "zqreason7f3kq", uAlice); err != nil {
		t.Fatal(err)
	}
	if !checkThreads(t, s, fd)["Impact"].Resolved {
		t.Fatal("the thread is open")
	}
	e := rec.last(EventResolved)
	if rec.count(EventResolved) != 1 || e.Action != "resolve" || e.Reply != th.Root.ID || e.Section != "Impact" || e.Actor != "alice" ||
		e.Eng != eng || e.Fid != load(t, s, fd).F.Meta.ID || e.Text != "" || rec.count(EventChat) != 0 {
		t.Fatalf("%v %+v", rec.kinds(), e)
	}
	msgs, err := s.Chat(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(msgs, func(m chat.Message) bool { return m.ID == e.MsgID }); i < 0 || msgs[i].Resolves != th.Root.ID || msgs[i].User != "alice" {
		t.Fatalf("marker %q in %+v", e.MsgID, msgs)
	}
	// restored, the next Check reopens the thread; fixed, the one after
	// resolves it: neither is told
	if err := s.Undismiss(eng, fd, "no-foo", "section:Impact", "foo", uAlice); err != nil {
		t.Fatal(err)
	}
	checked(t, s, fd)
	if checkThreads(t, s, fd)["Impact"].Resolved {
		t.Fatal("the Check did not reopen the thread")
	}
	s.UpdateSection(eng, fd, "Impact", "clean now", "", alice)
	checked(t, s, fd)
	if !checkThreads(t, s, fd)["Impact"].Resolved || rec.count(EventResolved) != 1 {
		t.Fatalf("%v", rec.kinds())
	}
}

// A push that deletes a finding tells finding.deleted with what the finding
// was, and the pages hear of it. A renamed folder is the same finding, one that
// came and went in the push was never told, and a text that does not parse
// names no finding.
func TestPushDeletedEvent(t *testing.T) {
	s, dir, fd := newFinding(t)
	ed := repoOf(dir, eng)
	rec := &recorder{}
	s.OnEvent(rec.add)
	var told []string
	s.OnChange(func(c Change) { told = append(told, c.Fid+" "+c.Kind) })
	push := func(what string, do func(), want ...string) {
		t.Helper()
		n := len(rec.kinds())
		s.ReceivePush(eng, uDora, do)
		if got := rec.kinds()[n:]; !slices.Equal(got, want) {
			t.Fatalf("%s: %v, want %v", what, got, want)
		}
	}
	commit := func(msg string) { git(t, ed, "add", "-A"); git(t, ed, "commit", "-qm", msg) }
	write := func(name, text string) {
		t.Helper()
		p := filepath.Join(ed, "findings", name, "finding.md")
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(text), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	const second = "---\nid: F-002\ntitle: XSS\nauthor: alice\n---\n"

	push("a rename", func() {
		git(t, ed, "mv", "findings/"+fd, "findings/F-001-login")
		commit("rename")
	})
	push("made and deleted", func() {
		write("F-002-xss", second)
		commit("made")
		git(t, ed, "rm", "-rq", "findings/F-002-xss")
		commit("deleted")
	})
	push("another file of it", func() {
		write("F-001-login/attachments", "not a finding")
		commit("a file")
	}, EventUpdated)
	push("a deletion", func() {
		git(t, ed, "rm", "-rq", "findings/F-001-login")
		commit("deleted")
	}, EventDeleted)
	if e := rec.last(EventDeleted); e.Eng != eng || e.Fid != "F-001" || e.Dir != "F-001-login" || e.Title != "SQL injection" || e.Author != "alice" || e.Actor != "dora" {
		t.Fatalf("%+v", e)
	}
	if !slices.Contains(told, "F-001 "+ChangeContent) {
		t.Fatalf("the pages were told %v", told)
	}
	// its other files stay in the folder: only finding.md makes it a finding
	push("made with a file", func() {
		write("F-004-csrf", "---\nid: F-004\ntitle: CSRF\nauthor: alice\n---\n")
		write("F-004-csrf/attachments", "a file")
		commit("made")
	}, EventCreated)
	push("a rename that leaves the file", func() {
		if err := os.Mkdir(filepath.Join(ed, "findings", "F-004-forgery"), 0o755); err != nil {
			t.Fatal(err)
		}
		git(t, ed, "mv", "findings/F-004-csrf/finding.md", "findings/F-004-forgery/finding.md")
		commit("rename")
	}, EventUpdated)
	told = nil
	push("a deletion that leaves the file", func() {
		git(t, ed, "mv", "findings/F-004-csrf/attachments", "findings/F-004-forgery/attachments")
		git(t, ed, "rm", "-q", "findings/F-004-forgery/finding.md")
		commit("deleted")
	}, EventDeleted)
	if e := rec.last(EventDeleted); e.Fid != "F-004" || e.Dir != "F-004-forgery" || !slices.Contains(told, "F-004 "+ChangeContent) {
		t.Fatalf("%+v, the pages were told %v", e, told)
	}
	push("a text that does not parse", func() { write("F-003-bad", "no front matter"); commit("bad") })
	push("and its deletion", func() { git(t, ed, "rm", "-rq", "findings/F-003-bad"); commit("deleted") })
	// refused: nothing landed
	write("F-002-xss", second)
	commit("made")
	push("a push that did not land", func() {})
}

// Each change a webhook can take is told once, after it is stored, with its
// own fields: an engagement and a retest made, a retest's result (not when it
// was so already), a thread resolved and reopened, an archive and its undo,
// the team's change (only the names that changed) and a merge.
func TestWebhookEvents(t *testing.T) {
	s, _ := srcFixture(t)
	noTeam(t, s, eng) // its retest tells of no team
	rec := &recorder{}
	s.OnEvent(rec.add)

	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "Beta web", Client: "Beta"}, uDora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventEngCreated); e.Eng != "beta" || e.Actor != "dora" || e.Title != "Beta web" || e.Type != "pentest" || e.Source != "" || e.Fid != "" {
		t.Fatalf("engagement created %+v", e)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{"F-001-sql-injection"}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventEngCreated); e.Eng != "rt" || e.Type != "retest" || e.Source != eng || e.Title != "RT" || rec.count(EventEngCreated) != 2 {
		t.Fatalf("retest created %+v", e)
	}

	for range 2 { // the second is no change
		if err := s.SetRetestResult("rt", "F-001-sql-injection", "fixed", uDora); err != nil {
			t.Fatal(err)
		}
	}
	if e := rec.last(EventRetestResult); rec.count(EventRetestResult) != 1 || e.State != "fixed" || e.Eng != "rt" || e.Fid != "F-001" || e.Actor != "dora" {
		t.Fatalf("retest result %d %+v", rec.count(EventRetestResult), e)
	}

	if err := s.db.AddMembers(eng, "alice", "bob"); err != nil {
		t.Fatal(err)
	}
	root, err := s.PostChat(eng, "F-002-xss", chat.Message{Text: "which host?", Section: "Impact"}, uBob)
	if err != nil {
		t.Fatal(err)
	}
	marker, err := s.PostChat(eng, "F-002-xss", chat.Message{Resolves: root.ID}, uBob)
	if err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventResolved); e.Action != "resolve" || e.Reply != root.ID || e.MsgID != marker.ID || e.Section != "Impact" || e.Text != "" ||
		e.Fid != "F-002" || e.Actor != "bob" {
		t.Fatalf("resolved %+v", e)
	}
	if _, err := s.PostChat(eng, "F-002-xss", chat.Message{Reopens: root.ID}, uAlice); err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventResolved); e.Action != "reopen" || e.Reply != root.ID || e.Actor != "alice" || rec.count(EventResolved) != 2 {
		t.Fatalf("reopened %+v", e)
	}
	// a resolve is not a chat message
	if rec.count(EventChat) != 1 {
		t.Fatalf("chat events %d", rec.count(EventChat))
	}

	if err := s.AddMembers("beta", []string{"alice", "bob"}, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.AddMembers("beta", []string{"alice"}, uDora); err != nil { // already on it
		t.Fatal(err)
	}
	if e := rec.last(EventTeam); rec.count(EventTeam) != 1 || !slices.Equal(e.Added, []string{"alice", "bob"}) || len(e.Removed) != 0 || e.Eng != "beta" || e.Actor != "dora" {
		t.Fatalf("team %d %+v", rec.count(EventTeam), e)
	}
	for range 2 { // the second takes nobody off
		if err := s.RemoveMember("beta", "bob", uDora); err != nil {
			t.Fatal(err)
		}
	}
	if e := rec.last(EventTeam); rec.count(EventTeam) != 2 || !slices.Equal(e.Removed, []string{"bob"}) || len(e.Added) != 0 {
		t.Fatalf("team %d %+v", rec.count(EventTeam), e)
	}

	if err := s.Archive("beta", uDora); err != nil {
		t.Fatal(err)
	}
	s.Archive("beta", uDora) // archived already
	if e := rec.last(EventEngArchived); rec.count(EventEngArchived) != 1 || e.Action != "archive" || e.Eng != "beta" || e.Actor != "dora" {
		t.Fatalf("archived %d %+v", rec.count(EventEngArchived), e)
	}
	if err := s.Unarchive("beta", uDora); err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventEngArchived); rec.count(EventEngArchived) != 2 || e.Action != "unarchive" {
		t.Fatalf("unarchived %+v", e)
	}

	if err := s.UpdateSection(eng, "F-002-xss", "Impact", "reflected in the search page", "", alice); err != nil {
		t.Fatal(err)
	}
	if err := s.Merge(eng, "F-002-xss", "F-003-csrf", uDora); err != nil {
		t.Fatal(err)
	}
	if e := rec.last(EventMerged); rec.count(EventMerged) != 1 || e.Fid != "F-003" || e.Source != "F-002" || e.Eng != eng || e.Actor != "dora" {
		t.Fatalf("merged %+v", e)
	}
}
