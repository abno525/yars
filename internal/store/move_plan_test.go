package store

import (
	"bytes"
	"errors"
	"image/color"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// beside makes engagement beta next to the test engagement of s.
func beside(t *testing.T, s *Store) {
	t.Helper()
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "Beta"}, alice); err != nil {
		t.Fatal(err)
	}
}

// What keeps a finding where it is, each with its words.
func TestMoveBlock(t *testing.T) {
	state := func(st db.State) func(*testing.T, *Store, string, string) {
		return func(t *testing.T, s *Store, _, fd string) { putState(t, s, fd, st) }
	}
	inFolder := func(name string) func(*testing.T, *Store, string, string) {
		return func(t *testing.T, s *Store, dir, fd string) {
			p := filepath.Join(dir, "engagements", eng, "findings", fd, name)
			if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte("mine"), 0o600)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, c := range map[string]struct {
		make func(t *testing.T, s *Store, dir, fd string)
		want string
	}{
		"a draft":         {func(*testing.T, *Store, string, string) {}, ""},
		"in verification": {state(db.State{Status: "verification"}), ""},
		"an attachment":   {inFolder("attachments/notes.txt"), ""},
		"archived": {func(t *testing.T, s *Store, _, _ string) {
			if err := s.Archive(eng, uDora); err != nil {
				t.Fatal(err)
			}
		}, ErrArchived.Error()},
		"complete":  {state(db.State{Status: "complete"}), "F-001 is complete; revert it first"},
		"reported":  {state(db.State{Status: "reported"}), "F-001 is reported; revert it first"},
		"withdrawn": {state(db.State{Status: "withdrawn"}), "F-001 is withdrawn; restore it first"},
		"a retest's copy": {state(db.State{Status: "draft", RetestSource: "old/F-001-sql"}),
			"F-001 is the copy of a finding in a retest; it stays there"},
		"retested": {func(t *testing.T, s *Store, _, _ string) { retestFirst(t, s, "rt", eng) },
			"F-001 has a copy in the retest rt; it stays here"},
		"a check": {func(t *testing.T, s *Store, _, _ string) { s.setRunning(eng+"/F-001", 1, false) },
			"a check of F-001 is running; wait or cancel it"},
		"redacted": {func(t *testing.T, s *Store, _, fd string) {
			if _, err := s.AddAttachment(eng, fd, "shot.png", pngBytes(t, color.White), uAlice); err != nil {
				t.Fatal(err)
			}
			if err := s.ReplaceAttachment(eng, fd, "shot.png", pngBytes(t, color.Black), uAlice); err != nil {
				t.Fatal(err)
			}
		}, "shot.png was redacted; purge its original from the history first"},
		"a file beside":       {inFolder("notes.txt"), "the folder of F-001 holds notes.txt, which would be lost; remove it first"},
		"a folder beside":     {inFolder("poc/run.sh"), "the folder of F-001 holds poc, which would be lost; remove it first"},
		"a hidden attachment": {inFolder("attachments/.env"), "the folder of F-001 holds attachments/.env, which would be lost; remove it first"},
		"a front matter that cannot be edited": {func(t *testing.T, s *Store, dir, fd string) {
			p := filepath.Join(dir, "engagements", eng, "findings", fd, "finding.md")
			if err := os.WriteFile(p, []byte("---\n{id: F-001, title: X, author: alice}\n---\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "the front matter must be written one key per line (title: X), not between { }"},
		"two folders with its number": {func(t *testing.T, s *Store, dir, _ string) {
			p := filepath.Join(dir, "engagements", eng, "findings", "F-001-other", "finding.md")
			if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte("---\nid: F-001\ntitle: X\n---\n"), 0o600)); err != nil {
				t.Fatal(err)
			}
		}, "two folders have the number F-001; give one of them another first"},
	} {
		t.Run(name, func(t *testing.T) {
			s, dir, fd := newFinding(t)
			c.make(t, s, dir, fd)
			err := s.MoveBlock(load(t, s, fd), uDora)
			if c.want == "" && err != nil || c.want != "" && (err == nil || err.Error() != c.want) {
				t.Fatalf("%v, want %q", err, c.want)
			}
			if c.want != "" && !denied(err) && !errors.Is(err, ErrArchived) {
				t.Errorf("%T is no refusal", err)
			}
		})
	}
	// a folder that another number is in: the end of a move looks for it
	s, dir, fd := newFinding(t)
	findings := filepath.Join(dir, "engagements", eng, "findings")
	if err := os.Rename(filepath.Join(findings, fd), filepath.Join(findings, "F-004-sql")); err != nil {
		t.Fatal(err)
	}
	if err := s.MoveBlock(load(t, s, "F-004-sql"), uDora); !denied(err) || err.Error() != "the folder of F-001 is named F-004-sql; rename it first" {
		t.Errorf("another number in the folder's name: %v", err)
	}
}

// What keeps a finding out of one engagement, and who would not see it there.
func TestMoveInto(t *testing.T) {
	aiOff := func(t *testing.T, s *Store, id string) {
		t.Helper()
		if err := s.SetEngagementAI(id, false, uDora); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		to, want string
		make     func(t *testing.T, s *Store, dir, fd string)
	}{
		"open":     {"beta", "", nil},
		"the same": {eng, "pick another engagement", nil},
		"unknown":  {"gamma", "pick another engagement", nil},
		"no name":  {"../beta", "pick another engagement", nil},
		"archived": {"beta", "beta is archived", func(t *testing.T, s *Store, _, _ string) {
			if err := s.Archive("beta", uDora); err != nil {
				t.Fatal(err)
			}
		}},
		"does not read": {"beta", "pick another engagement", func(t *testing.T, s *Store, dir, _ string) {
			if err := os.WriteFile(filepath.Join(dir, "engagements", "beta", "engagement.yaml"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"deleted, its folder put back": {"beta", "pick another engagement", func(t *testing.T, s *Store, _, _ string) {
			if err := s.db.DeleteEngagement(db.DeletedEngagement{Eng: "beta", DeletedBy: "dora"}, "x"); err != nil {
				t.Fatal(err)
			}
		}},
		"AI off here":  {"beta", "AI is off in " + eng + " and on in beta", func(t *testing.T, s *Store, _, _ string) { aiOff(t, s, eng) }},
		"AI off there": {"beta", "", func(t *testing.T, s *Store, _, _ string) { aiOff(t, s, "beta") }},
		"AI off in both": {"beta", "", func(t *testing.T, s *Store, _, _ string) {
			aiOff(t, s, eng)
			aiOff(t, s, "beta")
		}},
		"purged there": {"beta", "shot.png was purged from the history of beta", func(t *testing.T, s *Store, dir, fd string) {
			if _, err := s.AddAttachment(eng, fd, "shot.png", pngBytes(t, color.White), uAlice); err != nil {
				t.Fatal(err)
			}
			id := git(t, filepath.Join(dir, "engagements", eng), "rev-parse", "HEAD:findings/"+fd+"/attachments/shot.png")
			if _, err := s.db.AddPurgedBlobs("beta", "old.png", []string{id}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s, dir, fd := newFinding(t)
			beside(t, s)
			if c.make != nil {
				c.make(t, s, dir, fd)
			}
			_, err := s.MoveInto(load(t, s, fd), c.to)
			if c.want == "" && err != nil || c.want != "" && (!denied(err) || err.Error() != c.want) {
				t.Fatalf("%v, want %q", err, c.want)
			}
		})
	}
}

// The authors who would lose sight of the finding are named; an account that
// is disabled, deleted or does not see it today is not.
func TestMoveIntoMissing(t *testing.T) {
	s, _, fd := newFinding(t)
	beside(t, s)
	pen := func(n string) config.User { return config.User{Username: n, Role: "pentester"} }
	left := pen("left")
	left.Disabled = true
	accounts(t, s, []config.User{uAlice, pen("pen2"), pen("pen3"), pen("off"), left, uDora}, "alice", "pen2", "pen3", "left")
	if err := s.db.AddMembers("beta", "pen3"); err != nil {
		t.Fatal(err)
	}
	withCoAuthors(t, s, fd, "dora", "gone", "left", "off", "pen2", "pen3")
	missing, err := s.MoveInto(load(t, s, fd), "beta")
	if slices.Sort(missing); err != nil || !slices.Equal(missing, []string{"alice", "pen2"}) {
		t.Fatalf("%v %v", missing, err)
	}
}

// Every engagement a finding could move to, with what MoveInto says of it.
func TestMoveTargets(t *testing.T) {
	s, _, fd := newFinding(t)
	pen := func(n string) config.User { return config.User{Username: n, Role: "pentester"} }
	accounts(t, s, []config.User{uAlice, pen("pen2"), pen("off"), uDora}, "alice", "pen2")
	withCoAuthors(t, s, fd, "dora", "off", "pen2")
	for _, id := range []string{"beta", "closed", "gone", "noai", "same-team"} {
		if err := s.CreateEngagement(Engagement{ID: id, Name: "The " + id}, alice); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(
		s.db.AddMembers("same-team", "alice", "pen2"),
		s.db.AddMembers("noai", "alice"),
		s.SetEngagementAI("noai", false, uDora),
		s.Archive("closed", uDora),
		s.db.DeleteEngagement(db.DeletedEngagement{Eng: "gone", DeletedBy: "dora"}, "x"),
	); err != nil {
		t.Fatal(err)
	}
	want := []MoveTarget{
		{ID: "beta", Name: "The beta", Missing: []string{"alice", "pen2"}},
		{ID: "noai", Name: "The noai", Missing: []string{"pen2"}, AIOff: true},
		{ID: "same-team", Name: "The same-team"},
	}
	check := func(what string) {
		t.Helper()
		got, err := s.MoveTargets(load(t, s, fd), uDora)
		if err != nil {
			t.Fatal(err)
		}
		for i := range got {
			slices.Sort(got[i].Missing)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v\nwant %+v", what, got, want)
		}
		// the list and the move agree
		for _, x := range got {
			missing, err := s.MoveInto(load(t, s, fd), x.ID)
			if slices.Sort(missing); denied(err) != x.Refused || err == nil && !slices.Equal(missing, x.Missing) {
				t.Errorf("%s: MoveInto(%s) %v %v", what, x.ID, missing, err)
			}
		}
	}
	check("AI on")
	if err := s.SetEngagementAI(eng, false, uDora); err != nil {
		t.Fatal(err)
	}
	want[0].Refused, want[2].Refused = true, true
	check("AI off")
}

// moveRow records a move of finding fid of the test engagement to beta's
// F-007, done or not.
func moveRow(t *testing.T, s *Store, fid string, done bool) {
	t.Helper()
	if err := s.db.Tx(func(tx *db.Tx) error {
		if err := tx.PutMove(db.Move{FromEng: eng, FromFid: fid, FromDir: fid + "-x", ToEng: "beta", ToFid: "F-007", ToDir: "F-007-x", By: "dora", At: "2026-12-01T10:00:00Z"}); err != nil || !done {
			return err
		}
		return tx.EndMove(eng, fid)
	}); err != nil {
		t.Fatal(err)
	}
}

// A finding that is being moved, or was moved while a request was on its way,
// takes no write, and nothing of the refused one stays.
func TestMovedTakesNoWrite(t *testing.T) {
	for name, done := range map[string]bool{"being moved": false, "moved": true} {
		t.Run(name, func(t *testing.T) {
			s, dir, fd, _ := fixReady(t, "a foo here", "", removeFoo)
			m, err := s.PostChat(eng, fd, chatMsgText("look at this"), uBob)
			if err != nil {
				t.Fatal(err)
			}
			run, err := s.StartCheck(eng, fd, uAlice)
			if err != nil {
				t.Fatal(err)
			}
			s.WaitChecks()
			check := checkThreads(t, s, fd)["Impact"].Root.ID
			moveRow(t, s, "F-001", done)

			rows, state, head := rowsHeld(t, s, eng), stateOf(t, s, fd), commits(t, dir)
			said, err := s.Chat(eng, fd)
			if err != nil {
				t.Fatal(err)
			}
			writes := map[string]func() error{
				"a comment": func() error { _, err := s.PostChat(eng, fd, chatMsgText("more"), uBob); return err },
				"an answer": func() error {
					_, err := s.PostChat(eng, fd, chat.Message{Text: "yes", Reply: m.ID}, uAlice)
					return err
				},
				"an edited comment": func() error { return s.EditChat(eng, fd, m.ID, "look there", uBob) },
				"a deleted comment": func() error { return s.DeleteChat(eng, fd, m.ID, uBob) },
				"a dismissal": func() error {
					return s.DismissWhy(eng, fd, "no-foo", "section:Impact", "foo", "house style", uAlice)
				},
				"a dismissal taken back": func() error { return s.Undismiss(eng, fd, "no-sql", "title", "SQL", uBob) },
				"a submit":               func() error { return s.Transition(eng, fd, workflow.Submit, "", uAlice) },
				"reviewers":              func() error { return s.SetReviewers(eng, fd, []string{"bob", "rev2"}, uAlice) },
				"the end of a check": func() error {
					return s.db.TxFor(eng, func(tx *db.Tx) error { return finishCheck(tx, run.ID, eng, "F-001", nil) })
				},
			}
			if !done { // the folder is gone afterwards
				writes["a text"] = func() error { return s.UpdateSection(eng, fd, "Impact", "new", "", uAlice) }
				writes["a severity"] = func() error { return s.UpdateSeverity(eng, fd, "low", "", uDora) }
				writes["an attachment"] = func() error {
					_, err := s.AddAttachment(eng, fd, "req.txt", []byte("GET / HTTP/1.1\r\n"), uAlice)
					return err
				}
				writes["evidence"] = func() error {
					_, err := s.AddFile(eng, fd, "cap.pcap", bytes.NewReader(fileOf(pcapHead, 5000)), m17Pen)
					return err
				}
			}
			for what, write := range writes {
				if err := write(); !denied(err) || !errors.Is(err, ErrConflict) || err.Error() != "the finding was moved; reload the page" {
					t.Errorf("%s: %v", what, err)
				}
			}
			s.replyAI(eng, "F-001", check, uAlice, "done")

			if now := rowsHeld(t, s, eng); now != rows {
				t.Errorf("the rows were\n%s\nand are\n%s", rows, now)
			}
			if now := stateOf(t, s, fd); now.Status != state.Status || !slices.Equal(now.Reviewers, state.Reviewers) {
				t.Errorf("the state was %+v and is %+v", state, now)
			}
			if now, err := s.Chat(eng, fd); err != nil || len(now) != len(said) || !slices.ContainsFunc(now, func(x chat.Message) bool { return x.ID == m.ID && x.Text == "look at this" }) {
				t.Errorf("the chat was %+v and is %+v (%v)", said, now, err)
			}
			if now := commits(t, dir); now != head {
				t.Errorf("%s commits, now %s", head, now)
			}
			noEvidence(t, dir)
		})
	}
}

// Another finding of the engagement is as open as ever.
func TestMoveLeavesOthersOpen(t *testing.T) {
	s, _, fd := ready(t)
	other, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	moveRow(t, s, other.F.Meta.ID, false)
	_, chatErr := s.PostChat(eng, fd, chatMsgText("hello"), uBob)
	if err := errors.Join(chatErr, s.UpdateSection(eng, fd, "Impact", "new", "", uAlice), s.Transition(eng, fd, workflow.Submit, "", uAlice)); err != nil {
		t.Fatal(err)
	}
}

// A rename in Admin, Structure goes through every finding: one that waits for
// the end of its move does not stop it half way.
func TestRenameNamesWhileMoving(t *testing.T) {
	s, _, fd := ready(t)
	if err := s.UpdateSection(eng, fd, "Impact", "DB read", "", alice); err != nil {
		t.Fatal(err)
	}
	moveRow(t, s, "F-001", false)
	if _, err := s.RenameNames("section", toBusiness, alice); err != nil {
		t.Fatal(err)
	}
	if got := bodyOf(load(t, s, fd).F, "Business impact"); got != "DB read" {
		t.Fatalf("the section %q", got)
	}
}

// The end of a move writes in both engagements: neither is archived before.
func TestArchiveWhileMoving(t *testing.T) {
	s, _, _ := newFinding(t)
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "B"}, alice); err != nil {
		t.Fatal(err)
	}
	moveRow(t, s, "F-001", false)
	for _, e := range []string{eng, "beta"} {
		if err := s.Archive(e, uDora); !denied(err) || err.Error() != "the move of F-001 is not finished; press Move again first" {
			t.Errorf("%s: %v", e, err)
		}
		if s.Archived(e) {
			t.Errorf("%s is archived", e)
		}
	}
	if err := s.db.Tx(func(tx *db.Tx) error { return tx.EndMove(eng, "F-001") }); err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{eng, "beta"} {
		if err := s.Archive(e, uDora); err != nil {
			t.Errorf("%s, the move done: %v", e, err)
		}
	}
}

// Nor is one deleted, by hand or by the retention. An archived engagement has
// an open move only in a folder that was restored; the daily run deletes it
// once the move is settled.
func TestDeleteWhileMoving(t *testing.T) {
	s, dir := doomed(t)
	moveRow(t, s, "F-002", false)
	before, head := holds(t, s, dir, eng), git(t, dir, "rev-parse", "HEAD")
	if err := deleteEng(t, s); !denied(err) || !strings.Contains(err.Error(), "the move of F-002 is not finished") {
		t.Fatalf("by hand: %v", err)
	}
	whole(t, s, dir, "by hand", before, head)

	if err := errors.Join(s.db.SetRetention(db.Retention{ArchiveDays: 30}), s.db.SetSetting(db.RetainArchiveFromKey, ago(365))); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE engagement_meta SET archived_at = ? WHERE eng = ?", ago(400), eng); err != nil {
		t.Fatal(err)
	}
	if n := s.DeleteDue(time.Now(), never); n != 0 {
		t.Fatalf("the retention deleted %d", n)
	}
	whole(t, s, dir, "by the retention", before, head)
	if err := s.db.Tx(func(tx *db.Tx) error { return tx.DropMove(eng, "F-002") }); err != nil {
		t.Fatal(err)
	}
	if n := s.DeleteDue(time.Now(), never); n != 1 {
		t.Fatalf("the move settled, the retention deleted %d", n)
	}
	gone(t, s, dir, "by the retention")
}
