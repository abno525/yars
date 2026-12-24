package store

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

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
