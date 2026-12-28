package store

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
)

const (
	finishedMsg  = "start: a move that a stop cut off was finished"
	takenBackMsg = "start: a move that a stop cut off was taken back"
	unsettledMsg = "start: a move that a stop cut off is not settled"
)

// cleanTrees puts the engagements' work trees to their last commits, as each
// start does before Recover.
func cleanTrees(t *testing.T, s *Store, dir string, es ...string) {
	t.Helper()
	for _, e := range es {
		git(t, repoOf(dir, e), "reset", "-q", "--hard")
		git(t, repoOf(dir, e), "clean", "-qfd")
		s.Invalidate(e)
	}
}

// A stop at any step of a move: the next start ends it one way or the other. As
// long as the finding is not in the new engagement it is where it was, with its
// threads, and nothing is left there. Then it is there and only there.
func TestRecoverMove(t *testing.T) {
	for step, landed := range map[string]bool{"row": false, "evidence": false, "files": false, "target": true, "talk": true, "source": true} {
		t.Run(step, func(t *testing.T) {
			s, dir, fd := newFinding(t)
			beside(t, s)
			accounts(t, s, []config.User{uAlice, uDora}, "alice")
			_, p := withEvidence(t, s, fd, "cap.pcap")
			if _, err := s.PostChat(eng, fd, chatMsgText("hello"), uBob); err != nil {
				t.Fatal(err)
			}
			stopMove(t, s, step, func() { s.MoveFinding(eng, fd, "beta", true, uDora) })
			cleanTrees(t, s, dir, eng, "beta")

			s2, out := restarted(t, s)
			res := recovered(t, s2)
			if l := openMoves(t, s2); len(l) != 0 {
				t.Fatalf("rows %+v", l)
			}
			team, err := s2.db.Members("beta")
			if err != nil {
				t.Fatal(err)
			}
			at, other, msg := eng, "beta", takenBackMsg
			if landed {
				at, other, msg = "beta", eng, finishedMsg
			}
			if got := texts(t, s2, at, fd); !slices.Equal(got, []string{"hello"}) {
				t.Errorf("the comments %q", got)
			}
			if attachmentIn(t, s2, at, fd, "cap.pcap").Purged {
				t.Error("the evidence is gone")
			}
			leftNothing(t, dir, other, fd)
			if l := evidenceFiles(t, dir, other); len(l) != 0 {
				t.Errorf("%s has the evidence %v", other, l)
			}
			recs := out.With(msg)
			if len(recs) != 1 || len(out.Records()) != 1 || recs[0].Str("eng") != eng || recs[0].Str("finding") != "F-001" || recs[0].Str("to") != "beta" || recs[0].Str("to_finding") != "F-001" {
				t.Errorf("log:\n%s", out.Text())
			}
			if landed {
				if !slices.Equal(res.Replayed, []string{"beta/F-001"}) || !slices.Equal(team, []string{"alice"}) {
					t.Errorf("%+v, the team %v", res, team)
				}
				if l := repairs(t, s2); len(l) != 1 || l[0].Actor != "yars" || l[0].Target != "beta/F-001" || l[0].Detail != "a move was finished" {
					t.Errorf("repairs %+v", l)
				}
				if l := auditOf(t, s2, "finding.move"); len(l) != 1 || l[0].Actor != "dora" {
					t.Errorf("the audit log %+v", l)
				}
				if m := lastEvent(t, s2, "beta", fd, EventMove); m.User != "dora" {
					t.Errorf("%+v", m)
				}
			} else {
				if len(res.Replayed) != 0 || len(repairs(t, s2)) != 0 || len(team) != 0 || EvidenceHeld(dir, "beta", p) {
					t.Errorf("%+v, the team %v", res, team)
				}
				if err := s2.UpdateSection(eng, fd, "Impact", "new", "", uAlice); err != nil {
					t.Errorf("a write afterwards: %v", err)
				}
			}
			heads := git(t, repoOf(dir, eng), "rev-parse", "HEAD") + git(t, repoOf(dir, "beta"), "rev-parse", "HEAD")
			s3, out := restarted(t, s)
			if res := recovered(t, s3); len(res.Replayed) != 0 || len(out.Records()) != 0 ||
				heads != git(t, repoOf(dir, eng), "rev-parse", "HEAD")+git(t, repoOf(dir, "beta"), "rev-parse", "HEAD") {
				t.Errorf("a second start: %+v\n%s", res, out.Text())
			}
		})
	}
}

// An attachment that cannot be read when a move is taken back may be a pointer
// too: the bytes that the others point at go from the new engagement all the
// same, and the log says that some may be left.
func TestRecoverMoveUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	s, dir, fd := newFinding(t)
	beside(t, s)
	_, p := withEvidence(t, s, fd, "cap.pcap")
	addFile(t, s, fd, "zqname7f3kq.txt", []byte("GET / HTTP/1.1\n"), uAlice)
	stopMove(t, s, "evidence", func() { s.MoveFinding(eng, fd, "beta", false, uDora) })
	cleanTrees(t, s, dir, eng, "beta")
	if !EvidenceHeld(dir, "beta", p) {
		t.Fatal("the move had brought nothing yet")
	}
	file := filepath.Join(folderIn(dir, eng, fd), "attachments", "zqname7f3kq.txt")
	if err := os.Chmod(file, 0); err != nil {
		t.Fatal(err)
	}
	s2, out := restarted(t, s)
	recovered(t, s2)
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	if !EvidenceHeld(dir, eng, p) || EvidenceHeld(dir, "beta", p) || len(openMoves(t, s2)) != 0 {
		t.Errorf("held here %v, there %v, rows %+v", EvidenceHeld(dir, eng, p), EvidenceHeld(dir, "beta", p), openMoves(t, s2))
	}
	recs := out.With("move: the evidence of a finding that did not move is not removed")
	if len(recs) != 1 || recs[0].Str("eng") != "beta" || !strings.Contains(out.Text(), "engagements/"+eng+" F-001: ") || strings.Contains(out.Text(), "zqname7f3kq") {
		t.Errorf("log:\n%s", out.Text())
	}
}

// A database can come from an upload. A row whose names are none goes, and no
// file is touched.
func TestRecoverMoveBadRow(t *testing.T) {
	good := db.Move{FromEng: eng, FromFid: "F-001", FromDir: "F-001-sql-injection", ToEng: "beta", ToFid: "F-007", ToDir: "F-007-x", By: "dora", At: "2026-12-01T10:00:00Z"}
	for name, change := range map[string]func(m *db.Move){
		"from":            func(m *db.Move) { m.FromEng = "../x" },
		"to":              func(m *db.Move) { m.ToEng = "../x" },
		"to nowhere":      func(m *db.Move) { m.ToEng = "" },
		"the ID":          func(m *db.Move) { m.FromFid = "../x" },
		"the new ID":      func(m *db.Move) { m.ToFid = "../x" },
		"the folder":      func(m *db.Move) { m.FromDir = "../x" },
		"the new folder":  func(m *db.Move) { m.ToDir = "F-007-x/../../../x" },
		"another number":  func(m *db.Move) { m.ToDir = "F-008-x" },
		"the same twice":  func(m *db.Move) { m.ToEng = eng },
		"a longer number": func(m *db.Move) { m.FromDir = "F-0011" },
	} {
		t.Run(name, func(t *testing.T) {
			s, dir, fd := newFinding(t)
			beside(t, s)
			m := good
			change(&m)
			if err := s.db.Tx(func(tx *db.Tx) error { return tx.PutMove(m) }); err != nil {
				t.Fatal(err)
			}
			raw, head := rawFile(t, dir, fd), commits(t, dir)
			s2, out := restarted(t, s)
			if res := recovered(t, s2); len(res.Replayed) != 0 || len(openMoves(t, s2)) != 0 {
				t.Errorf("%+v, rows %+v", res, openMoves(t, s2))
			}
			if len(out.With("start: a move that names no finding is dropped; nothing was changed")) != 1 {
				t.Errorf("log:\n%s", out.Text())
			}
			if string(rawFile(t, dir, fd)) != string(raw) || commits(t, dir) != head {
				t.Error("the finding was changed")
			}
		})
	}
}

// A restored backup can have the threads at the new number and the finding
// where it was: they come back.
func TestRecoverMoveTalkAhead(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	if _, err := s.PostChat(eng, fd, chatMsgText("hello"), uBob); err != nil {
		t.Fatal(err)
	}
	stopMove(t, s, "talk", func() { s.MoveFinding(eng, fd, "beta", false, uDora) })
	git(t, repoOf(dir, "beta"), "reset", "-q", "--hard", "HEAD~1")
	s.Invalidate("beta")
	s2, out := restarted(t, s)
	recovered(t, s2)
	if got := texts(t, s2, eng, fd); !slices.Equal(got, []string{"hello"}) || len(openMoves(t, s2)) != 0 || len(out.With(takenBackMsg)) != 1 {
		t.Errorf("the comments %q, log:\n%s", got, out.Text())
	}
	if msgs, err := s2.db.Messages("beta", "F-001"); err != nil || len(msgs) != 0 {
		t.Errorf("left there: %+v %v", msgs, err)
	}
	if got := events(t, s2, fd); len(got) != 0 {
		t.Errorf("the events %q", got)
	}
}

// The finding reached the new engagement, and a push deleted it there, or gave
// it another number, while the move waited: it does not come back here.
func TestRecoverMoveGoneThere(t *testing.T) {
	for name, push := range map[string]func(t *testing.T, repo, fd string){
		"deleted": func(t *testing.T, repo, fd string) { git(t, repo, "rm", "-rq", "findings/"+fd) },
		"another number": func(t *testing.T, repo, fd string) {
			git(t, repo, "mv", "findings/"+fd, "findings/F-009-sql-injection")
			p := filepath.Join(repo, "findings", "F-009-sql-injection", "finding.md")
			b, err := os.ReadFile(p)
			if err == nil {
				err = os.WriteFile(p, []byte(strings.Replace(string(b), "F-001", "F-009", 1)), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, dir, fd := newFinding(t)
			beside(t, s)
			if _, err := s.PostChat(eng, fd, chatMsgText("hello"), uBob); err != nil {
				t.Fatal(err)
			}
			waiting(t, s, dir, fd, false)()
			push(t, repoOf(dir, "beta"), fd)
			commitIn(t, s, dir, "beta", "push")
			s2, out := restarted(t, s)
			recovered(t, s2)
			leftNothing(t, dir, eng, fd)
			leftNothing(t, dir, "beta", fd)
			if len(openMoves(t, s2)) != 0 || len(out.With(finishedMsg)) != 1 || len(out.With(takenBackMsg)) != 0 {
				t.Errorf("open %v, log:\n%s", openMoves(t, s2), out.Text())
			}
			if msgs, err := s2.db.Messages(eng, "F-001"); err != nil || len(msgs) != 0 {
				t.Errorf("the comments are back: %+v %v", msgs, err)
			}
		})
	}
}

// With the finding in neither engagement, or a git that does not answer,
// nothing is guessed: the row and the threads stay for the next start.
func TestRecoverMoveUnsettled(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, dir, fd string){
		"in neither": func(t *testing.T, dir, fd string) {
			git(t, repoOf(dir, eng), "rm", "-rq", "findings/"+fd)
			git(t, repoOf(dir, eng), "commit", "-qm", "gone")
		},
		"git fails there": func(t *testing.T, dir, _ string) {
			if err := os.Remove(filepath.Join(repoOf(dir, "beta"), ".git", "HEAD")); err != nil {
				t.Fatal(err)
			}
		},
		"git fails here": func(t *testing.T, dir, _ string) {
			if err := os.Remove(filepath.Join(repoOf(dir, eng), ".git", "HEAD")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, dir, fd := newFinding(t)
			beside(t, s)
			if _, err := s.PostChat(eng, fd, chatMsgText("hello"), uBob); err != nil {
				t.Fatal(err)
			}
			stopMove(t, s, "row", func() { s.MoveFinding(eng, fd, "beta", false, uDora) })
			damage(t, dir, fd)
			s2, out := restarted(t, s)
			s2.Recover() // the damaged repository may fail what follows
			if l := openMoves(t, s2); len(l) != 1 {
				t.Errorf("rows %+v", l)
			}
			if msgs, err := s2.db.Messages(eng, "F-001"); err != nil || len(msgs) != 1 {
				t.Errorf("the comments %+v %v", msgs, err)
			}
			if len(out.With(unsettledMsg)) != 1 || len(out.With(finishedMsg))+len(out.With(takenBackMsg)) != 0 {
				t.Errorf("log:\n%s", out.Text())
			}
		})
	}
}

// A move that is done stays done: a folder somebody put back is not deleted.
func TestRecoverDoneMoveLeft(t *testing.T) {
	s, dir, fd := newFinding(t)
	beside(t, s)
	moveTo(t, s, eng, fd, "beta")
	git(t, repoOf(dir, eng), "revert", "--no-edit", "HEAD")
	s2, out := restarted(t, s)
	if res := recovered(t, s2); len(res.Replayed) != 0 || len(out.Records()) != 0 {
		t.Errorf("%+v\n%s", res, out.Text())
	}
	if _, err := os.Stat(filepath.Join(folderIn(dir, eng, fd), "finding.md")); err != nil {
		t.Error(err)
	}
	if _, ok, err := s2.db.MoveFrom(eng, "F-001"); err != nil || !ok {
		t.Errorf("the row is gone (%v)", err)
	}
}
