package store

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/workflow"
)

func TestVisibility(t *testing.T) {
	s, _ := withEngagement(t)
	noTeam(t, s, eng)
	if s.CanSee(uAlice, eng) {
		t.Fatal("non-member sees the engagement")
	}
	if err := s.AddMembers(eng, []string{"alice"}, uDora); err != nil {
		t.Fatal(err)
	}
	if !s.CanSee(uAlice, eng) || s.CanSee(uBob, eng) {
		t.Fatal("membership")
	}
	// directors and admins see every engagement
	admin := config.User{Username: "ann", Role: "pentester", IsAdmin: true}
	if !s.CanSee(uDora, eng) || !s.CanSee(admin, eng) {
		t.Fatal("director or admin can't see")
	}
	if v, _ := s.Visible(uDora); !v.All() {
		t.Fatalf("director's set %v", v)
	}
	if v, _ := s.Visible(uAlice); v.All() || !v.Has(eng) || len(v.engs) != 1 {
		t.Fatalf("alice's set %v", v)
	}
	if v, _ := s.Visible(uBob); !v.Set() || v.All() || len(v.engs) != 0 {
		t.Fatalf("bob's set %v", v)
	}
	// only directors and admins change the team
	if err := s.AddMembers(eng, []string{"bob"}, uAlice); !denied(err) {
		t.Fatalf("pentester changed the team: %v", err)
	}
	if err := s.RemoveMember(eng, "alice", admin); err != nil {
		t.Fatal(err)
	}
	if s.CanSee(uAlice, eng) {
		t.Fatal("removed member still sees it")
	}
	l, _ := s.DB().AuditLog(10)
	if len(l) != 2 || l[0].Action != "eng.member.remove" || l[0].Actor != "ann" || l[1].Action != "eng.member.add" || l[1].Target != eng {
		t.Fatalf("audit %+v", l)
	}
	// without a database (a local clone) everything is visible
	nodb := New(s.repo, config.Default(), nil)
	if !nodb.CanSee(uAlice, eng) {
		t.Fatal("clone hides engagements")
	}
}

func TestArchiveIsReadOnly(t *testing.T) {
	s, _, fd := ready(t)
	if _, err := s.PostChat(eng, fd, chat.Message{Text: "before"}, uBob); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, uAlice); !denied(err) {
		t.Fatalf("pentester archived: %v", err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if !s.Archived(eng) {
		t.Fatal("not archived")
	}
	if e, _ := s.Engagement(eng); !e.Archived {
		t.Fatal("engagement does not say archived")
	}
	writes := map[string]error{
		"section":   s.UpdateSection(eng, fd, "Impact", "x", "", uAlice),
		"title":     s.UpdateTitle(eng, fd, "New", uDora),
		"severity":  s.UpdateSeverity(eng, fd, "low", "", uAlice),
		"details":   s.UpdateDetails(eng, fd, map[string]string{"Location": "x"}, "", uAlice),
		"submit":    s.Transition(eng, fd, workflow.Submit, "", uAlice),
		"reviewers": s.SetReviewers(eng, fd, []string{"carol"}, uDora),
		"result":    s.SetRetestResult(eng, fd, "fixed", uDora),
	}
	_, writes["override"] = s.UpdateCVSSRows(eng, fd, CVSSChange{Vector: ptr(vec98), Severity: ptr("medium"), SeverityReason: "lab host"}, uAlice)
	_, writes["chat"] = s.PostChat(eng, fd, chat.Message{Text: "after"}, uBob)
	_, writes["create"] = s.CreateFinding(eng, "Another", alice)
	_, writes["check"] = s.StartCheck(eng, fd, uAlice)
	writes["dismiss"] = s.Dismiss(eng, fd, "r", "q", uDora)
	for k, err := range writes {
		if !errors.Is(err, ErrArchived) {
			t.Errorf("%s on an archived engagement: %v", k, err)
		}
	}
	// reading still works
	if _, err := s.Finding(eng, fd); err != nil {
		t.Fatal(err)
	}
	if msgs, _ := s.Chat(eng, fd); len(msgs) != 1 {
		t.Fatalf("chat %+v", msgs)
	}
	// reopening is for directors only (an admin flag is not enough)
	if err := s.Unarchive(eng, config.User{Username: "ann", Role: "reviewer", IsAdmin: true}); !denied(err) {
		t.Fatalf("non-director reopened: %v", err)
	}
	if err := s.Unarchive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSection(eng, fd, "Impact", "x", "", uAlice); err != nil {
		t.Fatal(err)
	}
	l, _ := s.DB().AuditLog(10)
	if len(l) != 2 || l[0].Action != "eng.unarchive" || l[1].Action != "eng.archive" || l[1].Actor != "dora" {
		t.Fatalf("audit %+v", l)
	}
}

// committedState is the workflow.yaml at HEAD of the engagement repo at ed.
func committedState(t *testing.T, ed string) map[string]any {
	t.Helper()
	text := git(t, ed, "show", "HEAD:"+StateFileName)
	var out map[string]any
	if err := yaml.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	return out
}

// onlyStatus is the status of the one finding in a state file.
func onlyStatus(t *testing.T, state map[string]any) any {
	t.Helper()
	list, _ := state["findings"].([]any)
	if len(list) != 1 {
		t.Fatalf("findings %v", state["findings"])
	}
	return list[0].(map[string]any)["status"]
}

// wantClean fails when the work tree of the repo at ed is not as HEAD has it.
func wantClean(t *testing.T, ed string) {
	t.Helper()
	if st := git(t, ed, "status", "--porcelain"); st != "" {
		t.Fatalf("work tree:\n%s", st)
	}
}

// lockIndex makes every commit in the repo at ed fail until it is undone.
func lockIndex(t *testing.T, ed string) (undo func()) {
	t.Helper()
	lock := filepath.Join(ed, ".git", "index.lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return func() { os.Remove(lock) }
}

// archiveRows are the audit rows of archiving and reopening, newest first.
func archiveRows(t *testing.T, s *Store) []string {
	t.Helper()
	l, err := s.DB().AuditLog(50)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range l {
		if a.Action == "eng.archive" || a.Action == "eng.unarchive" {
			out = append(out, a.Actor+" "+a.Action)
		}
	}
	return out
}

// Archiving commits the workflow state, and nothing else, as the director:
// the file's archived is the row's.
func TestArchiveWritesState(t *testing.T) {
	s, _ := completed(t)
	ed := filepath.Join(s.Repo().Dir, "engagements", eng)
	before := git(t, ed, "rev-parse", "HEAD")
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if got := logOf(t, ed, "%P|%an|%ae|%s"); got != before+"|dora|dora@yars.local|engagement "+eng+": archive" {
		t.Fatalf("commit %q", got)
	}
	if got := git(t, ed, "show", "--name-only", "--format=", "HEAD"); got != StateFileName {
		t.Fatalf("committed %q", got)
	}
	wantClean(t, ed)
	m, err := s.EngMeta(eng)
	if err != nil || !m.Archived || m.ArchivedBy != "dora" {
		t.Fatalf("row %+v %v", m, err)
	}
	state := committedState(t, ed)
	archived, _ := state["archived"].(map[string]any)
	wantEntry(t, archived, map[string]any{"by": "dora", "at": m.ArchivedAt})
	if st := onlyStatus(t, state); st != "complete" {
		t.Fatalf("status %v", st)
	}
	if got := git(t, ed, "show", "HEAD:"+StateFileName); got+"\n" != stateText(t, s, eng) {
		t.Fatalf("committed:\n%s", got)
	}
}

// The database says archived before the commit is made: a workflow step takes
// no lock, so one that landed between the read of the state and the row would
// stand and be missing in the file for good. Here git waits in a hook.
func TestArchiveClosesFirst(t *testing.T) {
	s, dir, fd := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	hooks := filepath.Join(ed, ".git", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	mark, goOn := filepath.Join(hooks, "reached"), filepath.Join(hooks, "go-on")
	hook := "#!/bin/sh\n: > .git/hooks/reached\nn=0\nwhile [ ! -e .git/hooks/go-on ] && [ $n -lt 600 ]; do sleep 0.05; n=$((n+1)); done\n"
	if err := os.WriteFile(filepath.Join(hooks, "pre-commit"), []byte(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Archive(eng, uDora) }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(mark); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the commit did not reach its hook")
		}
	}
	late := s.Withdraw(eng, fd, WithdrawAs{Type: "other"}, "late", uAlice, nil)
	if err := os.WriteFile(goOn, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !errors.Is(late, ErrArchived) {
		t.Fatalf("a step while the archive's commit is made: %v", late)
	}
	if st := onlyStatus(t, committedState(t, ed)); st != "draft" {
		t.Fatalf("status %v", st)
	}
}

// A second Archive changes nothing: the row keeps the first name and time,
// which the committed file says too.
func TestArchiveTwice(t *testing.T) {
	s, dir, _ := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	const first = "2026-12-01T10:00:00Z"
	if _, err := s.db.Exec("UPDATE engagement_meta SET archived_at = ? WHERE eng = ?", first, eng); err != nil {
		t.Fatal(err)
	}
	head := git(t, ed, "rev-parse", "HEAD")
	if err := s.Archive(eng, config.User{Username: "dan", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	if m, err := s.EngMeta(eng); err != nil || m.ArchivedBy != "dora" || m.ArchivedAt != first {
		t.Fatalf("row %+v %v", m, err)
	}
	if now := git(t, ed, "rev-parse", "HEAD"); now != head {
		t.Fatalf("committed again: %s", logOf(t, ed, "%an|%s"))
	}
	if n := rec.count(EventEngArchived); n != 1 {
		t.Fatalf("%d events", n)
	}
	if got := archiveRows(t, s); !slices.Equal(got, []string{"dan eng.archive", "dora eng.archive"}) {
		t.Fatalf("audit %v", got)
	}
}

// A row that does not read is not one that says open: Archive would put a
// second name over the first and commit again, and Reopen would say that it
// worked.
func TestArchiveRowUnreadable(t *testing.T) {
	s, dir, _ := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	head := git(t, ed, "rev-parse", "HEAD")
	// a name that is NULL fails the read, and no write
	for _, q := range []string{"DROP COLUMN archived_by", "ADD COLUMN archived_by TEXT"} {
		if _, err := s.db.Exec("ALTER TABLE engagement_meta " + q); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Unarchive(eng, uDora); err == nil {
		t.Error("reopened without a look at the row")
	}
	if err := s.Archive(eng, config.User{Username: "dan", Role: "director"}); err == nil {
		t.Error("archived without a look at the row")
	}
	if now := git(t, ed, "rev-parse", "HEAD"); now != head {
		t.Errorf("committed: %s", logOf(t, ed, "%an|%s"))
	}
	if got := archiveRows(t, s); !slices.Equal(got, []string{"dora eng.archive"}) {
		t.Errorf("audit %v", got)
	}
}

// When the file cannot be committed, the engagement is not archived: nothing
// is told, and it goes on as before.
func TestArchiveCommitFails(t *testing.T) {
	s, dir, fd := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	rec := &recorder{}
	s.OnEvent(rec.add)
	head := git(t, ed, "rev-parse", "HEAD")
	undo := lockIndex(t, ed)
	err := s.Archive(eng, uDora)
	undo()
	if err == nil {
		t.Fatal("archived though git cannot commit")
	}
	if m, err := s.EngMeta(eng); err != nil || m.Archived {
		t.Fatalf("row %+v %v", m, err)
	}
	if rec.count(EventEngArchived) != 0 || len(archiveRows(t, s)) != 0 {
		t.Fatalf("told: %v, audit %v", rec.kinds(), archiveRows(t, s))
	}
	if now := git(t, ed, "rev-parse", "HEAD"); now != head {
		t.Fatalf("HEAD was %s, is %s", head, now)
	}
	wantClean(t, ed)
	if err := s.UpdateSection(eng, fd, "Impact", "x", "", uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, uDora); err != nil || !s.Archived(eng) {
		t.Fatalf("archived at the second try: %v", err)
	}
}

// Nor is it when the state cannot be read.
func TestArchiveStateFails(t *testing.T) {
	s, dir, _ := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	head := git(t, ed, "rev-parse", "HEAD")
	if _, err := s.db.Exec("ALTER TABLE dismissals RENAME TO away"); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, uDora); err == nil || s.Archived(eng) {
		t.Fatalf("archived without its state: %v", err)
	}
	if now := git(t, ed, "rev-parse", "HEAD"); now != head {
		t.Fatalf("HEAD was %s, is %s", head, now)
	}
	wantClean(t, ed)
}

// A row that cannot be taken back either leaves the engagement archived
// without the file: the log says so.
func TestArchiveUndoFails(t *testing.T) {
	s, dir, _ := newFinding(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE UPDATE ON engagement_meta BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	undo := lockIndex(t, filepath.Join(dir, "engagements", eng))
	err := s.Archive(eng, uDora)
	undo()
	if err == nil || strings.Contains(err.Error(), "disk full") {
		t.Fatalf("the error is the commit's: %v", err)
	}
	if !s.Archived(eng) {
		t.Fatal("the row was taken back")
	}
	recs := out.With("the engagement is archived, but its workflow.yaml is not committed")
	if len(recs) != 1 || recs[0].Level != slog.LevelError || recs[0].Str("eng") != eng || !strings.Contains(recs[0].Str("err"), "disk full") {
		t.Fatalf("log:\n%s", out.Text())
	}
}

// Reopening takes the file away with one commit of its own.
func TestReopenRemovesState(t *testing.T) {
	s, dir, _ := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	head := git(t, ed, "rev-parse", "HEAD")
	if err := s.Unarchive(eng, config.User{Username: "dan", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	if got := logOf(t, ed, "%P|%an|%ae|%s"); got != head+"|dan|dan@yars.local|engagement "+eng+": reopen" {
		t.Fatalf("commit %q", got)
	}
	if got := git(t, ed, "show", "--name-status", "--format=", "HEAD"); got != "D\t"+StateFileName {
		t.Fatalf("committed %q", got)
	}
	if _, err := os.Lstat(filepath.Join(ed, StateFileName)); !os.IsNotExist(err) {
		t.Fatalf("the file is there: %v", err)
	}
	wantClean(t, ed)
	if s.Archived(eng) {
		t.Fatal("still archived")
	}
}

// An engagement archived before there was such a file is reopened without a
// commit.
func TestReopenWithoutState(t *testing.T) {
	s, dir, _ := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	head := git(t, ed, "rev-parse", "HEAD")
	if err := s.db.Archive(eng, "dora"); err != nil {
		t.Fatal(err)
	}
	if err := s.Unarchive(eng, uDora); err != nil || s.Archived(eng) {
		t.Fatalf("reopened: %v", err)
	}
	if now := git(t, ed, "rev-parse", "HEAD"); now != head {
		t.Fatalf("committed: %s", logOf(t, ed, "%an|%s"))
	}
}

// A file that cannot be taken away does not keep the engagement closed: it is
// put back, and the log says so.
func TestReopenCommitFails(t *testing.T) {
	s, dir, fd := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	head, text := git(t, ed, "rev-parse", "HEAD"), git(t, ed, "show", "HEAD:"+StateFileName)
	rec := &recorder{}
	s.OnEvent(rec.add)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	undo := lockIndex(t, ed)
	err := s.Unarchive(eng, uDora)
	undo()
	if err != nil {
		t.Fatalf("the reopening itself worked: %v", err)
	}
	if s.Archived(eng) || rec.count(EventEngArchived) != 1 || !slices.Equal(archiveRows(t, s), []string{"dora eng.unarchive", "dora eng.archive"}) {
		t.Fatalf("archived %v, events %v, audit %v", s.Archived(eng), rec.kinds(), archiveRows(t, s))
	}
	if now := git(t, ed, "rev-parse", "HEAD"); now != head {
		t.Fatalf("HEAD was %s, is %s", head, now)
	}
	if b, err := os.ReadFile(filepath.Join(ed, StateFileName)); err != nil || string(b) != text+"\n" {
		t.Fatalf("the file: %v\n%s", err, b)
	}
	wantClean(t, ed)
	recs := out.With("the engagement is reopened, but its workflow.yaml is not removed")
	if len(recs) != 1 || recs[0].Level != slog.LevelError || recs[0].Str("eng") != eng || !recs[0].Has("err") {
		t.Fatalf("log:\n%s", out.Text())
	}
	if err := s.UpdateSection(eng, fd, "Impact", "x", "", uAlice); err != nil {
		t.Fatal(err)
	}
}

// The row first: an engagement that stays archived takes no commit.
func TestReopenRowFails(t *testing.T) {
	s, dir, _ := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	head := git(t, ed, "rev-parse", "HEAD")
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE UPDATE ON engagement_meta BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.Unarchive(eng, uDora); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("err %v", err)
	}
	if now := git(t, ed, "rev-parse", "HEAD"); now != head {
		t.Fatalf("committed: %s", logOf(t, ed, "%an|%s"))
	}
	if _, err := os.Lstat(filepath.Join(ed, StateFileName)); err != nil || !s.Archived(eng) {
		t.Fatalf("the file: %v, archived %v", err, s.Archived(eng))
	}
}

// Archived again, the engagement has the state of the second time.
func TestArchiveReopenArchive(t *testing.T) {
	s, dir, fd := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if st := onlyStatus(t, committedState(t, ed)); st != "draft" {
		t.Fatalf("status %v", st)
	}
	if err := s.Unarchive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.Withdraw(eng, fd, WithdrawAs{Type: "other"}, "duplicate", uAlice, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, config.User{Username: "dan", Role: "director"}); err != nil {
		t.Fatal(err)
	}
	state := committedState(t, ed)
	archived, _ := state["archived"].(map[string]any)
	if st := onlyStatus(t, state); st != "withdrawn" || archived["by"] != "dan" {
		t.Fatalf("second file %v", state)
	}
	wantClean(t, ed)
}

// An engagement archived before there was such a file gets none later: the
// server's own passes and a Full ZIP make no commit in it.
func TestArchivedBeforeStays(t *testing.T) {
	s, dir, _ := newFinding(t)
	ed := filepath.Join(dir, "engagements", eng)
	if err := s.db.Archive(eng, "dora"); err != nil {
		t.Fatal(err)
	}
	head := git(t, ed, "rev-parse", "HEAD")
	if err := s.SyncPointers(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Compare(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ZipState(eng); err != nil {
		t.Fatal(err)
	}
	if now := git(t, ed, "rev-parse", "HEAD"); now != head {
		t.Fatalf("committed: %s", logOf(t, ed, "%an|%s"))
	}
	wantClean(t, ed)
}

// A retest of an archived engagement takes the findings along, not the file
// that says how the source stands.
func TestRetestLeavesStateFile(t *testing.T) {
	s, fd := completed(t)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	engs := filepath.Join(s.Repo().Dir, "engagements")
	if _, err := os.Lstat(filepath.Join(engs, eng, StateFileName)); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "Retest"}, eng, []string{fd}, "", uDora); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(engs, "rt", StateFileName)); !os.IsNotExist(err) {
		t.Fatalf("the source's file is in the retest: %v", err)
	}
	if rt, _ := stateEntries(t, s, "rt", 1)[0]["retest"].(map[string]any); rt["of"] != eng+"/"+fd {
		t.Fatalf("retest %v", rt)
	}
}

// The team of an archived engagement does not change: adding a member would
// give that account every finding of it. A director or an admin reopens it
// first; then both changes work again.
func TestArchivedTeamIsFixed(t *testing.T) {
	s, _ := withEngagement(t)
	noTeam(t, s, eng)
	admin := config.User{Username: "ann", Role: "pentester", IsAdmin: true}
	if err := s.AddMembers(eng, []string{"alice"}, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	audit := func() int {
		t.Helper()
		l, err := s.DB().AuditLog(50)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, a := range l {
			if a.Action == "eng.member.add" || a.Action == "eng.member.remove" {
				n++
			}
		}
		return n
	}
	before := audit()
	for _, actor := range []config.User{uDora, admin} {
		if err := s.AddMembers(eng, []string{"bob"}, actor); !errors.Is(err, ErrArchived) {
			t.Errorf("%s added a member to an archived engagement: %v", actor.Username, err)
		}
		if err := s.RemoveMember(eng, "alice", actor); !errors.Is(err, ErrArchived) {
			t.Errorf("%s removed a member of an archived engagement: %v", actor.Username, err)
		}
	}
	if m, _ := s.Members(eng); !slices.Equal(m, []string{"alice"}) {
		t.Fatalf("team of the archived engagement: %v", m)
	}
	if s.CanSee(uBob, eng) || !s.CanSee(uAlice, eng) {
		t.Fatal("who sees the archived engagement changed")
	}
	if audit() != before {
		t.Fatal("a refused team change was audited")
	}
	// a pentester is still told it is not theirs to change
	if err := s.AddMembers(eng, []string{"bob"}, uAlice); !denied(err) {
		t.Fatalf("pentester on an archived engagement: %v", err)
	}
	// reopened: both work
	if err := s.Unarchive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if err := s.AddMembers(eng, []string{"bob"}, uDora); err != nil {
		t.Fatalf("add after reopening: %v", err)
	}
	if err := s.RemoveMember(eng, "alice", admin); err != nil {
		t.Fatalf("remove after reopening: %v", err)
	}
	if m, _ := s.Members(eng); !slices.Equal(m, []string{"bob"}) {
		t.Fatalf("team after reopening: %v", m)
	}
	if audit() != before+2 {
		t.Fatalf("%d team changes audited, want %d", audit(), before+2)
	}
}

// A retest starts with the source's team plus the retester.
func TestRetestCopiesTeam(t *testing.T) {
	s, _, fd := newFinding(t)
	s.AddMembers(eng, []string{"alice"}, uDora)
	canReview(t, s, eng, "bob")
	approve(t, s, eng, fd)                // only a complete finding is retested
	accounts(t, s, []config.User{uCarol}) // the retester is an account
	if err := s.CreateRetest(Engagement{ID: "rt", Name: "Retest"}, eng, []string{fd}, "carol", uDora); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.DB().Members("rt"); !slices.Equal(m, []string{"alice", "bob", "carol"}) {
		t.Fatalf("team %v", m)
	}
	// an archived source can still be retested
	s.Archive(eng, uDora)
	if err := s.CreateRetest(Engagement{ID: "rt2", Name: "Retest 2"}, eng, []string{fd}, "", uDora); err != nil {
		t.Fatal(err)
	}
}

func TestSettingsCommitAudited(t *testing.T) {
	s, _ := newStore(t)
	err := s.EditSettings("rules: add r1", uDora.GitAuthor(), func(read func(string) ([]byte, error)) ([]SettingsFile, error) {
		return []SettingsFile{{Path: ".yars/rules/r1.yaml", Data: []byte("- id: r1\n")}}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := s.DB().AuditLog(10)
	if len(l) != 1 || l[0].Action != "settings" || l[0].Actor != "dora" || l[0].Detail != "rules: add r1" {
		t.Fatalf("audit %+v", l)
	}
}
