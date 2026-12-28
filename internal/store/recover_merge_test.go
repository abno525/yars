package store

import (
	"errors"
	"image/color"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/workflow"
)

const mergedText = "Only the second finding says this."

// toMerge is a finding fd that could be submitted, and another one, src, with
// mergedText in its Impact.
func toMerge(t *testing.T) (s *Store, dir, fd, src string) {
	t.Helper()
	s, dir, fd = ready(t)
	src = second(t, s, "Second")
	if err := s.UpdateSection(eng, src, "Impact", mergedText, "", alice); err != nil {
		t.Fatal(err)
	}
	return s, dir, fd, src
}

// waitingMerge is a merge of src into fd that waits for the engagement's lock,
// which the test holds: end lets it go on and returns its error.
func waitingMerge(t *testing.T, s *Store, src, fd string) (end func() error) {
	t.Helper()
	unlock := s.LockEngagement(eng)
	done := make(chan error, 1)
	go func() { done <- s.Merge(eng, src, fd, uDora) }()
	untilWaiting(t, s, unlock, done)
	return func() error {
		unlock()
		return <-done
	}
}

// inTarget is how often text stands in fd's file.
func inTarget(t *testing.T, dir, fd, text string) int {
	t.Helper()
	return strings.Count(string(rawFile(t, dir, fd)), text)
}

// eventsOf counts the workflow events in the chat of fd.
func eventsOf(t *testing.T, s *Store, fd string) (n int) {
	t.Helper()
	msgs, err := s.Chat(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if m.Event != "" {
			n++
		}
	}
	return n
}

// isMerged fails the test unless src is withdrawn as merged into fd, each of
// the two with one event, and the address of src leads to fd.
func isMerged(t *testing.T, s *Store, src, fd string) {
	t.Helper()
	to := load(t, s, fd)
	st := stateOf(t, s, src)
	if st.Status != workflow.Withdrawn || st.WithdrawnType != workflow.Duplicate || st.WithdrawnDup != to.F.Meta.ID ||
		st.WithdrawnReason != "merged into "+to.F.Meta.ID || st.WithdrawnBy != "dora" {
		t.Errorf("the source: %+v", st)
	}
	if m := lastEvent(t, s, eng, src, "withdraw"); m.User != "dora" || m.Text != st.WithdrawnReason {
		t.Errorf("the source's event: %+v", m)
	}
	if m := lastEvent(t, s, eng, fd, EventMerge); m.User != "dora" || m.Text != load(t, s, src).F.Meta.ID {
		t.Errorf("the target's event: %+v", m)
	}
	if n, m := eventsOf(t, s, src), eventsOf(t, s, fd); n != 1 || m != 1 {
		t.Errorf("%d events of the source, %d of the target", n, m)
	}
	if at, ok, err := s.mergedInto(load(t, s, src)); err != nil || !ok || at.Dir != to.Dir {
		t.Errorf("the source leads to %s (%v, %v)", at.Dir, ok, err)
	}
}

// A merge that waits for the engagement's lock has changed nothing: a report
// made then has the source, and a start after a stop finds both as they were.
func TestMergeThatWaitsChangesNothing(t *testing.T) {
	s, dir, fd, src := toMerge(t)
	end := waitingMerge(t, s, src, fd)
	s2, out := restarted(t, s)
	res := recovered(t, s2)
	if m := load(t, s2, src).F.Meta; m.Status != "draft" || inTarget(t, dir, fd, mergedText) != 0 || eventsOf(t, s2, src) != 0 {
		t.Errorf("while the merge waits the source is %s, with %d events", m.Status, eventsOf(t, s2, src))
	}
	if len(res.Replayed)+len(res.Unreplayed) != 0 || len(out.Records()) != 0 {
		t.Errorf("a start: %+v\n%s", res, out.Text())
	}
	// nothing is withdrawn yet, so nothing can be restored under the merge
	if err := s.Transition(eng, src, workflow.Revise, "", uDora); !denied(err) {
		t.Errorf("a restore while the merge waits: %v", err)
	}
	if err := end(); err != nil {
		t.Fatal(err)
	}
	if n := inTarget(t, dir, fd, mergedText); n != 1 {
		t.Errorf("the text is in the target %d times", n)
	}
	isMerged(t, s, src, fd)
}

// The status of both is asked again under the lock.
func TestMergeAsksTheStatusAgain(t *testing.T) {
	for _, c := range []struct {
		name, want string
		gone       func(s *Store, src, fd string) string // withdraws one, and returns it
	}{
		{"the source withdrawn", "Withdraw is only possible in", func(_ *Store, src, _ string) string { return src }},
		{"the target withdrawn", "F-001 is withdrawn", func(_ *Store, _, fd string) string { return fd }},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, dir, fd, src := toMerge(t)
			head := last(t, dir, "%H")
			end := waitingMerge(t, s, src, fd)
			gone := c.gone(s, src, fd)
			werr := s.Withdraw(eng, gone, WithdrawAs{Type: "out_of_scope"}, "not theirs", uDora, nil)
			if err := end(); !denied(err) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("merged: %v", err)
			}
			if werr != nil {
				t.Fatal(werr)
			}
			if inTarget(t, dir, fd, mergedText) != 0 || last(t, dir, "%H") != head {
				t.Error("the text is in the target")
			}
			if st := stateOf(t, s, src); st.WithdrawnType == workflow.Duplicate || (gone == fd) != (st.Status == "draft") {
				t.Errorf("the source: %+v", st)
			}
		})
	}
}

// A merge whose commit fails leaves the source as it was, without an event.
func TestFailedMergeLeavesTheSource(t *testing.T) {
	s, dir, fd, src := toMerge(t)
	before := stateOf(t, s, src)
	lock := filepath.Join(dir, "engagements", eng, ".git", "index.lock") // git cannot write its index
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err := s.Merge(eng, src, fd, uDora)
	os.Remove(lock)
	if err == nil {
		t.Fatal("merged with the index locked")
	}
	if st := stateOf(t, s, src); !reflect.DeepEqual(st, before) || eventsOf(t, s, src) != 0 || eventsOf(t, s, fd) != 0 {
		t.Errorf("the source %+v, was %+v; %d events", st, before, eventsOf(t, s, src))
	}
	if ins, err := s.DB().Intents(); err != nil || len(ins) != 0 || inTarget(t, dir, fd, mergedText) != 0 {
		t.Errorf("journal %+v (%v)", ins, err)
	}
	if err := s.Merge(eng, src, fd, uDora); err != nil {
		t.Fatal(err)
	}
	isMerged(t, s, src, fd)
}

// A source whose move to another engagement waits for its end is not merged: its
// text is there already, and the end of the move deletes this copy. One with
// nothing to move, whose merge has no commit, is no exception.
func TestMergeOfOneThatIsMoving(t *testing.T) {
	for _, text := range []string{mergedText, ""} {
		s, dir, fd := ready(t)
		beside(t, s)
		src := second(t, s, "Second")
		if text != "" {
			if err := s.UpdateSection(eng, src, "Impact", text, "", alice); err != nil {
				t.Fatal(err)
			}
		}
		waiting(t, s, dir, src, false)()
		before, head := stateOf(t, s, src), last(t, dir, "%H")
		if err := s.Merge(eng, src, fd, uDora); !denied(err) || !errors.Is(err, ErrConflict) || err.Error() != "the finding was moved; reload the page" {
			t.Errorf("with the text %q: %v", text, err)
		}
		if st := stateOf(t, s, src); !reflect.DeepEqual(st, before) || last(t, dir, "%H") != head || eventsOf(t, s, src)+eventsOf(t, s, fd) != 0 {
			t.Errorf("with the text %q the source is %+v, was %+v", text, st, before)
		}
		moveTo(t, s, eng, src, "beta")
		leftNothing(t, dir, eng, src)
	}
}

// The commit of a merge is made and the database write after it fails, as on a
// full disk: the source is still in the report and its text is in the target.
// The next change of either makes that write first, whoever presses what: the
// text is not moved a second time, and nothing is typed into a finding that is
// about to leave the report. While the database refuses the write, so is the
// change.
func TestMergeWhoseWriteFailedIsEnded(t *testing.T) {
	text := func(t *testing.T, s *Store, src string) {
		t.Helper()
		if err := s.UpdateSection(eng, src, "Impact", mergedText, "", alice); err != nil {
			t.Fatal(err)
		}
	}
	file := func(t *testing.T, s *Store, src string) {
		t.Helper()
		if _, err := s.AddAttachment(eng, src, "proof.png", pngBytes(t, color.White), alice); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		has  func(t *testing.T, s *Store, src string)
		next func(s *Store, fd, src, third string) error
		want string // the refusal ("": none)
	}{
		{"merged again", text, func(s *Store, fd, src, _ string) error { return s.Merge(eng, src, fd, uDora) }, ""},
		{"merged again, a file alone", file, func(s *Store, fd, src, _ string) error { return s.Merge(eng, src, fd, uDora) }, ""},
		{"the target edited", text, func(s *Store, fd, _, _ string) error {
			return s.UpdateSection(eng, fd, "Description", "Edited.", "", uAlice)
		}, ""},
		{"the target gets a file", file, func(s *Store, fd, _, _ string) error {
			_, err := s.AddAttachment(eng, fd, "more.png", pngBytes(t, color.Black), uAlice)
			return err
		}, ""},
		{"the source edited", text, func(s *Store, _, src, _ string) error {
			return s.UpdateSection(eng, src, "Description", "Edited.", "", uAlice)
		}, "this finding is withdrawn"},
		{"the source merged into another", text, func(s *Store, _, src, third string) error { return s.Merge(eng, src, third, uDora) }, "Withdraw is only possible in"},
		{"the source moved", text, func(s *Store, _, src, _ string) error {
			_, err := s.MoveFinding(eng, src, "beta", false, uDora)
			return err
		}, "withdrawn"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, dir, fd := ready(t)
			beside(t, s)
			src, third := second(t, s, "Second"), second(t, s, "Third")
			c.has(t, s, src)
			lg, out := logs.NewRecorder()
			s.Logger = lg
			if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE INSERT ON chat BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
				t.Fatal(err)
			}
			if err := s.Merge(eng, src, fd, uDora); err == nil || denied(err) {
				t.Fatalf("merged: %v", err)
			}
			if len(out.With("merge: the source is not withdrawn; the next change of one of the two does it, or the next start")) != 1 {
				t.Errorf("the log:\n%s", out.Text())
			}
			head := last(t, dir, "%H")
			if err := c.next(s, fd, src, third); err == nil || denied(err) || last(t, dir, "%H") != head {
				t.Errorf("with the database as it is: %v", err)
			}
			if m := load(t, s, src).F.Meta; m.Status != "draft" {
				t.Errorf("the source is %s", m.Status)
			}
			if _, err := s.db.Exec("DROP TRIGGER boom"); err != nil {
				t.Fatal(err)
			}

			rec := &recorder{}
			s.OnEvent(rec.add)
			if err := c.next(s, fd, src, third); (err == nil) != (c.want == "") || err != nil && (!denied(err) || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("afterwards: %v", err)
			}
			isMerged(t, s, src, fd)
			atts, err := s.Attachments(eng, fd)
			if err != nil {
				t.Fatal(err)
			}
			files := 0
			for _, a := range atts {
				if strings.Contains(a.Name, "proof") {
					files++
				}
			}
			if n := inTarget(t, dir, fd, mergedText); n+files != 1 || inTarget(t, dir, third, mergedText) != 0 {
				t.Errorf("the target has the text %d times and the file %d times", n, files)
			}
			// each is told once, as dora's
			if e := rec.last(EventStatus); rec.count(EventStatus) != 1 || e.Actor != "dora" || e.Fid != "F-002" || e.From != "draft" || e.To != workflow.Withdrawn || e.DuplicateOf != "F-001" {
				t.Errorf("%d withdrawals, the last %+v", rec.count(EventStatus), e)
			}
			if e := rec.last(EventMerged); rec.count(EventMerged) != 1 || e.Actor != "dora" || e.Fid != "F-001" || e.Source != "F-002" {
				t.Errorf("%d merges, the last %+v", rec.count(EventMerged), e)
			}
			if ins, err := s.DB().Intents(); err != nil || len(ins) != 0 {
				t.Errorf("journal %+v (%v)", ins, err)
			}
			if l := openMoves(t, s); len(l) != 0 {
				t.Errorf("moves %+v", l)
			}
		})
	}
}

// An archive ends such a merge too, of any finding: its file holds the state of
// all of them, and nothing changes in an archived engagement.
func TestArchiveEndsAMerge(t *testing.T) {
	s, dir, fd, src := toMerge(t)
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE INSERT ON chat BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.Merge(eng, src, fd, uDora); err == nil || denied(err) {
		t.Fatalf("merged: %v", err)
	}
	if err := s.Archive(eng, uDora); err == nil || denied(err) || s.Archived(eng) {
		t.Errorf("archived with the database as it is: %v", err)
	}
	if _, err := s.db.Exec("DROP TRIGGER boom"); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	isMerged(t, s, src, fd)
	if text := git(t, filepath.Join(dir, "engagements", eng), "show", "HEAD:"+StateFileName); !strings.Contains(text, "duplicate_of: F-001") {
		t.Errorf("%s does not have it:\n%s", StateFileName, text)
	}
	if rec.count(EventStatus) != 1 || rec.count(EventMerged) != 1 || rec.count(EventEngArchived) != 1 {
		t.Errorf("%d withdrawals, %d merges, %d archives", rec.count(EventStatus), rec.count(EventMerged), rec.count(EventEngArchived))
	}
}

// The row of a merge that has no commit goes with the next change, before a
// later one can look like that merge.
func TestRowOfAMergeWithoutCommitGoes(t *testing.T) {
	s, dir, fd, src := toMerge(t)
	now := ApprovalHash(rawFile(t, dir, fd))
	if err := s.DB().PutIntent(db.Intent{Eng: eng, Fid: "F-001", Kind: db.IntentMerge, Old: now, New: now, Merge: &db.Merge{Source: "F-002", User: "dora", File: "proof.png"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddAttachment(eng, fd, "proof.png", pngBytes(t, color.White), uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSection(eng, fd, "Impact", "Edited.", "", uAlice); err != nil {
		t.Fatal(err)
	}
	if m := load(t, s, src).F.Meta; m.Status != "draft" || eventsOf(t, s, src)+eventsOf(t, s, fd) != 0 {
		t.Errorf("the source is %s", m.Status)
	}
	if ins, err := s.DB().Intents(); err != nil || len(ins) != 0 {
		t.Errorf("journal %+v (%v)", ins, err)
	}

	// one whose target has another text than before and after the commit goes
	// too, and the log says that nobody withdrew the source
	lg, out := logs.NewRecorder()
	s.Logger = lg
	if err := s.DB().PutIntent(db.Intent{Eng: eng, Fid: "F-001", Kind: db.IntentMerge, Old: now, New: ApprovalHash([]byte("other")), Merge: &db.Merge{Source: "F-002", User: "dora"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSection(eng, src, "Description", "Edited.", "", uAlice); err != nil {
		t.Fatal(err)
	}
	if ins, err := s.DB().Intents(); err != nil || len(ins) != 0 || load(t, s, src).F.Meta.Status != "draft" {
		t.Errorf("journal %+v (%v)", ins, err)
	}
	if len(out.With("merge: the target was changed outside YARS after the commit; the source is not withdrawn")) != 1 {
		t.Errorf("the log:\n%s", out.Text())
	}
}

// A stop between a merge's commit and the withdrawal of its source: the text is
// in both, and the next start withdraws the source, as the merge would have.
func TestRecoverFinishesMergeAfterStop(t *testing.T) {
	for _, c := range []struct {
		name string
		prep func(t *testing.T, s *Store, dir, fd string) (src string)
		want string // the target's status after the start
	}{
		{"text", func(t *testing.T, s *Store, _, _ string) string {
			src := second(t, s, "Second")
			if err := s.UpdateSection(eng, src, "Impact", mergedText, "", alice); err != nil {
				t.Fatal(err)
			}
			return src
		}, "draft"},
		// the target's own file stays as it is
		{"a file alone", func(t *testing.T, s *Store, _, _ string) string {
			src := second(t, s, "Second")
			if _, err := s.AddAttachment(eng, src, "proof.png", pngBytes(t, color.White), alice); err != nil {
				t.Fatal(err)
			}
			return src
		}, "draft"},
		{"into an approved one", func(t *testing.T, s *Store, dir, fd string) string {
			src := second(t, s, "Second")
			if err := s.UpdateSection(eng, src, "Impact", mergedText, "", alice); err != nil {
				t.Fatal(err)
			}
			putState(t, s, fd, db.State{Status: "complete", ApprovedHash: ApprovalHash(rawFile(t, dir, fd))})
			return src
		}, "complete"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, dir, fd := ready(t)
			src := c.prep(t, s, dir, fd)
			stopAfterCommit(t, s, func() { s.Merge(eng, src, fd, uDora) })
			if got := last(t, dir, "%s"); got != "F-001: merge F-002" {
				t.Fatalf("the commit %q", got)
			}
			s2, out := restarted(t, s)
			if st := stateOf(t, s2, src); st.Status != "draft" {
				t.Errorf("after the stop the source is %s", st.Status)
			}
			res := recovered(t, s2)
			isMerged(t, s2, src, fd)
			if m := load(t, s2, fd).F.Meta; m.Status != c.want {
				t.Errorf("after the start the target is %s, want %s", m.Status, c.want)
			}
			if !reflect.DeepEqual(res.Replayed, []string{eng + "/F-001"}) || len(res.Unreplayed) != 0 {
				t.Errorf("result %+v", res)
			}
			if l := repairs(t, s2); len(l) != 1 || l[0].Target != eng+"/F-001" || l[0].Detail != "F-002 withdrawn as merged into it" {
				t.Errorf("audit %+v", l)
			}
			if recs := out.With(repairedMsg); len(recs) != 1 || recs[0].Str("finding") != "F-001" || recs[0].Str("kind") != "merge" {
				t.Errorf("log:\n%s", out.Text())
			}
			// a second start finds nothing to do
			s3, out3 := restarted(t, s)
			if res := recovered(t, s3); len(res.Replayed)+len(res.Unreplayed) != 0 || len(out3.Records()) != 0 || len(repairs(t, s3)) != 1 {
				t.Errorf("a second start: %+v\n%s", res, out3.Text())
			}
			isMerged(t, s3, src, fd)
		})
	}
}

// The row of a merge whose commit never landed goes without a word, and the
// source stays in the report. A row that names nothing usable is said.
func TestRecoverLeavesTheSourceOfAMergeWithoutCommit(t *testing.T) {
	s, dir, fd, src := toMerge(t)
	now, other := ApprovalHash(rawFile(t, dir, fd)), strings.Repeat("ab", 32)
	put := func(in db.Intent) {
		t.Helper()
		in.Eng, in.Kind = eng, db.IntentMerge
		if err := s.DB().PutIntent(in); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name string
		in   db.Intent
		bad  int
	}{
		{"text", db.Intent{Fid: "F-001", Old: now, New: other, Merge: &db.Merge{Source: "F-002", User: "dora"}}, 0},
		{"a file alone", db.Intent{Fid: "F-001", Old: now, New: now, Merge: &db.Merge{Source: "F-002", User: "dora", File: "proof.png"}}, 0},
		{"neither", db.Intent{Fid: "F-001", Old: now, New: now, Merge: &db.Merge{Source: "F-002", User: "dora"}}, 1},
		{"another path", db.Intent{Fid: "F-001", Old: now, New: now, Merge: &db.Merge{Source: "F-002", User: "dora", File: "../finding.md"}}, 1},
		{"no source", db.Intent{Fid: "F-001", Old: other, New: now}, 1},
		{"itself", db.Intent{Fid: "F-001", Old: other, New: now, Merge: &db.Merge{Source: "F-001", User: "dora"}}, 1},
	} {
		put(c.in)
		s2, out := restarted(t, s)
		res := recovered(t, s2)
		if len(res.Replayed) != 0 || len(res.Unreplayed) != c.bad || len(out.Records()) != c.bad || len(repairs(t, s2)) != 0 {
			t.Errorf("%s: %+v\n%s", c.name, res, out.Text())
		}
		if m := load(t, s2, src).F.Meta; m.Status != "draft" || eventsOf(t, s2, src)+eventsOf(t, s2, fd) != 0 {
			t.Errorf("%s: the source is %s", c.name, m.Status)
		}
		if ins, err := s.DB().Intents(); err != nil || len(ins) != 0 {
			t.Errorf("%s: journal %+v (%v)", c.name, ins, err)
		}
	}
}

// The target of a merge was withdrawn right after the commit: the source stays
// in the report, live and after a stop, and the text is in one of the two.
func TestMergeIntoOneThatIsWithdrawnMeanwhile(t *testing.T) {
	s, dir, fd, src := toMerge(t)
	s.afterCommit = func() {
		if err := s.Withdraw(eng, fd, WithdrawAs{Type: "out_of_scope"}, "not theirs", uDora, nil); err != nil {
			t.Error(err)
		}
	}
	err := s.Merge(eng, src, fd, uDora)
	s.afterCommit = nil
	if !denied(err) || err.Error() != "F-001 is withdrawn" {
		t.Errorf("merged: %v", err)
	}
	if m := load(t, s, src).F.Meta; m.Status != "draft" || inTarget(t, dir, fd, mergedText) != 1 {
		t.Errorf("the source is %s", m.Status)
	}
	if ins, err := s.DB().Intents(); err != nil || len(ins) != 0 {
		t.Errorf("journal %+v (%v)", ins, err)
	}
}
