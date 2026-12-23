package store

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// oldCopy makes finding fd of the test engagement a retest copy whose result
// is in the database, as 1.0 kept it.
func oldCopy(t *testing.T, s *Store, fd, result string) {
	t.Helper()
	st := stateOf(t, s, fd)
	st.RetestSource, st.RetestResult = "old/"+fd, result
	putState(t, s, fd, st)
}

func moveAll(t *testing.T, s *Store) {
	t.Helper()
	if err := s.MoveResults(); err != nil {
		t.Fatal(err)
	}
}

// movedRows are the audit rows of moved results, newest first.
func movedRows(t *testing.T, s *Store) []db.AuditEntry {
	t.Helper()
	l, _, err := s.DB().AuditQuery(db.AuditFilter{Action: "system.results", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// The pass writes a stored result into the finding's file, one commit by yars,
// and says so once for the engagement. Nobody decided anything: no event and no
// chat row. A second pass does nothing.
func TestMoveResults(t *testing.T) {
	s, dir, fd := ready(t)
	ed := filepath.Join(dir, "engagements", eng)
	second, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	odd, err := s.CreateFinding(eng, "CSRF", alice)
	if err != nil {
		t.Fatal(err)
	}
	oldCopy(t, s, fd, "fixed")
	oldCopy(t, s, second.Dir, "not_fixed")
	oldCopy(t, s, odd.Dir, "maybe")
	s, out := restarted(t, s)
	rec := &recorder{}
	s.OnEvent(rec.add)
	moveAll(t, s)
	for d, want := range map[string]string{fd: "fixed", second.Dir: "not_fixed"} {
		if m := load(t, s, d).F.Meta; m.RetestResult != want || m.Result() != want || stateOf(t, s, d).RetestResult != "" {
			t.Errorf("%s: file %q, stored %q, want %q", d, m.RetestResult, stateOf(t, s, d).RetestResult, want)
		}
	}
	if st := stateOf(t, s, odd.Dir); st.RetestResult != "maybe" || load(t, s, odd.Dir).F.Meta.RetestResult != "" {
		t.Errorf("a value that is no result: %+v", st)
	}
	if got := git(t, ed, "log", "-2", "--reverse", "--format=%an|%s"); got != "yars|F-001: write the retest result Fixed into the file\nyars|F-002: write the retest result Not fixed into the file" {
		t.Errorf("log %q", got)
	}
	if l := movedRows(t, s); len(l) != 1 || l[0].Actor != "yars" || l[0].Target != eng || l[0].Detail != "2 retest results written into the files" {
		t.Errorf("audit %+v", l)
	}
	if k := rec.kinds(); len(k) != 0 || len(events(t, s, fd)) != 0 {
		t.Errorf("told %v, chat %v", k, events(t, s, fd))
	}
	recs := out.Records()
	if len(recs) != 2 || recs[0].Str("finding") != "F-003" || recs[1].Str("eng") != eng || strings.Contains(out.Text(), "csrf") {
		t.Errorf("log:\n%s", out.Text())
	}
	head := git(t, ed, "rev-parse", "HEAD")
	moveAll(t, s)
	if git(t, ed, "rev-parse", "HEAD") != head || len(movedRows(t, s)) != 1 {
		t.Error("the second pass did something")
	}
}

// Approval, sign-offs and the latest Check follow the text: a reviewer reads
// nothing new. So does the state of a withdrawn finding.
func TestMoveResultsKeepsApproval(t *testing.T) {
	for name, fixture := range map[string]func(*testing.T) (*Store, string){"standard": withEngagement, "simple": newSimpleStore} {
		t.Run(name, func(t *testing.T) {
			s, dir := fixture(t)
			f, err := s.CreateFinding(eng, "SQL injection", alice)
			if err != nil {
				t.Fatal(err)
			}
			hash := ApprovalHash(rawFile(t, dir, f.Dir))
			putState(t, s, f.Dir, db.State{Status: "reported", ApprovedHash: hash, RetestSource: "old/F-001-x", RetestResult: "fixed"})
			moveAll(t, s)
			if m := load(t, s, f.Dir).F.Meta; m.Status != "reported" || m.RetestResult != "fixed" {
				t.Fatalf("%s, %q", m.Status, m.RetestResult)
			}
		})
	}
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: none\n  target: title\n  regex_forbid: 'zzz'\n")
	oldCopy(t, s, fd, "fixed")
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	checkNow(t, s, fd)
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	moveAll(t, s)
	m := load(t, s, fd).F.Meta
	if m.Status != "verification" || !reflect.DeepEqual(m.ClearedBy, []string{"bob"}) || m.RetestResult != "fixed" {
		t.Fatalf("in verification: %+v", m)
	}
	if err := s.Transition(eng, fd, workflow.Approve, "", uDora); err != nil {
		t.Fatalf("the Check is not for the text: %v", err)
	}
}

// Nothing is written into an archived engagement; it shows its result all the
// same. Reopened, it gets its commits after the one that takes workflow.yaml
// away.
func TestMoveResultsSkipsArchived(t *testing.T) {
	s, dir, fd := ready(t)
	ed := filepath.Join(dir, "engagements", eng)
	oldCopy(t, s, fd, "fixed")
	if err := s.Archive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	s, out := restarted(t, s)
	head, tree, st := git(t, ed, "rev-parse", "HEAD"), treeHash(t, ed), stateOf(t, s, fd)
	moveAll(t, s)
	if ref := load(t, s, fd); ref.F.Meta.Result() != "fixed" {
		t.Fatalf("result %q", ref.F.Meta.Result())
	} else if moved, err := s.moveResult(ref); moved || err != nil {
		t.Fatalf("archived since it was listed: %v %v", moved, err)
	}
	if git(t, ed, "rev-parse", "HEAD") != head || !reflect.DeepEqual(treeHash(t, ed), tree) || !reflect.DeepEqual(stateOf(t, s, fd), st) {
		t.Fatal("the archived engagement changed")
	}
	if len(movedRows(t, s)) != 0 || len(out.Records()) != 0 {
		t.Fatalf("audit %+v, log:\n%s", movedRows(t, s), out.Text())
	}
	if err := s.Unarchive(eng, uDora); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(ed, StateFileName)); err == nil {
		t.Error("workflow.yaml is still there")
	}
	if load(t, s, fd).F.Meta.RetestResult != "fixed" || stateOf(t, s, fd).RetestResult != "" {
		t.Error("the result is not in the file")
	}
	if got := git(t, ed, "log", "--reverse", "--format=%an|%s", head+"..HEAD"); got != "dora|engagement "+eng+": reopen\nyars|F-001: write the retest result Fixed into the file" {
		t.Errorf("log %q", got)
	}
}

// A stop between the commit and the database write: the next start finishes
// it, without a second commit.
func TestMoveResultsAfterStop(t *testing.T) {
	s, dir, fd := ready(t)
	ed := filepath.Join(dir, "engagements", eng)
	putState(t, s, fd, db.State{Status: "complete", ApprovedHash: ApprovalHash(rawFile(t, dir, fd)), RetestSource: "old/F-001-x", RetestResult: "fixed"})
	head := git(t, ed, "rev-parse", "HEAD")
	stopAfterCommit(t, s, func() { s.MoveResults() })
	s2, _ := restarted(t, s)
	if m := load(t, s2, fd).F.Meta; m.Status == "complete" || stateOf(t, s2, fd).RetestResult != "fixed" {
		t.Fatalf("after the stop: %s", m.Status)
	}
	recovered(t, s2)
	moveAll(t, s2)
	if m := load(t, s2, fd).F.Meta; m.Status != "complete" || m.Result() != "fixed" || stateOf(t, s2, fd).RetestResult != "" {
		t.Fatalf("after the start: %s %q", m.Status, m.Result())
	}
	if n := git(t, ed, "rev-list", "--count", head+"..HEAD"); n != "1" {
		t.Fatalf("%s commits", n)
	}
	if l := repairs(t, s2); len(l) != 1 || l[0].Target != eng+"/F-001" || l[0].Detail != movedDetail {
		t.Fatalf("audit %+v", l)
	}
}

const movedDetail = "retest result written into the file; approval, sign-offs and check run moved to the new text"

// The commit by yars of a move that a stop cut off is in the audit log, also
// for a draft, to whose text nothing was bound. A second start says nothing.
func TestMoveResultsAfterStopIsAudited(t *testing.T) {
	s, _, fd := ready(t)
	oldCopy(t, s, fd, "fixed")
	stopAfterCommit(t, s, func() { s.MoveResults() })
	s2, out := restarted(t, s)
	res := recovered(t, s2)
	if st := stateOf(t, s2, fd); st.RetestResult != "" || st.Status != "draft" {
		t.Errorf("state %+v", st)
	}
	moveAll(t, s2)
	if l := repairs(t, s2); len(l) != 1 || l[0].Actor != "yars" || l[0].Target != eng+"/F-001" || l[0].Detail != movedDetail {
		t.Errorf("audit %+v", l)
	}
	if len(movedRows(t, s2)) != 0 || !slices.Equal(res.Replayed, []string{eng + "/F-001"}) {
		t.Errorf("moved %+v, result %+v", movedRows(t, s2), res)
	}
	if recs := out.Records(); len(recs) != 1 || recs[0].Str("kind") != "result" || recs[0].Str("finding") != "F-001" {
		t.Errorf("log:\n%s", out.Text())
	}
	s3, out3 := restarted(t, s)
	recovered(t, s3)
	moveAll(t, s3)
	if len(repairs(t, s3)) != 1 || len(out3.Records()) != 0 {
		t.Errorf("second start: %+v, log:\n%s", repairs(t, s3), out3.Text())
	}
}

// A result in the file is the newer one.
func TestMoveResultsFileWins(t *testing.T) {
	s, dir, fd := ready(t)
	ed := filepath.Join(dir, "engagements", eng)
	raw := string(rawFile(t, dir, fd))
	write := func(value string) {
		t.Helper()
		p := filepath.Join(ed, "findings", fd, "finding.md")
		if err := os.WriteFile(p, []byte(strings.Replace(raw, "author: alice\n", "author: alice\nretest_result: "+value+"\n", 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		git(t, ed, "commit", "-qam", "by hand")
		oldCopy(t, s, fd, "fixed")
	}
	write("not_fixed")
	head := git(t, ed, "rev-parse", "HEAD")
	moveAll(t, s)
	if git(t, ed, "rev-parse", "HEAD") != head || load(t, s, fd).F.Meta.Result() != "not_fixed" || stateOf(t, s, fd).RetestResult != "" || len(movedRows(t, s)) != 0 {
		t.Fatalf("a result in the file: %q, stored %q", load(t, s, fd).F.Meta.Result(), stateOf(t, s, fd).RetestResult)
	}
	write("maybe")
	head = git(t, ed, "rev-parse", "HEAD")
	moveAll(t, s)
	if n := git(t, ed, "rev-list", "--count", head+"..HEAD"); n != "1" || load(t, s, fd).F.Meta.RetestResult != "fixed" || stateOf(t, s, fd).RetestResult != "" {
		t.Fatalf("another text in the file: %s commits, %q", n, load(t, s, fd).F.Meta.RetestResult)
	}
}

// A pushed title can hold hidden characters, which a read takes out: the
// finding then differs from its file before anything is changed. A result
// that is already there makes no commit for it, neither chosen again nor in
// the pass.
func TestResultInFileWritesNothing(t *testing.T) {
	s, dir, fd := ready(t)
	ed := filepath.Join(dir, "engagements", eng)
	raw := "---\nid: F-001\ntitle: \"SQL \\u202Einjection\" # note\nseverity: high\nauthor: alice\nretest_result: fixed\n---\n\n## Impact\n\nText.\n"
	if err := os.WriteFile(filepath.Join(ed, "findings", fd, "finding.md"), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, ed, "commit", "-qam", "by hand")
	oldCopy(t, s, fd, "")
	rec := &recorder{}
	s.OnEvent(rec.add)
	head := git(t, ed, "rev-parse", "HEAD")
	same := func(when string) {
		t.Helper()
		if git(t, ed, "rev-parse", "HEAD") != head || string(rawFile(t, dir, fd)) != raw {
			t.Errorf("%s: commit %q, file:\n%s", when, logOf(t, ed, "%an|%s"), rawFile(t, dir, fd))
		}
		if k := rec.kinds(); len(k) != 0 || len(events(t, s, fd)) != 0 || len(movedRows(t, s)) != 0 {
			t.Errorf("%s: told %v, chat %v, audit %+v", when, k, events(t, s, fd), movedRows(t, s))
		}
	}
	if err := s.SetRetestResult(eng, fd, "fixed", uAlice); err != nil {
		t.Fatal(err)
	}
	same("the same result again")
	oldCopy(t, s, fd, "not_fixed")
	moveAll(t, s)
	same("the pass")
	if st := stateOf(t, s, fd); st.RetestResult != "" {
		t.Errorf("stored %q", st.RetestResult)
	}
}

// The value is read again under the lock: a result somebody set after the
// findings were listed is not written over.
func TestMoveResultReadsUnderTheLock(t *testing.T) {
	s, dir, fd := ready(t)
	oldCopy(t, s, fd, "fixed")
	ref := load(t, s, fd)
	if err := s.SetRetestResult(eng, fd, "not_fixed", uDora); err != nil {
		t.Fatal(err)
	}
	if moved, err := s.moveResult(ref); moved || err != nil {
		t.Fatalf("moved %v, %v", moved, err)
	}
	if got := logOf(t, filepath.Join(dir, "engagements", eng), "%an"); got != "dora" || load(t, s, fd).F.Meta.Result() != "not_fixed" {
		t.Fatalf("last commit by %s, result %q", got, load(t, s, fd).F.Meta.Result())
	}
}

// A finding that cannot be written is named in the log by its ID, keeps its
// result in the database, and holds up no other.
func TestMoveResultsGoesOn(t *testing.T) {
	s, dir, fd := ready(t)
	ed := filepath.Join(dir, "engagements", eng)
	second, err := s.CreateFinding(eng, "XSS", alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ed, "findings", fd, "finding.md"), []byte("---\n{id: F-001, title: SQLi, author: alice}\n---\n\n## Impact\n\nText.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, ed, "commit", "-qam", "by hand")
	oldCopy(t, s, fd, "fixed")
	oldCopy(t, s, second.Dir, "fixed")
	s, out := restarted(t, s)
	moveAll(t, s)
	if load(t, s, second.Dir).F.Meta.RetestResult != "fixed" {
		t.Error("the second finding was not moved")
	}
	if load(t, s, fd).F.Meta.Result() != "fixed" || stateOf(t, s, fd).RetestResult != "fixed" {
		t.Error("the first lost its result")
	}
	recs := out.Records()
	if len(recs) != 2 || recs[0].Str("finding") != "F-001" || recs[0].Str("eng") != eng || strings.Contains(out.Text(), fd) {
		t.Errorf("log:\n%s", out.Text())
	}
	if l := movedRows(t, s); len(l) != 1 || l[0].Detail != "1 retest result written into the files" {
		t.Errorf("audit %+v", l)
	}
	if ids, _ := s.DB().StoredResults(); !slices.Equal(ids, []string{eng}) {
		t.Errorf("stored in %v", ids)
	}
}
