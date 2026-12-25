package store

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// stepOf finds a rule's step in a status.
func stepOf(t *testing.T, st CheckStatus, rule string) db.CheckStep {
	t.Helper()
	for _, x := range st.Steps {
		if x.Rule == rule {
			return x
		}
	}
	t.Fatalf("no step %s in %+v", rule, st.Steps)
	return db.CheckStep{}
}

// A run records each rule: its kind, its state (pass, hits, failed) and
// when it started and ended.
func TestCheckSteps(t *testing.T) {
	s, dir, fd := ready(t)
	rd := filepath.Join(dir, ".yars", "rules")
	withRules(t, s, dir, checkRules+"- id: scr\n  script: x.sh\n")
	// fails until a file outside the rules folder exists, as a passing
	// failure does (editing a rule file makes the whole run out of date)
	ok := filepath.Join(dir, "scr-ok")
	os.WriteFile(filepath.Join(rd, "x.sh"), []byte("#!/bin/sh\ncat >/dev/null\nif [ -e "+ok+" ]; then echo '[]'; exit 0; fi\necho boom >&2\nexit 3\n"), 0o755)
	st := checked(t, s, fd)
	if len(st.Steps) != 3 || st.Steps[0].Rule != "no-sql" || st.Steps[2].Rule != "scr" {
		t.Fatalf("steps %+v", st.Steps)
	}
	if x := stepOf(t, st, "no-sql"); x.State != db.StepHits || x.Hits != 1 || x.Kind != "pattern" || x.Started == "" || x.Finished == "" {
		t.Fatalf("no-sql %+v", x)
	}
	if x := stepOf(t, st, "no-foo"); x.State != db.StepPass || x.Hits != 0 {
		t.Fatalf("no-foo %+v", x)
	}
	if x := stepOf(t, st, "scr"); x.State != db.StepFailed || x.Kind != "script" || !strings.Contains(x.Message, "boom") {
		t.Fatalf("scr %+v", x)
	}
	threads := checkThreads(t, s, fd)

	// Retry runs only the failed rule; the others keep their results
	os.WriteFile(ok, nil, 0o644)
	if _, err := s.RetryCheck(eng, fd, "scr", uAlice); err != nil {
		t.Fatal(err)
	}
	s.WaitChecks()
	again, err := s.CheckStatus(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	if again.Run.ID == st.Run.ID || again.Run.State != db.RunDone || len(again.Steps) != 3 {
		t.Fatalf("retry run %+v steps %+v", again.Run, again.Steps)
	}
	if x := stepOf(t, again, "scr"); x.State != db.StepPass {
		t.Fatalf("scr after retry %+v", x)
	}
	if x := stepOf(t, again, "no-sql"); x.State != db.StepHits || x.Started != stepOf(t, st, "no-sql").Started {
		t.Fatalf("no-sql after retry %+v", x)
	}
	if len(again.Results) != 1 || again.Results[0].Rule != "no-sql" {
		t.Fatalf("results after retry %+v", again.Results)
	}
	if th := checkThreads(t, s, fd); len(th) != len(threads) || th[""].Root.ID != threads[""].Root.ID || th[""].Resolved {
		t.Fatalf("threads after retry %+v", th)
	}
	if _, err := s.RetryCheck(eng, fd, "nope", uAlice); err == nil {
		t.Fatal("retried an unknown rule")
	}
}

// cutRules are a pattern rule that passes on the finding and the script
// rule scr (x.sh in the rules folder).
const cutRules = "- id: no-foo\n  target: section:Impact\n  regex_forbid: 'foo'\n  level: warning\n- id: scr\n  script: x.sh\n"

// withScript gives the finding's check the rules cutRules, x.sh running body.
func withScript(t *testing.T, s *Store, dir, body string) {
	t.Helper()
	withRules(t, s, dir, cutRules)
	if err := os.WriteFile(filepath.Join(dir, ".yars", "rules", "x.sh"), []byte("#!/bin/sh\ncat >/dev/null\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// cutOff leaves a Check of the finding's text as it is now, with steps, as a
// server that stopped left it running; the next status fails it as
// interrupted, with no results stored. It returns the run's ID.
func cutOff(t *testing.T, s *Store, fd string, steps ...db.CheckStep) int64 {
	t.Helper()
	ref := load(t, s, fd)
	id, err := s.DB().StartRun(eng, ref.F.Meta.ID, ref.Full, "alice", s.RulesVersion())
	if err != nil {
		t.Fatal(err)
	}
	for i := range steps {
		steps[i].RunID, steps[i].Pos = id, i
	}
	if err := s.DB().AddSteps(steps); err != nil {
		t.Fatal(err)
	}
	st, err := s.CheckStatus(eng, fd)
	if err != nil || st.Run.ID != id || st.Run.State != db.RunFailed || st.Run.Error != "interrupted" || st.Stale {
		t.Fatalf("the cut-off run: %+v %v", st.Run, err)
	}
	return id
}

// A Check cut off by a stop stored no results, so a Retry of one of its
// rules keeps nothing of it: every rule runs. A script that had found an
// error before the cut finds it again, the error still holds Sign off, and
// its thread from the Check before stays open.
func TestRetryAfterCutOffKeepsNoStep(t *testing.T) {
	s, dir, fd := ready(t)
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	withScript(t, s, dir, `echo '[{"message":"the script says no","quote":"SQL","target":"title"}]'`+"\n")
	first := checked(t, s, fd)
	if x := stepOf(t, first, "scr"); x.State != db.StepHits || len(first.Results) != 1 {
		t.Fatalf("the first Check: %+v %+v", first.Steps, first.Results)
	}
	threads := checkThreads(t, s, fd)
	old := db.StepStamp(time.Now().Add(-time.Hour))
	cut := cutOff(t, s, fd,
		db.CheckStep{Rule: "no-foo", Kind: "pattern", State: db.StepRunning, Started: old},
		db.CheckStep{Rule: "scr", Kind: "script", State: db.StepHits, Hits: 1, Started: old, Finished: old})
	if _, err := s.RetryCheck(eng, fd, "no-foo", uAlice); err != nil {
		t.Fatal(err)
	}
	s.WaitChecks()
	st, err := s.CheckStatus(eng, fd)
	if err != nil || st.Run.ID == cut || st.Run.State != db.RunDone || st.Run.Total != 2 {
		t.Fatalf("the retry: %+v %v", st.Run, err)
	}
	if x := stepOf(t, st, "scr"); x.State != db.StepHits || x.Hits != 1 || x.Started == old {
		t.Fatalf("scr kept from the cut-off run: %+v", x)
	}
	if len(st.Results) != 1 || st.Results[0].Rule != "scr" {
		t.Fatalf("results of the retry: %+v", st.Results)
	}
	if th := checkThreads(t, s, fd)[""]; th == nil || th.Root.ID != threads[""].Root.ID || th.Resolved {
		t.Fatalf("the script's thread after the retry: %+v", th)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); !denied(err) || !strings.Contains(err.Error(), "the script says no") {
		t.Fatalf("sign off after the retry: %v", err)
	}
}

// A Retry after a Check cut off before its script rule ran runs the script
// too: a script that cannot run fails the Check, and Sign off waits.
func TestRetryAfterCutOffRunsTheRuleThatNeverRan(t *testing.T) {
	s, dir, fd := ready(t)
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	withScript(t, s, dir, "echo boom >&2\nexit 3\n")
	cutOff(t, s, fd,
		db.CheckStep{Rule: "no-foo", Kind: "pattern", State: db.StepPass},
		db.CheckStep{Rule: "scr", Kind: "script", State: db.StepQueued})
	if _, err := s.RetryCheck(eng, fd, "no-foo", uAlice); err != nil {
		t.Fatal(err)
	}
	s.WaitChecks()
	st, err := s.CheckStatus(eng, fd)
	if err != nil || st.Run.State != db.RunFailed {
		t.Fatalf("the retry: %+v %v", st.Run, err)
	}
	if x := stepOf(t, st, "scr"); x.State != db.StepFailed || !strings.Contains(x.Message, "boom") {
		t.Fatalf("scr after the retry: %+v", x)
	}
	if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != GateFailed {
		t.Fatalf("the gate after the retry: %q %v", g, err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); !denied(err) || !strings.Contains(err.Error(), GateFailed) {
		t.Fatalf("sign off after the retry: %v", err)
	}
}

// A dismissal keeps its reason, which is also the last word in the
// violation's thread before it is resolved.
func TestDismissReason(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, checkRules)
	checked(t, s, fd)
	const why = "SQL is in the client's glossary"
	if err := s.DismissWhy(eng, fd, "no-sql", "title", "SQL", why, uBob); err != nil {
		t.Fatal(err)
	}
	ds, _ := s.Dismissals(eng, load(t, s, fd).F.Meta.ID)
	if d := ds[db.DismissKey("no-sql", ViolationHash("title", "SQL"))]; d.Reason != why || d.By != "bob" {
		t.Fatalf("dismissal %+v", d)
	}
	th := checkThreads(t, s, fd)[""]
	if !th.Resolved || len(th.Replies) == 0 || th.Replies[len(th.Replies)-1].Text != why || th.Replies[len(th.Replies)-1].User != "bob" {
		t.Fatalf("thread %+v", th)
	}
}

// A dismissal that resolves the violation's threads tells the pages the
// chat changed, so a section's open-thread count follows (M34 review).
func TestDismissAnnouncesChat(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, checkRules)
	checked(t, s, fd)
	var kinds []string
	s.OnChange(func(c Change) { kinds = append(kinds, c.Kind) })
	if err := s.DismissWhy(eng, fd, "no-sql", "title", "SQL", "glossary", uBob); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(kinds, ChangeChat) {
		t.Fatalf("changes %v", kinds)
	}
}
