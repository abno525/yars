package store

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/workflow"
)

// checkNow runs Check on the finding as u and waits for it.
func checkNow(t *testing.T, s *Store, fd string) {
	t.Helper()
	if _, err := s.StartCheck(eng, fd, uBob); err != nil {
		t.Fatal(err)
	}
	s.WaitChecks()
}

// R1: with Require Check on (the default), Sign off and Approve need a
// finished check run on the current content: none, a stale one (edited
// since), a running one and a failed one refuse, each saying so.
func TestRequireCheckGate(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: none\n  target: title\n  regex_forbid: 'zzz'\n")
	if !s.RequireCheck() {
		t.Fatal("off by default")
	}
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	refused := func(act workflow.Action, u, want string) {
		t.Helper()
		err := s.Transition(eng, fd, act, "", map[string]config.User{"bob": uBob, "dora": uDora}[u])
		if !denied(err) || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s by %s: %v (want %q)", act, u, err, want)
		}
	}
	refused(workflow.Clear, "bob", GateNoRun)
	checkNow(t, s, fd)
	// edited since the run
	if err := s.UpdateSection(eng, fd, "Impact", "More.", "", uAlice); err != nil {
		t.Fatal(err)
	}
	refused(workflow.Clear, "bob", GateStale)
	// a run in progress in this server
	ref := load(t, s, fd)
	id, err := s.DB().StartRun(eng, ref.F.Meta.ID, ref.Hash, "bob", "")
	if err != nil {
		t.Fatal(err)
	}
	s.setRunning(checkKey(eng, ref.F.Meta.ID), id, false)
	refused(workflow.Clear, "bob", GateRunning)
	s.setRunning(checkKey(eng, ref.F.Meta.ID), 0, true)
	// left running by an earlier server: cut off by the restart
	refused(workflow.Clear, "bob", GateInterrupted)
	// failed (cut off)
	s.DB().FailRun(id, "crashed")
	refused(workflow.Clear, "bob", GateFailed)
	checkNow(t, s, fd)
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatalf("sign off after a run on this content: %v", err)
	}
	// a run after the sign-off that stored its results but failed (a script
	// rule could not run): the director's Approve waits
	ref = load(t, s, fd)
	id, _ = s.DB().StartRun(eng, ref.F.Meta.ID, ref.Hash, "bob", "")
	s.DB().TxFor(eng, func(tx *db.Tx) error { return tx.FinishRun(id, db.RunFailed, "script crashed", nil) })
	refused(workflow.Approve, "dora", GateFailed)
	checkNow(t, s, fd)
	if err := s.Transition(eng, fd, workflow.Approve, "", uDora); err != nil {
		t.Fatalf("approve after a run on this content: %v", err)
	}
}

// Q13: a check run before a rule file changed is out of date; a new run
// makes it current again.
func TestGateStaleAfterRuleChange(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: none\n  target: title\n  regex_forbid: 'zzz'\n")
	checkNow(t, s, fd)
	if g, _ := s.CheckGate(load(t, s, fd)); g != "" {
		t.Fatalf("after the run: %q", g)
	}
	p := filepath.Join(dir, ".yars", "rules", "style.yaml")
	if err := os.WriteFile(p, []byte("- id: none\n  target: title\n  regex_forbid: 'qqqq'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	os.Chtimes(p, later, later)
	if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != GateRules {
		t.Fatalf("after a rule change: %q %v", g, err)
	}
	if st, err := s.CheckStatus(eng, fd); err != nil || !st.Stale {
		t.Fatalf("status after a rule change: %+v %v", st, err)
	}
	// Ready to approve reads the same gate
	ref := load(t, s, fd)
	name := eng + "/" + ref.F.Meta.ID
	if gs, err := s.CheckGates([]GateKey{{Eng: eng, Fid: ref.F.Meta.ID, Hash: ref.Full}}); err != nil || gs[name] != GateRules {
		t.Fatalf("gates after a rule change: %v %v", gs, err)
	}
	checkNow(t, s, fd)
	if g, _ := s.CheckGate(load(t, s, fd)); g != "" {
		t.Fatalf("after a new run: %q", g)
	}
	if gs, err := s.CheckGates([]GateKey{{Eng: eng, Fid: ref.F.Meta.ID, Hash: ref.Full}}); err != nil || len(gs) != 0 {
		t.Fatalf("gates after a new run: %v %v", gs, err)
	}
}

// Q13: a Retry of one rule after the rules changed runs every rule (a page
// loaded before the change still offers Retry): the other rules' results
// came from the old rules, and a new rule never ran.
func TestRetryAfterRuleChangeRunsEveryRule(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: a\n  target: title\n  regex_forbid: 'zzz'\n")
	checkNow(t, s, fd)
	p := filepath.Join(dir, ".yars", "rules", "style.yaml")
	if err := os.WriteFile(p, []byte("- id: a\n  target: title\n  regex_forbid: 'zzz'\n- id: b\n  target: title\n  regex_forbid: 'qqqq'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Minute)
	os.Chtimes(p, later, later)
	if _, err := s.RetryCheck(eng, fd, "a", uAlice); err != nil {
		t.Fatal(err)
	}
	s.WaitChecks()
	st, err := s.CheckStatus(eng, fd)
	if err != nil {
		t.Fatal(err)
	}
	if x := stepOf(t, st, "b"); x.State != db.StepPass {
		t.Fatalf("the new rule after a retry: %+v", x)
	}
	if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != "" {
		t.Fatalf("after the retry: %q %v", g, err)
	}
}

// Q13: with the same rules the last run stays current.
func TestGateSameRulesStillCurrent(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: none\n  target: title\n  regex_forbid: 'zzz'\n")
	checkNow(t, s, fd)
	s.Linter.(*rules.Engine).Rules() // a reload with nothing changed
	if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != "" {
		t.Fatalf("same rules: %q %v", g, err)
	}
	// a run from before rule versions (v19) never counts as out of date
	ref := load(t, s, fd)
	id, _ := s.DB().StartRun(eng, ref.F.Meta.ID, ref.Hash, "bob", "")
	s.DB().TxFor(eng, func(tx *db.Tx) error { return tx.FinishRun(id, db.RunDone, "", nil) })
	if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != "" {
		t.Fatalf("a run without a rules version: %q %v", g, err)
	}
}

// aiLinter is a linter that says whether an AI provider is set up.
type aiLinter struct{ configured bool }

func (aiLinter) Lint(context.Context, *finding.Finding, rules.Kind) []rules.Violation { return nil }
func (l aiLinter) AIConfigured() bool                                                 { return l.configured }

// aiOpenLine is the warn line of a transition that went through although an
// AI rule could not run.
const aiOpenLine = "checks: an AI rule could not run; the gate stayed open"

// An AI rule that could not run never holds a finding: with Require Check
// on, a finished run whose AI step failed lets Sign off and Approve through,
// with a provider set up or without one. The gate's three readers agree
// (the transition, the finding page, Ready to approve). The step stays
// failed (the "AI checks failed" badge and Retry read it), and each
// transition that went through this way is one warn line while a provider
// is set up; without one, AI rules can never run and nothing is written.
func TestGateAIFailedNeverBlocks(t *testing.T) {
	for _, configured := range []bool{true, false} {
		s, _, fd := ready(t)
		lg, logged := logs.NewRecorder()
		s.Logger = lg
		if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
			t.Fatal(err)
		}
		ref := load(t, s, fd)
		id, err := s.DB().StartRun(eng, ref.F.Meta.ID, ref.Hash, "bob", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.DB().AddSteps([]db.CheckStep{
			{RunID: id, Pos: 0, Rule: "title-word", Kind: "pattern", State: db.StepPass},
			{RunID: id, Pos: 1, Rule: "plain-words", Kind: "ai", State: db.StepFailed, Message: "AI provider timed out"},
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.DB().TxFor(eng, func(tx *db.Tx) error { return tx.FinishRun(id, db.RunDone, "", nil) }); err != nil {
			t.Fatal(err)
		}
		s.Linter = aiLinter{configured: configured}
		if !s.gating() {
			t.Fatal("Require Check is not on")
		}
		if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != "" {
			t.Fatalf("provider %v: the page's gate: %q %v", configured, g, err)
		}
		gates, err := s.CheckGates([]GateKey{{Eng: eng, Fid: ref.F.Meta.ID, Hash: ref.Hash}})
		if err != nil || len(gates) != 0 {
			t.Fatalf("provider %v: Ready to approve's gates: %v %v", configured, gates, err)
		}
		if msg, err := s.BlockingNow(eng, fd, workflow.Clear, uBob); err != nil || msg != "" {
			t.Fatalf("provider %v: allowed actions: %q %v", configured, msg, err)
		}
		// reading the gate writes no line, however often
		if len(logged.With(aiOpenLine)) != 0 {
			t.Fatalf("provider %v: a read of the gate is logged:\n%s", configured, logged.Text())
		}
		if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
			t.Fatalf("provider %v: sign off: %v", configured, err)
		}
		if err := s.Transition(eng, fd, workflow.Approve, "", uDora); err != nil {
			t.Fatalf("provider %v: approve: %v", configured, err)
		}
		if m := load(t, s, fd).F.Meta; m.Status != "complete" {
			t.Fatalf("provider %v: status %s", configured, m.Status)
		}
		// the badge's source is as it was
		st, err := s.CheckStatus(eng, fd)
		if err != nil || stepOf(t, st, "plain-words").State != db.StepFailed {
			t.Fatalf("provider %v: the AI step: %+v %v", configured, st.Steps, err)
		}
		recs := logged.With(aiOpenLine)
		if !configured {
			if len(recs) != 0 {
				t.Fatalf("without a provider:\n%s", logged.Text())
			}
			continue
		}
		if len(recs) != 2 {
			t.Fatalf("with a provider: %d lines:\n%s", len(recs), logged.Text())
		}
		for i, want := range []struct{ user, action string }{{"bob", "clear"}, {"dora", "approve"}} {
			r := recs[i]
			if r.Level != slog.LevelWarn || r.Str("eng") != eng || r.Str("finding") != ref.F.Meta.ID || r.Str("user") != want.user || r.Str("action") != want.action || len(r.Attrs) != 4 {
				t.Errorf("line %d: %s", i, r)
			}
		}
	}
}

// failingAI is a linter whose one AI rule cannot run: every run of the slow
// rules reports the notice a failed call leaves.
type failingAI struct {
	aiLinter
	runs *int
}

func (l failingAI) Lint(_ context.Context, _ *finding.Finding, k rules.Kind) []rules.Violation {
	if k&rules.Slow == 0 {
		return nil
	}
	*l.runs++
	return []rules.Violation{{Rule: "plain-words", Level: "warning", Target: "ai", Message: "AI check failed: HTTP 503"}}
}

// Submit runs no AI rule (and no script): an AI rule that cannot run is not
// asked, so Submit goes through and writes no "gate stayed open" line, with
// a provider set up or without one. Sign off and Approve write that line
// (TestGateAIFailedNeverBlocks).
func TestSubmitAsksNoAIRule(t *testing.T) {
	for _, configured := range []bool{true, false} {
		s, _, fd := ready(t)
		lg, logged := logs.NewRecorder()
		s.Logger = lg
		var runs int
		s.Linter = failingAI{aiLinter{configured}, &runs}
		if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
			t.Fatalf("provider %v: submit: %v", configured, err)
		}
		if recs := logged.With(aiOpenLine); runs != 0 || len(recs) != 0 {
			t.Fatalf("provider %v: %d runs of the slow rules, log:\n%s", configured, runs, logged.Text())
		}
		if strings.Contains(logged.Text(), "HTTP 503") {
			t.Fatalf("the rule's message is in the log:\n%s", logged.Text())
		}
	}
}

// R1: Approve with the gate on uses the stored run, not the slow rules
// inline; off, it runs every rule as before (TestApproveRunsSlowRules).
func TestRequireCheckApproveUsesStoredRun(t *testing.T) {
	s, _, fd := ready(t)
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	var slow int
	s.Linter = slowLinter{&slow}
	ref := load(t, s, fd)
	id, _ := s.DB().StartRun(eng, ref.F.Meta.ID, ref.Hash, "bob", "")
	s.DB().TxFor(eng, func(tx *db.Tx) error { return tx.FinishRun(id, db.RunDone, "", nil) })
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Approve, "", uDora); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if slow != 0 {
		t.Fatalf("approve ran the slow rules %d times with Require Check on", slow)
	}
}

// R1: off, nothing waits for a run; the setting is audited and stays off.
func TestRequireCheckOff(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: none\n  target: title\n  regex_forbid: 'zzz'\n")
	if err := s.SetRequireCheck(false, "dora"); err != nil {
		t.Fatal(err)
	}
	if s.RequireCheck() {
		t.Fatal("still on")
	}
	if v, _ := s.DB().Setting(RequireCheckKey); v != "off" {
		t.Fatalf("stored %q", v)
	}
	l, _ := s.DB().AuditLog(1)
	if len(l) != 1 || l[0].Actor != "dora" || l[0].Action != "setting.require_check" || l[0].Detail != "off" {
		t.Fatalf("audit %+v", l)
	}
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatalf("sign off with the gate off: %v", err)
	}
	if err := s.Transition(eng, fd, workflow.Approve, "", uDora); err != nil {
		t.Fatalf("approve with the gate off: %v", err)
	}
	// without rules nobody could press Check: no gate
	s2, _, fd2 := ready(t)
	if err := s2.Transition(eng, fd2, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s2.Transition(eng, fd2, workflow.Clear, "", uBob); err != nil {
		t.Fatalf("sign off without rules: %v", err)
	}
}

// With Require Check on and no rule turned on, Check would run nothing, so
// Sign off and Approve do not wait for it (the user's call after the final
// test, now that a new data folder has no rules). Once a rule is on, they
// wait again.
func TestRequireCheckSkippedWithoutRules(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "") // an engine with no rules
	if !s.RequireCheck() {
		t.Fatal("off by default")
	}
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	ref := load(t, s, fd)
	key := []GateKey{{Eng: eng, Fid: ref.F.Meta.ID, Hash: ref.Hash}}
	if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != "" {
		t.Fatalf("gate with no rules: %q %v", g, err)
	}
	if gates, err := s.CheckGates(key); err != nil || len(gates) != 0 {
		t.Fatalf("gates with no rules: %v %v", gates, err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatalf("sign off with no rules: %v", err)
	}
	// every rule turned off: the same, also when the rule names a section
	// the structure no longer has (a warning about it, not a rule on)
	withRules(t, s, dir, "- id: off\n  enabled: false\n  target: section:Old\n  regex_forbid: 'zzz'\n")
	if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != "" {
		t.Fatalf("gate with every rule off: %q %v", g, err)
	}
	// a rules file that does not load and no rule on: no gate either (a
	// Check would end done, holding nothing); its load error is an error on
	// every finding, which blocks Submit
	withRules(t, s, dir, "rules: [\n")
	if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != "" {
		t.Fatalf("gate with only a broken rules file: %q %v", g, err)
	}
	if errs := rules.Errors(s.Linter.Lint(context.Background(), load(t, s, fd).F, rules.Fast)); len(errs) != 1 || !strings.Contains(errs[0], "rule invalid") {
		t.Fatalf("the broken file's error: %v", errs)
	}
	// a rule on: Approve waits for a run
	withRules(t, s, dir, "- id: on\n  target: title\n  regex_forbid: 'zzz'\n")
	if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != GateNoRun {
		t.Fatalf("gate with a rule on: %q %v", g, err)
	}
	if gates, err := s.CheckGates(key); err != nil || gates[eng+"/"+ref.F.Meta.ID] != GateNoRun {
		t.Fatalf("gates with a rule on: %v %v", gates, err)
	}
	if err := s.Transition(eng, fd, workflow.Approve, "", uDora); !denied(err) || !strings.Contains(err.Error(), GateNoRun) {
		t.Fatalf("approve with a rule on and no run: %v", err)
	}
}

// The gate runs inside Sign off's write transaction, so it must not wait
// on checks.start: startOnce holds that across its own database writes, which
// wait on the transaction (each would stall until the busy timeout).
func TestCheckGateNotOnTheStartLock(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: none\n  target: title\n  regex_forbid: 'zzz'\n")
	ref := load(t, s, fd)
	id, err := s.DB().StartRun(eng, ref.F.Meta.ID, ref.Hash, "bob", "")
	if err != nil {
		t.Fatal(err)
	}
	s.checks.runs.set(checkKey(eng, ref.F.Meta.ID), id)
	// a start in the middle of its writes
	s.checks.start.Lock()
	defer s.checks.start.Unlock()
	got := make(chan string, 2)
	go func() {
		g, _ := s.checkGate(eng, ref.F.Meta.ID, ref.Hash)
		got <- g
		gs, _ := s.CheckGates([]GateKey{{eng, ref.F.Meta.ID, ref.Hash}})
		got <- gs[eng+"/"+ref.F.Meta.ID]
	}()
	for range 2 {
		select {
		case g := <-got:
			if g != GateRunning {
				t.Fatalf("gate %q, want %q", g, GateRunning)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the gate waits on the start lock")
		}
	}
	// a start between its StartRun and recording the id: still running
	s.setRunning(checkKey(eng, ref.F.Meta.ID), pendingRun, false)
	if g, _ := s.checkGate(eng, ref.F.Meta.ID, ref.Hash); g != GateRunning {
		t.Fatalf("starting: %q", g)
	}
}

// A run that finishes between the gate reading it and reading the run
// table finished: it is judged as it is now, never "interrupted".
func TestCheckGateRunFinishedMeanwhile(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: none\n  target: title\n  regex_forbid: 'zzz'\n")
	ref := load(t, s, fd)
	key := checkKey(eng, ref.F.Meta.ID)
	start := func() {
		id, err := s.DB().StartRun(eng, ref.F.Meta.ID, ref.Hash, "bob", "")
		if err != nil {
			t.Fatal(err)
		}
		s.setRunning(key, id, false)
		s.beforeGateMap = func() {
			s.beforeGateMap = nil
			s.DB().TxFor(eng, func(tx *db.Tx) error { return tx.FinishRun(id, db.RunDone, "", nil) })
			s.setRunning(key, 0, true)
		}
	}
	start()
	if g, err := s.checkGate(eng, ref.F.Meta.ID, ref.Hash); err != nil || g != "" {
		t.Fatalf("checkGate: %q %v", g, err)
	}
	start()
	if gs, err := s.CheckGates([]GateKey{{eng, ref.F.Meta.ID, ref.Hash}}); err != nil || len(gs) != 0 {
		t.Fatalf("CheckGates: %v %v", gs, err)
	}
	// its end marked the rules changed while it ran: the gate map reads
	// that too, not the rules it first saw
	ver := s.RulesVersion()
	id, err := s.DB().StartRun(eng, ref.F.Meta.ID, ref.Hash, "bob", ver)
	if err != nil {
		t.Fatal(err)
	}
	s.setRunning(key, id, false)
	s.beforeGateMap = func() {
		s.beforeGateMap = nil
		s.DB().TxFor(eng, func(tx *db.Tx) error { return tx.FinishRun(id, db.RunDone, "", nil) })
		s.DB().SetRunRules(id, ver+"+changed")
		s.setRunning(key, 0, true)
	}
	if gs, err := s.CheckGates([]GateKey{{eng, ref.F.Meta.ID, ref.Hash}}); err != nil || gs[eng+"/"+ref.F.Meta.ID] != GateRules {
		t.Fatalf("CheckGates after a run marked changed: %v %v", gs, err)
	}
}

// raceLinter starts a check run (as a Check pressed meanwhile) the first
// time Sign off's pre-check runs the fast rules.
type raceLinter struct {
	s    *Store
	fd   string
	done bool
}

func (l *raceLinter) Lint(_ context.Context, f *finding.Finding, _ rules.Kind) []rules.Violation {
	if !l.done {
		l.done = true
		ref, _, _ := l.s.read(eng, l.fd, nil)
		if id, err := l.s.DB().StartRun(eng, f.Meta.ID, ref.Hash, "carol", ""); err == nil {
			l.s.setRunning(checkKey(eng, f.Meta.ID), id, false)
		}
	}
	return nil
}

// A Check started between Sign off's pre-check and its change is the
// latest run inside the change: Sign off waits for it.
func TestRequireCheckRunStartedMeanwhile(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: none\n  target: title\n  regex_forbid: 'zzz'\n")
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	checkNow(t, s, fd)
	s.Linter = &raceLinter{s: s, fd: fd}
	err := s.Transition(eng, fd, workflow.Clear, "", uBob)
	if !denied(err) || !strings.Contains(err.Error(), GateRunning) {
		t.Fatalf("sign off during a new run: %v", err)
	}
}

// Q10: a sign-off or an approval of a version changed since is refused as
// that (ErrConflict) before the checks: no gate refusal for content never
// read, no rule run on it.
func TestTransitionSeenBeforeChecks(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: none\n  target: title\n  regex_forbid: 'zzz'\n")
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
	seen := load(t, s, fd).Full
	if err := s.UpdateSection(eng, fd, "Impact", "Changed after the read.", "", uAlice); err != nil {
		t.Fatal(err)
	}
	stale := func(act workflow.Action, u config.User) {
		t.Helper()
		if err := s.TransitionSeen(eng, fd, act, "", seen, "", u); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s of a version changed since: %v", act, err)
		}
	}
	// no check run yet: the version is what is refused
	stale(workflow.Clear, uBob)
	// off, Approve runs every rule: not on content the director never read
	if err := s.SetRequireCheck(false, "dora"); err != nil {
		t.Fatal(err)
	}
	if err := s.Transition(eng, fd, workflow.Clear, "", uBob); err != nil {
		t.Fatal(err)
	}
	var slow int
	s.Linter = slowLinter{&slow}
	stale(workflow.Approve, uDora)
	if m := load(t, s, fd).F.Meta; slow != 0 || m.Status != "verification" {
		t.Fatalf("approve of a stale version ran %d slow rules; %s", slow, m.Status)
	}
}

// A page draws all its checks for the version it read, the one a sign-off from
// it is for, also when the finding is changed meanwhile.
func TestChecksAreForTheVersionRead(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: soft\n  target: title\n  regex_forbid: 'zzz'\n  message: No zzz\n")
	checkNow(t, s, fd)
	was := load(t, s, fd)
	if err := s.UpdateTitle(eng, fd, "A zzz title", uAlice); err != nil {
		t.Fatal(err)
	}
	now := load(t, s, fd)
	for _, c := range []struct {
		name  string
		ref   FindingRef
		open  int
		stale bool
		gate  string
	}{{"the version read", was, 0, false, ""}, {"the changed one", now, 1, true, GateStale}} {
		open, err := s.OpenChecksOf(c.ref)
		if err != nil || len(open) != c.open {
			t.Errorf("%s: open checks %v %v, want %d", c.name, open, err, c.open)
		}
		if items, err := s.CheckItems(c.ref); err != nil || len(items) != c.open {
			t.Errorf("%s: items %v %v, want %d", c.name, items, err, c.open)
		}
		if st, err := s.CheckStatusOf(c.ref); err != nil || !st.HasRun || st.Stale != c.stale {
			t.Errorf("%s: run %v stale %v (%v), want stale %v", c.name, st.HasRun, st.Stale, err, c.stale)
		}
		if g, err := s.CheckGate(c.ref); err != nil || g != c.gate {
			t.Errorf("%s: gate %q %v, want %q", c.name, g, err, c.gate)
		}
	}
	if open, err := s.OpenChecks(eng, fd); err != nil || len(open) != 1 {
		t.Errorf("by name, the finding as it is now: %v %v", open, err)
	}
}

// R1: CheckGates answers for many findings at once as checkGate does.
func TestCheckGates(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: none\n  target: title\n  regex_forbid: 'zzz'\n")
	ref := load(t, s, fd)
	k := GateKey{eng, ref.F.Meta.ID, ref.Full}
	if g, _ := s.CheckGates([]GateKey{k}); g[eng+"/"+ref.F.Meta.ID] != GateNoRun {
		t.Fatalf("no run: %v", g)
	}
	checkNow(t, s, fd)
	if g, _ := s.CheckGates([]GateKey{k}); len(g) != 0 {
		t.Fatalf("checked: %v", g)
	}
	k.Hash = "other"
	if g, _ := s.CheckGates([]GateKey{k}); g[eng+"/"+ref.F.Meta.ID] != GateStale {
		t.Fatalf("stale: %v", g)
	}
}
