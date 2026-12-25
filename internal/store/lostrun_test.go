package store

import (
	"testing"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/rules"
)

// A run whose rules changed on the way records that. When the record cannot
// be written the run fails: it would read as one of the rules of now, and
// Sign off and Approve would count it.
func TestRunWithoutItsRulesRecordedFails(t *testing.T) {
	s, _, fd := newFinding(t)
	l := &verStamp{verGate: verGate{stepGate: stepGate{gateLinter: gateLinter{release: make(chan struct{})}}}}
	l.setRules(rules.Rule{ID: "a", RegexForbid: "zzz"})
	l.setVer("v1")
	s.Linter = l
	if _, err := s.StartCheck(eng, fd, uAlice); err != nil {
		t.Fatal(err)
	}
	l.waitIn(t, 1)
	l.setVer("v2")
	l.setVer("v1") // changed and changed back
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE UPDATE OF rules_version ON check_runs BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	close(l.release)
	waitAll(t, s)
	st, err := s.CheckStatus(eng, fd)
	if err != nil || st.Run.State != db.RunFailed {
		t.Fatalf("the run reads as %q at rules %q: %v", st.Run.State, st.Run.Rules, err)
	}
	if g, err := s.CheckGate(load(t, s, fd)); err != nil || g != GateFailed {
		t.Fatalf("the gate after it: %q %v", g, err)
	}
}

// How a rule of a run ended and could not be stored has a line in the log.
func TestLostStepIsLogged(t *testing.T) {
	s, _, fd := newFinding(t)
	lg, out := logs.NewRecorder()
	s.Logger = lg
	l := &stepGate{gateLinter: gateLinter{release: make(chan struct{})}}
	l.setRules(rules.Rule{ID: "a", RegexForbid: "zzz"})
	close(l.release)
	s.Linter = l
	if _, err := s.db.Exec("CREATE TRIGGER boom BEFORE UPDATE ON check_steps WHEN NEW.state = 'pass' BEGIN SELECT RAISE(ABORT, 'disk full'); END"); err != nil {
		t.Fatal(err)
	}
	checked(t, s, fd)
	if recs := out.With("check: a part of a run is not recorded"); len(recs) != 1 || recs[0].Str("eng") != eng {
		t.Fatalf("log lines of the lost step: %+v", recs)
	}
}
