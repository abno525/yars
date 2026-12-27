package store

import (
	"errors"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/workflow"
)

// blockedNow is the reason BlockingNow gives, "" when nothing holds act back.
func blockedNow(t *testing.T, s *Store, fd string, act workflow.Action, u config.User) string {
	t.Helper()
	d, err := s.BlockingNow(eng, fd, act, u)
	if err != nil {
		t.Fatalf("BlockingNow %s: %v", act, err)
	}
	if d == nil {
		return ""
	}
	return d.Reason
}

// BlockingNow words what would refuse an action as Transition does, with
// the fast rules; nothing without rules or for an action that runs none.
func TestBlockingNow(t *testing.T) {
	s, dir, fd := ready(t)
	s.Linter = nil
	if why := blockedNow(t, s, fd, workflow.Submit, uAlice); why != "" {
		t.Fatalf("without rules: %q", why)
	}
	withRules(t, s, dir, checkRules)
	why := blockedNow(t, s, fd, workflow.Submit, uAlice)
	if !strings.HasPrefix(why, "cannot submit for verification: ") {
		t.Fatalf("with rules: %q", why)
	}
	if w := blockedNow(t, s, fd, workflow.Withdraw, uAlice); w != "" {
		t.Fatalf("withdraw runs no rules: %q", w)
	}
	terr := s.Transition(eng, fd, workflow.Submit, "", uAlice)
	if terr == nil || terr.Error() != why {
		t.Fatalf("Transition said %v, BlockingNow %q", terr, why)
	}
}

// A refusal by check results is worded twice: as the pages show it, with the
// messages in it, and with the messages apart from YARS's own words, which
// count the results and name their rules.
func TestDeniedByTellsMessagesApart(t *testing.T) {
	of := func(rule, target string) *rules.Violation { return &rules.Violation{Rule: rule, Target: target} }
	for _, c := range []struct {
		held                []hold
		reason, own, theirs string
	}{
		{[]hold{{text: GateNoRun}}, "cannot sign off: " + GateNoRun, "", ""},
		{[]hold{{"spell it out", of("a", "title")}}, "cannot sign off: spell it out", "cannot sign off: 1 open check result (a)", "spell it out"},
		// one message for two places is said once and counted twice
		{[]hold{{text: GateNoRun}, {"spell it out", of("a", "title")}, {"spell it out", of("a", "section:Impact")}, {"too long (warning)", of("b", "title")}},
			"cannot sign off: " + GateNoRun + "; spell it out; too long (warning)",
			"cannot sign off: " + GateNoRun + "; 3 open check results (a, b)", "spell it out\ntoo long (warning)"},
	} {
		if d := deniedBy(workflow.Clear, c.held); d.Reason != c.reason || d.Own != c.own || d.Theirs != c.theirs {
			t.Errorf("reason %q\nown    %q\ntheirs %q\nwant   %q\n       %q\n       %q", d.Reason, d.Own, d.Theirs, c.reason, c.own, c.theirs)
		}
	}

	s, dir, fd := ready(t)
	withRules(t, s, dir, "- id: t\n  target: title\n  regex_forbid: 'SQL'\n  message: no SQL in titles\n")
	var d *workflow.Denied
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); !errors.As(err, &d) || d.Reason != "cannot submit for verification: no SQL in titles" ||
		d.Own != "cannot submit for verification: 1 open check result (t)" || d.Theirs != "no SQL in titles" {
		t.Errorf("Transition refused with %+v (%v)", d, err)
	}

	// a rule file that does not load is named, and what the parser says is apart
	withRules(t, s, dir, "- id: [\n")
	d = nil
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); !errors.As(err, &d) ||
		d.Own != "cannot submit for verification: 1 open check result (rules/style.yaml)" || !strings.HasPrefix(d.Theirs, "rule invalid (style.yaml): ") {
		t.Errorf("a broken rule file: refused with %+v (%v)", d, err)
	}
}
