package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/workflow"
)

// quietRule is a rule that is on and finds nothing.
const quietRule = "- id: on\n  target: title\n  regex_forbid: 'zzz'\n"

// brokenFile is a rules file whose one rule does not load.
const brokenFile = "- id: no-sql\n  target: title\n  regex_forbid: '(SQL'\n"

// rulesFile writes one file of the rules folder.
func rulesFile(t *testing.T, dir, name, body string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ".yars", "rules", name), []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

// A rules file that does not load holds each step that signs a finding off, in
// both workflows and whether Require Check is on or off, and every reader
// says so: the step itself, the allowed actions (BlockingNow) and the open
// checks (the page, the bulk bar and Ready to approve). Once the file is right
// again, the steps go on.
func TestBrokenRulesFileHoldsEveryStep(t *testing.T) {
	type step struct {
		act workflow.Action
		by  config.User
	}
	for _, simple := range []bool{true, false} {
		for _, require := range []bool{true, false} {
			name := map[bool]string{true: "simple", false: "standard"}[simple] + ", Require Check " + map[bool]string{true: "on", false: "off"}[require]
			t.Run(name, func(t *testing.T) {
				var s *Store
				var dir, fd string
				var steps []step
				admin := uAdmin
				if simple {
					s, dir, fd = simpleDraft(t)
					steps, admin = []step{{workflow.Complete, sAnna}}, sAnna
				} else {
					s, dir, fd = ready(t)
					steps = []step{{workflow.Clear, uBob}, {workflow.Approve, uDora}}
				}
				withRules(t, s, dir, quietRule)
				if err := s.SetRequireCheck(require, admin); err != nil {
					t.Fatal(err)
				}
				if !simple {
					if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
						t.Fatal(err)
					}
				}
				check := func(u config.User) {
					t.Helper()
					if _, err := s.StartCheck(eng, fd, u); err != nil {
						t.Fatal(err)
					}
					s.WaitChecks()
				}
				const says = "rule invalid (broken.yaml)"
				for _, x := range steps {
					rulesFile(t, dir, "broken.yaml", brokenFile, 0o644)
					check(x.by)
					if open, err := s.OpenChecks(eng, fd); err != nil || len(open) != 1 || open[0].Level != "error" || !strings.Contains(open[0].Message, says) {
						t.Errorf("open checks with a broken file: %+v %v", open, err)
					}
					if why := blockedNow(t, s, fd, x.act, x.by); strings.Count(why, says) != 1 {
						t.Errorf("%s: what holds it: %q", x.act, why)
					}
					if err := s.Transition(eng, fd, x.act, "", x.by); !denied(err) || !strings.Contains(err.Error(), says) {
						t.Fatalf("%s with a broken file: %v", x.act, err)
					}
					rulesFile(t, dir, "broken.yaml", strings.Replace(brokenFile, "(SQL", "zzz", 1), 0o644)
					check(x.by)
					if open, err := s.OpenChecks(eng, fd); err != nil || len(open) != 0 {
						t.Errorf("open checks once the file is right: %+v %v", open, err)
					}
					if err := s.Transition(eng, fd, x.act, "", x.by); err != nil {
						t.Fatalf("%s once the file is right: %v", x.act, err)
					}
				}
			})
		}
	}
}

// A mistake in a rules file cannot be dismissed. A target that only names no
// configured section is a warning that holds nothing.
func TestBrokenRulesFileIsNotDismissed(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, quietRule+"- id: old\n  target: section:Gone\n  regex_forbid: 'zzz'\n")
	if open, err := s.OpenChecks(eng, fd); err != nil || len(open) != 0 {
		t.Fatalf("a target the configuration lacks: %+v %v", open, err)
	}
	rulesFile(t, dir, "two.yaml", "- {level: error, regex_forbid: a}\n- {id: x, levle: error, regex_forbid: a}\n", 0o644)
	open, err := s.OpenChecks(eng, fd)
	if err != nil || len(open) != 2 || !strings.Contains(open[0].Message, "rule without id") || !strings.Contains(open[1].Message, "levle") {
		t.Fatalf("two mistakes: %+v %v", open, err)
	}
	for _, target := range []string{"rules", ""} {
		if err := s.DismissWhy(eng, fd, "x", target, "", "not now", uBob); err == nil {
			t.Fatalf("a rules file that does not load was dismissed (target %q)", target)
		}
	}
}
