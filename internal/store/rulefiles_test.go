package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/rules"
)

// A stop before the commit of a new rule leaves its script in no commit too, and
// perhaps without the bit that lets it run. Save puts both into git, the next
// Save finds nothing to do, and the rule can be deleted with its script.
func TestSaveRuleWithScriptInNoCommit(t *testing.T) {
	s, dir := withEngagement(t)
	run := rules.Rule{ID: "run", Level: "error", Script: "lib/run.sh"}
	text, err := rules.SetRule(nil, "", &run)
	if err != nil {
		t.Fatal(err)
	}
	folder := rules.DirFor(dir)
	if err := errors.Join(os.MkdirAll(filepath.Join(folder, "lib"), 0o700), os.WriteFile(filepath.Join(folder, "run.yaml"), text, 0o600),
		os.WriteFile(filepath.Join(folder, "lib", "run.sh"), []byte("#!/bin/sh\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	save := func() error {
		r, ok := rules.Load(folder).Find("run")
		if !ok {
			t.Fatal("the rule is not there")
		}
		return s.SaveRule("run", "", r, nil, uAdmin)
	}
	if err := save(); err != nil {
		t.Fatal(err)
	}
	if got := git(t, dir, "ls-tree", "-r", "--format=%(objectmode) %(path)", "HEAD", ".yars/rules/"); got != "100755 .yars/rules/lib/run.sh\n100644 .yars/rules/run.yaml" {
		t.Errorf("after Save git has:\n%s", got)
	}
	head := mainLast(t, dir, "%H")
	if err := save(); err != nil || mainLast(t, dir, "%H") != head {
		t.Errorf("a second Save made a commit (%v)", err)
	}
	if err := s.DeleteRule("run", uAdmin); err != nil {
		t.Errorf("deleted: %v", err)
	}
	if s.HasRuleScript("lib/run.sh") || git(t, dir, "status", "--porcelain", ".yars") != "" {
		t.Errorf("after Delete git has %q", git(t, dir, "status", "--porcelain", ".yars"))
	}
}

// Rules are saved, switched, added and deleted by the store, which asks for an
// admin itself: whoever else asks changes no file and makes no commit.
func TestRuleFiles(t *testing.T) {
	s, dir := withEngagement(t)
	admin := config.User{Username: "ann", Role: "pentester", IsAdmin: true}
	director := config.User{Username: "dan", Role: "director"}
	rule := func(id string) rules.Rule {
		return rules.Rule{ID: id, Level: "error", Target: "text", RegexForbid: "TODO", Message: "left over"}
	}
	loaded := func() *rules.Set { return rules.Load(rules.DirFor(dir)) }

	run := rules.Rule{ID: "run", Level: "error", Script: "run.sh"}
	if err := s.SaveRule("", "", run, []byte("#!/bin/sh\n"), admin); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRule("", "", rule("todo"), nil, admin); err != nil {
		t.Fatal(err)
	}
	head := last(t, dir, "%H")
	_, _, add := s.AddRules("add", "more.yaml", []rules.Rule{rule("more")}, director)
	for name, err := range map[string]error{
		"a new rule":     s.SaveRule("", "", rule("mine"), nil, director),
		"a switch":       s.SwitchRule("todo", false, director),
		"a deletion":     s.DeleteRule("todo", director),
		"a pack":         add,
		"checks at once": s.SetMaxRunning(3, director),
	} {
		if !denied(err) {
			t.Errorf("%s by a director: %v", name, err)
		}
	}
	var re *RuleError
	if err := s.SaveRule("", "", rule("todo"), nil, admin); !errors.As(err, &re) || re.Field != "id" {
		t.Errorf("an ID twice: %v", err)
	}
	if now := last(t, dir, "%H"); now != head {
		t.Fatalf("a refused change committed %q", last(t, dir, "%s"))
	}

	if err := s.SwitchRule("todo", false, admin); err != nil {
		t.Fatal(err)
	}
	if r, ok := loaded().Find("todo"); !ok || r.On() {
		t.Errorf("switched off: %+v %v", r, ok)
	}
	if err := s.SaveRule("todo", "", rule("todo-left"), nil, admin); err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded().Find("todo"); ok {
		t.Error("the renamed rule has its old ID too")
	}
	added, skipped, err := s.AddRules("add", "more.yaml", []rules.Rule{rule("todo-left"), rule("more")}, admin)
	if r, ok := loaded().Find("more"); err != nil || added != 1 || skipped != 1 || !ok || r.On() {
		t.Errorf("added %d, skipped %d, %v: %+v", added, skipped, err, r)
	}
	if !s.HasRuleScript("run.sh") {
		t.Fatal("the script is not there")
	}
	if err := s.DeleteRule("run", admin); err != nil {
		t.Fatal(err)
	}
	if s.HasRuleScript("run.sh") {
		t.Error("the deleted rule's script stays")
	}
	if err := s.SetMaxRunning(3, admin); err != nil || s.Config().Checks.MaxRunning != 3 {
		t.Errorf("checks at once: %d, %v", s.Config().Checks.MaxRunning, err)
	}
}
