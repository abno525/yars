package store

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/workflow"
)

// softFoo is a rule that finds foo in Impact, as a warning.
const softFoo = "- id: no-foo\n  target: section:Impact\n  regex_forbid: 'foo'\n  level: warning\n  message: Avoid foo\n"

// A warning is dismissed by more people than an error. When its rule becomes
// an error, the dismissal of the warning no longer covers the result: every
// reader has it open until somebody who may dismiss an error does. The other
// way round the dismissal still holds.
func TestDismissalOfAWarningDoesNotCoverTheError(t *testing.T) {
	s, dir, fd := ready(t)
	withRules(t, s, dir, softFoo)
	if err := s.UpdateSection(eng, fd, "Impact", "a foo here", "", alice); err != nil {
		t.Fatal(err)
	}
	checked(t, s, fd)
	if err := s.DismissWhy(eng, fd, "no-foo", "section:Impact", "foo", "house style", uAlice); err != nil {
		t.Fatal(err)
	}
	withRules(t, s, dir, strings.Replace(softFoo, "warning", "error", 1))
	fid := load(t, s, fd).F.Meta.ID
	var mu sync.Mutex
	var ended []Event
	s.OnEvent(func(e Event) {
		if e.Kind == EventCheck {
			mu.Lock()
			ended = append(ended, e)
			mu.Unlock()
		}
	})
	checked(t, s, fd)
	// open is what each reader counts: the open checks, the inbox's query,
	// the finished run's event, and what Fix with AI takes
	open := func() [4]int {
		t.Helper()
		vs, err := s.OpenChecks(eng, fd)
		if err != nil {
			t.Fatal(err)
		}
		runs, err := s.DB().LatestRuns([][2]string{{eng, fid}})
		if err != nil {
			t.Fatal(err)
		}
		st, err := s.CheckStatus(eng, fd)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return [4]int{len(vs), runs[eng+"/"+fid].Errors, ended[len(ended)-1].Errors, FixCount(st)}
	}
	if got := open(); got != [4]int{1, 1, 1, 1} {
		t.Fatalf("open after the rule became an error: %v", got)
	}
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); !denied(err) || !strings.Contains(err.Error(), "Avoid foo") {
		t.Fatalf("submit with the error open: %v", err)
	}
	if why := blockedNow(t, s, fd, workflow.Submit, uAlice); !strings.Contains(why, "Avoid foo") {
		t.Fatalf("what holds submit: %q", why)
	}
	// it is dismissed as an error is, over the dismissal of the warning
	if err := s.DismissWhy(eng, fd, "no-foo", "section:Impact", "foo", "mine", uAlice); !denied(err) {
		t.Fatalf("the author dismissed the error: %v", err)
	}
	if err := s.DismissWhy(eng, fd, "no-foo", "section:Impact", "foo", "the client's name", uBob); err != nil {
		t.Fatal(err)
	}
	if ds, _ := s.Dismissals(eng, fid); len(ds) != 1 || ds[db.DismissKey("no-foo", ViolationHash("section:Impact", "foo"))].By != "bob" {
		t.Fatalf("dismissals %+v", ds)
	}
	checked(t, s, fd)
	if got := open(); got != [4]int{} {
		t.Fatalf("open after the error was dismissed: %v", got)
	}
	withRules(t, s, dir, softFoo)
	checked(t, s, fd)
	if got := open(); got != [4]int{} {
		t.Fatalf("open once the rule is a warning again: %v", got)
	}
	if err := s.Transition(eng, fd, workflow.Submit, "", uAlice); err != nil {
		t.Fatal(err)
	}
}

// A Hand over whose commit fails leaves the dismissals as they were.
func TestDismissalsStayWhenHandOverFails(t *testing.T) {
	s, dir, fd := ready(t)
	accounts(t, s, []config.User{uAlice, uBob, uCarol}, "alice", "bob", "carol")
	withRules(t, s, dir, checkRules)
	// who takes a finding over is no reviewer of it
	if err := s.SetReviewers(eng, fd, []string{"carol"}, uAlice); err != nil {
		t.Fatal(err)
	}
	if err := s.DismissWhy(eng, fd, "no-sql", "title", "SQL", "the client's name", uBob); err != nil {
		t.Fatal(err)
	}
	fid := load(t, s, fd).F.Meta.ID
	was, err := s.Dismissals(eng, fid)
	if err != nil || len(was) != 1 {
		t.Fatalf("dismissals %+v %v", was, err)
	}
	audited := len(checkAudit(t, s))
	// git cannot write its index: the commit fails
	lock := filepath.Join(dir, "engagements", eng, ".git", "index.lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.HandOver(eng, fd, "bob", "", false, uAlice); err == nil || !strings.Contains(err.Error(), "index.lock") {
		t.Fatalf("with the index locked: %v", err)
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if now, err := s.Dismissals(eng, fid); err != nil || !maps.Equal(now, was) {
		t.Fatalf("dismissals %+v %v, were %+v", now, err, was)
	}
	if n := len(checkAudit(t, s)); n != audited {
		t.Fatalf("%d audit rows, were %d", n, audited)
	}
}

// Nobody goes past an error of their own finding on a dismissal of their own:
// when somebody becomes an author, by Hand over, as a co-author or because
// their finding is merged in, their dismissals of errors on it end, each with
// a row in the audit log. Their dismissals of warnings stay, and so do other
// people's.
func TestDismissalsOfANewAuthorEnd(t *testing.T) {
	type step struct {
		name string
		do   func(s *Store, fd string) error
	}
	for _, x := range []step{
		{"Hand over", func(s *Store, fd string) error { return s.HandOver(eng, fd, "bob", "", false, uAlice) }},
		{"co-author", func(s *Store, fd string) error { return s.SetCoAuthors(eng, fd, "", []string{"bob"}, uAlice) }},
		{"merge", func(s *Store, fd string) error {
			ref, err := s.CreateFinding(eng, "Bob's own", uBob.GitAuthor())
			if err != nil {
				return err
			}
			return s.Merge(eng, ref.Dir, fd, uDora)
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			s, dir, fd := ready(t)
			accounts(t, s, []config.User{uAlice, uBob, uCarol, uDora}, "alice", "bob", "carol")
			withRules(t, s, dir, checkRules+"- id: no-find\n  target: title\n  regex_forbid: 'injection'\n  message: Name it\n")
			if err := s.SetReviewers(eng, fd, []string{"carol"}, uAlice); err != nil {
				t.Fatal(err)
			}
			if err := s.UpdateSection(eng, fd, "Impact", "a foo here", "", alice); err != nil {
				t.Fatal(err)
			}
			checked(t, s, fd)
			for _, d := range []struct {
				rule, target, quote string
				by                  config.User
			}{{"no-sql", "title", "SQL", uBob}, {"no-foo", "section:Impact", "foo", uDora}, {"no-find", "title", "injection", uCarol}} {
				if err := s.DismissWhy(eng, fd, d.rule, d.target, d.quote, "fine by "+d.by.Username, d.by); err != nil {
					t.Fatalf("%s: %v", d.rule, err)
				}
			}
			before := len(checkAudit(t, s))
			if err := x.do(s, fd); err != nil {
				t.Fatal(err)
			}
			ds, err := s.Dismissals(eng, load(t, s, fd).F.Meta.ID)
			if err != nil {
				t.Fatal(err)
			}
			left := map[string]string{}
			for _, d := range ds {
				left[d.Rule] = d.By
			}
			if len(left) != 2 || left["no-foo"] != "dora" || left["no-find"] != "carol" {
				t.Errorf("dismissals left: %v", left)
			}
			if open, err := s.OpenChecks(eng, fd); err != nil || len(open) != 1 || open[0].Rule != "no-sql" {
				t.Errorf("open: %+v %v", open, err)
			}
			if err := s.Transition(eng, fd, workflow.Submit, "", uBob); !denied(err) || !strings.Contains(err.Error(), "Spell out SQL") {
				t.Errorf("the new author submits: %v", err)
			}
			l := checkAudit(t, s)
			if len(l) != before+1 || l[0].Action != "check.restore" || !strings.Contains(l[0].Detail, "no-sql") || !strings.Contains(l[0].Detail, "dismissed by bob: fine by bob") {
				t.Errorf("audit: %+v", l)
			}
		})
	}
}
