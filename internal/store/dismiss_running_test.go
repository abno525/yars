package store

import (
	"errors"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/rules"
)

// What the page lists and the gate counts can be dismissed, also while the
// next check runs: that run has no results yet, the one before it has.
func TestDismissWhileACheckRuns(t *testing.T) {
	for _, place := range []string{"title", ""} { // "": the server finds the place
		s, _, fd := newFinding(t)
		l := newCtxGate()
		l.vs = []rules.Violation{{Rule: "r", Level: "error", Message: "found", Target: "title", Quote: "SQL"}}
		s.Linter = l
		if _, err := s.StartCheck(eng, fd, uAlice); err != nil {
			t.Fatal(err)
		}
		l.waitIn(t, 1)
		l.release <- struct{}{}
		waitAll(t, s)
		if _, err := s.StartCheck(eng, fd, uAlice); err != nil {
			t.Fatal(err)
		}
		l.waitIn(t, 1)
		if open, err := s.OpenChecks(eng, fd); err != nil || len(open) != 1 {
			t.Fatalf("open while the check runs: %+v %v", open, err)
		}
		if err := s.DismissWhy(eng, fd, "r", place, "SQL", "a name", uBob); err != nil {
			t.Fatalf("dismiss at %q while a check runs: %v", place, err)
		}
		if open, err := s.OpenChecks(eng, fd); err != nil || len(open) != 0 {
			t.Fatalf("open after it: %+v %v", open, err)
		}
		if err := s.Undismiss(eng, fd, "r", place, "SQL", uBob); err != nil {
			t.Fatalf("restore at %q while a check runs: %v", place, err)
		}
		if open, err := s.OpenChecks(eng, fd); err != nil || len(open) != 1 {
			t.Fatalf("open after the restore: %+v %v", open, err)
		}
		close(l.release)
		waitAll(t, s)
	}
}

// A result of a check on an older text is on no page and in no gate: it is
// not dismissed, and the refusal says what to do.
func TestDismissOfAnOlderText(t *testing.T) {
	s, _, fd := newFinding(t)
	l := newGate()
	l.vs = []rules.Violation{{Rule: "r", Level: "error", Message: "found", Target: "title", Quote: "SQL"}}
	close(l.release)
	s.Linter = l
	checked(t, s, fd)
	if err := s.UpdateSection(eng, fd, "Impact", "another text", "", alice); err != nil {
		t.Fatal(err)
	}
	err := s.DismissWhy(eng, fd, "r", "title", "SQL", "a name", uBob)
	if !errors.Is(err, ErrInvalidValue) || !strings.Contains(err.Error(), "changed since its last check") {
		t.Fatalf("a result of the old text: %v", err)
	}
	checked(t, s, fd)
	if err := s.DismissWhy(eng, fd, "r", "title", "SQL", "a name", uBob); err != nil {
		t.Fatalf("after a new check: %v", err)
	}
}
