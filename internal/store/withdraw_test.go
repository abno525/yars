package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/workflow"
)

// second adds a finding by alice.
func second(t *testing.T, s *Store, title string) string {
	t.Helper()
	f, err := s.CreateFinding(eng, title, alice)
	if err != nil {
		t.Fatal(err)
	}
	return f.Dir
}

// plantFinding writes a finding's file as a push from before the checks did.
func plantFinding(t *testing.T, dir, folder string, raw []byte) {
	t.Helper()
	p := filepath.Join(dir, "engagements", eng, "findings", folder)
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "finding.md"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// Each refusal has its own words, in one order: what the caller may do comes
// before what is wrong with the type, so a refused account learns nothing
// about the finding it named. Nothing changes.
func TestWithdrawTypeRefusals(t *testing.T) {
	s, dir, fd := ready(t)
	second(t, s, "XSS") // F-002
	gone := second(t, s, "CSRF")
	putState(t, s, gone, db.State{Status: workflow.Withdrawn, WithdrawnBy: "alice", WithdrawnReason: "x"})
	plantFinding(t, dir, "F-008-broken", []byte("no front matter\n"))
	plantFinding(t, dir, "F-009-twin", bytes.Replace(rawFile(t, dir, fd), []byte("title: SQL injection"), []byte("title: Twin"), 1))

	const (
		noType  = "a type is required to withdraw a finding"
		badType = "unknown type; valid types: duplicate, false_positive, out_of_scope, risk_accepted, not_reproducible, other"
		unknown = "unknown finding to duplicate"
		itself  = "a finding is not a duplicate of itself"
	)
	dup := func(of string) WithdrawAs { return WithdrawAs{Type: workflow.Duplicate, DuplicateOf: of} }
	mine := func(finding.Meta) error { return &workflow.Denied{Reason: "the caller's rule"} }
	for _, c := range []struct {
		name, reason string
		as           WithdrawAs
		u            config.User
		check        func(finding.Meta) error
		want         string
	}{
		{"a reason too long, before the role", strings.Repeat("x", MaxReason+1), WithdrawAs{}, uBob, nil, "the reason is longer than 4000 characters"},
		{"the role, before the type and the target", "x", dup("F-404"), uBob, nil, "only the author, a director or a lead can withdraw a finding"},
		{"the caller's rule, before the reason", "", WithdrawAs{}, uAlice, mine, "the caller's rule"},
		{"no reason and no type", "  ", WithdrawAs{}, uAlice, nil, "a reason is required to withdraw a finding"},
		{"no type", "x", WithdrawAs{}, uAlice, nil, noType},
		{"a blank type", "x", WithdrawAs{Type: "  "}, uAlice, nil, noType},
		{"no type but a target", "x", WithdrawAs{DuplicateOf: "F-002"}, uAlice, nil, noType},
		{"an unknown type", "x", WithdrawAs{Type: "Duplicate"}, uAlice, nil, badType},
		{"a duplicate of nothing", "x", dup(" "), uAlice, nil, "choose the finding this one duplicates"},
		{"another type with a target", "x", WithdrawAs{Type: "other", DuplicateOf: "F-002"}, uAlice, nil, "only a duplicate names another finding"},
		{"an unknown target", "x", dup("F-404"), uAlice, nil, unknown},
		{"a target that is no name", "x", dup("../x"), uAlice, nil, unknown},
		{"a very long target", "x", dup(strings.Repeat("F", 300)), uAlice, nil, unknown},
		{"a target that does not read", "x", dup("F-008-broken"), uAlice, nil, unknown},
		{"itself by its ID", "x", dup("F-001"), uAlice, nil, itself},
		{"itself by its folder", "x", dup(fd), uAlice, nil, itself},
		{"another folder with its ID", "x", dup("F-009-twin"), uAlice, nil, itself},
		{"a withdrawn target", "x", dup("F-003"), uAlice, nil, "F-003 is withdrawn"},
	} {
		before := stateOf(t, s, fd)
		err := s.Withdraw(eng, fd, c.as, c.reason, c.u, c.check)
		if !denied(err) || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
		if got := stateOf(t, s, fd); !reflect.DeepEqual(got, before) {
			t.Fatalf("%s: changed to %+v", c.name, got)
		}
	}
	if err := s.db.Archive(eng, "dora"); err != nil {
		t.Fatal(err)
	}
	if err := s.Withdraw(eng, fd, WithdrawAs{}, "x", uAlice, nil); !errors.Is(err, ErrArchived) {
		t.Errorf("archived: %v", err)
	}
}

// The calls that take any action name no type, so none of them withdraws. The
// reason is still asked for first.
func TestWithdrawNeedsType(t *testing.T) {
	s, _, fd := newFinding(t)
	rec := &recorder{}
	s.OnEvent(rec.add)
	for name, withdraw := range map[string]func(reason string) error{
		"Transition": func(reason string) error { return s.Transition(eng, fd, workflow.Withdraw, reason, uAlice) },
		"TransitionChecked": func(reason string) error {
			return s.TransitionChecked(eng, fd, workflow.Withdraw, reason, uAlice, func(finding.Meta) error { return nil })
		},
		"TransitionSeen": func(reason string) error {
			return s.TransitionSeen(eng, fd, workflow.Withdraw, reason, "", "", uAlice)
		},
	} {
		if err := withdraw("a reason"); !denied(err) || err.Error() != "a type is required to withdraw a finding" {
			t.Errorf("%s: %v", name, err)
		}
		if err := withdraw(" "); !denied(err) || err.Error() != "a reason is required to withdraw a finding" {
			t.Errorf("%s without a reason: %v", name, err)
		}
		if m := load(t, s, fd).F.Meta; m.Status != "draft" || m.Withdrawn != nil {
			t.Fatalf("%s: %s %+v", name, m.Status, m.Withdrawn)
		}
	}
	if evs := events(t, s, fd); len(evs) != 0 {
		t.Errorf("chat %v", evs)
	}
	if e := rec.last(EventStatus); e.Action != "" {
		t.Errorf("event %+v", e)
	}
}

// Every type is kept; a duplicate keeps the ID of the other finding, however
// it was named. The event has both.
func TestWithdrawStoresType(t *testing.T) {
	for _, typ := range workflow.WithdrawTypes {
		of := []string{""}
		if typ == workflow.Duplicate {
			of = []string{"F-002", "002", "F-002-xss"}
		}
		for _, name := range of {
			s, _, fd := newFinding(t)
			second(t, s, "XSS")
			rec := &recorder{}
			s.OnEvent(rec.add)
			if err := s.Withdraw(eng, fd, WithdrawAs{Type: typ, DuplicateOf: name}, " the reason ", uAlice, nil); err != nil {
				t.Fatalf("%s of %q: %v", typ, name, err)
			}
			dup := ""
			if name != "" {
				dup = "F-002"
			}
			m := load(t, s, fd).F.Meta
			if want := (finding.Withdrawal{By: "alice", Reason: "the reason", Type: typ, DuplicateOf: dup}); m.Status != workflow.Withdrawn || m.Withdrawn == nil || *m.Withdrawn != want {
				t.Errorf("%s of %q: %s %+v", typ, name, m.Status, m.Withdrawn)
			}
			if e := rec.last(EventStatus); e.WithdrawType != typ || e.DuplicateOf != dup || e.Reason != "the reason" || e.To != workflow.Withdrawn {
				t.Errorf("%s of %q: event %+v", typ, name, e)
			}
			// the chat has the reason and nothing of the type
			if evs := events(t, s, fd); evs[len(evs)-1] != "alice:withdraw:the reason" {
				t.Errorf("%s of %q: chat %v", typ, name, evs)
			}
		}
	}
}

// The other finding's status is read inside the change: one withdrawn while
// this withdrawal waits for the database is refused as a target.
func TestWithdrawTargetWithdrawnMeanwhile(t *testing.T) {
	s, _, fd := newFinding(t)
	second(t, s, "XSS")
	done := make(chan error, 1)
	err := s.DB().TxFor(eng, func(tx *db.Tx) error {
		go func() {
			done <- s.Withdraw(eng, fd, WithdrawAs{Type: workflow.Duplicate, DuplicateOf: "F-002"}, "x", uAlice, nil)
		}()
		time.Sleep(50 * time.Millisecond) // it has read the target and waits
		return tx.PutState(eng, "F-002", db.State{Status: workflow.Withdrawn, WithdrawnBy: "alice", WithdrawnReason: "y"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; !denied(err) || err.Error() != "F-002 is withdrawn" {
		t.Fatalf("err %v", err)
	}
	if m := load(t, s, fd).F.Meta; m.Status != "draft" {
		t.Fatalf("status %q", m.Status)
	}
}

// A restore clears the type and the target with who and why, and a target
// withdrawn later changes nothing on its duplicate.
func TestReviseClearsType(t *testing.T) {
	s, _, fd := newFinding(t)
	other := second(t, s, "XSS")
	if err := s.Withdraw(eng, fd, WithdrawAs{Type: workflow.Duplicate, DuplicateOf: other}, "x", uAlice, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Withdraw(eng, other, WithdrawAs{Type: "out_of_scope"}, "x", uAlice, nil); err != nil {
		t.Fatal(err)
	}
	if st := stateOf(t, s, fd); st.WithdrawnType != workflow.Duplicate || st.WithdrawnDup != "F-002" {
		t.Fatalf("after its target went too: %+v", st)
	}
	if err := s.Transition(eng, fd, workflow.Revise, "", uAlice); err != nil {
		t.Fatal(err)
	}
	if st := stateOf(t, s, fd); st.WithdrawnType != "" || st.WithdrawnDup != "" || st.WithdrawnBy != "" {
		t.Fatalf("restored: %+v", st)
	}
	if err := s.Withdraw(eng, fd, WithdrawAs{Type: "other"}, "x", uAlice, nil); err != nil {
		t.Fatal(err)
	}
	if st := stateOf(t, s, fd); st.WithdrawnType != "other" || st.WithdrawnDup != "" {
		t.Fatalf("withdrawn again: %+v", st)
	}
}

// A merge withdraws its source as a duplicate of the target. One that fails
// leaves neither, and two folders with one ID are not merged.
func TestMergeWithdrawsAsDuplicate(t *testing.T) {
	s, dir, fd := newFinding(t)
	src := second(t, s, "XSS")
	if err := s.UpdateSection(eng, src, "Impact", "Src text.", "", alice); err != nil {
		t.Fatal(err)
	}
	fp := filepath.Join(dir, "engagements", eng, "findings", fd, "finding.md")
	raw := rawFile(t, dir, fd)
	// an unclosed fence in the target makes the merged text invalid
	if err := os.WriteFile(fp, bytes.Replace(raw, []byte("## Impact\n"), []byte("## Impact\n\n```\nopen fence\n"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Merge(eng, src, fd, uDora); err == nil {
		t.Fatal("merged into a broken target")
	}
	if st := stateOf(t, s, src); st.Status != "draft" || st.WithdrawnType != "" || st.WithdrawnDup != "" {
		t.Fatalf("after a failed merge %+v", st)
	}
	if err := os.WriteFile(fp, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	s.OnEvent(rec.add)
	if err := s.Merge(eng, src, fd, uDora); err != nil {
		t.Fatal(err)
	}
	if st := stateOf(t, s, src); st.WithdrawnType != workflow.Duplicate || st.WithdrawnDup != "F-001" || st.WithdrawnReason != "merged into F-001" || st.WithdrawnBy != "dora" {
		t.Fatalf("merged %+v", st)
	}
	if e := rec.last(EventStatus); e.WithdrawType != workflow.Duplicate || e.DuplicateOf != "F-001" {
		t.Fatalf("event %+v", e)
	}

	plantFinding(t, dir, "F-009-twin", raw)
	if err := s.Merge(eng, "F-009-twin", fd, uDora); !denied(err) || err.Error() != "a finding is not a duplicate of itself" {
		t.Fatalf("two folders with one ID: %v", err)
	}
	if m := load(t, s, fd).F.Meta; m.Status != "draft" {
		t.Fatalf("status %q", m.Status)
	}
}

// In the simple workflow everyone withdraws with a type, from each of its
// statuses.
func TestWithdrawTypeSimple(t *testing.T) {
	s, _, fd := simpleDraft(t)
	for _, steps := range [][]workflow.Action{{}, {workflow.Complete}, {workflow.Complete, workflow.Report}} {
		for _, a := range steps {
			if err := s.Transition(eng, fd, a, "", sBen); err != nil {
				t.Fatal(err)
			}
		}
		from := load(t, s, fd).F.Meta.Status
		if err := s.Withdraw(eng, fd, WithdrawAs{Type: "risk_accepted"}, "x", sBen, nil); err != nil {
			t.Fatalf("from %s: %v", from, err)
		}
		if w := load(t, s, fd).F.Meta.Withdrawn; w == nil || w.Type != "risk_accepted" || w.By != "ben" {
			t.Fatalf("from %s: %+v", from, w)
		}
		if err := s.Transition(eng, fd, workflow.Revise, "", sAnna); err != nil {
			t.Fatal(err)
		}
	}
}
