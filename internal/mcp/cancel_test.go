package mcp

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/rules"
)

// endlessLinter runs each check and each fix until somebody cancels it.
type endlessLinter struct {
	*rules.Engine
	in atomic.Int32
}

func (l *endlessLinter) CheckWith(ctx context.Context, _ *finding.Finding, _ rules.Hooks) []rules.Violation {
	l.in.Add(1)
	<-ctx.Done()
	return nil
}

func (l *endlessLinter) Fix(ctx context.Context, _ rules.Violation, _, _ string) (string, error) {
	l.in.Add(1)
	<-ctx.Done()
	return "", ctx.Err()
}

func (l *endlessLinter) AIConfigured() bool { return true }

// endless starts a check of F-001, or a fix, that ends only when cancelled.
func (f *fx) endless(tool string) {
	f.t.Helper()
	l := &endlessLinter{Engine: f.s.Rules}
	f.s.Store.Linter = l
	f.ok(f.member(), tool, f001())
	for deadline := time.Now().Add(5 * time.Second); l.in.Load() == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			f.t.Fatal(tool + " did not start")
		}
	}
}

// cancel_check stops the check that runs, whoever of the team started it; the
// results before it are the latest again.
func TestCancelCheckTool(t *testing.T) {
	f := checkedFx(t, newFx(t), alice)
	before := f.ok(alice, "get_check_results", f001())
	text, isErr := f.call(pen2, "cancel_check", f001())
	refused(t, "nothing runs", text, isErr, "invalid", "no check or fix of this finding is running")
	f.endless("start_check")
	if m := message(t, f.ok(pen2, "cancel_check", f001())); m != "cancelled" || f.s.Store.CheckRunning("acme", "F-001") {
		t.Errorf("%q, still running %v", m, f.s.Store.CheckRunning("acme", "F-001"))
	}
	if after := f.ok(alice, "get_check_results", f001()); after != before {
		t.Errorf("results before %s\nafter %s", before, after)
	}
	text, isErr = f.call(alice, "cancel_check", f001("finding", "F-009"))
	refused(t, "no such finding", text, isErr, "not_found", "not found")
}

// A fix changes the finding: who may not edit it does not cancel one, and
// neither does a token without edit.
func TestCancelCheckFix(t *testing.T) {
	f := checkedFx(t, newFx(t), alice)
	f.endless("fix_checks")
	f.status("F-001", "complete")
	text, isErr := f.call(pen2, "cancel_check", f001())
	refused(t, "a fix, by who cannot edit", text, isErr, "not_allowed", "pen2 cannot edit it")
	f.status("F-001", "draft")
	text, isErr = f.callTok(alice, mcpToken("checks"), "cancel_check", f001())
	refused(t, "a fix, without edit", text, isErr, "not_allowed", "not allowed: this token may not edit findings")
	if !f.s.Store.FixRunning("acme", "F-001") {
		t.Fatal("a refused call cancelled the fix")
	}
	if text, isErr := f.callTok(alice, mcpToken("checks", "edit"), "cancel_check", f001()); isErr || f.s.Store.FixRunning("acme", "F-001") {
		t.Errorf("with both: %s", text)
	}
}

func TestCancelCheckToken(t *testing.T) {
	f := checkedFx(t, newFx(t), alice)
	f.endless("start_check")
	text, isErr := f.callTok(alice, mcpToken("edit"), "cancel_check", f001())
	refused(t, "without checks", text, isErr, "not_allowed", "not allowed: this token may not run checks")
	f.outsiders("cancel_check", func(eng string) map[string]any { return f001("engagement", eng) })
	if got := f.auditRows()[0]; got != "dora mcp.cancel_check acme/F-001 token #7" {
		t.Errorf("audit row %q", got)
	}
}

// As on the website, an archive does not keep a run alive.
func TestCancelCheckArchived(t *testing.T) {
	f := checkedFx(t, newFx(t), alice)
	f.endless("start_check")
	if err := f.s.Store.Archive("acme", dora); err != nil {
		t.Fatal(err)
	}
	f.ok(alice, "cancel_check", f001())
}

func TestCancelCheckSimple(t *testing.T) {
	f := checkedFx(t, newSimpleFx(t), anna)
	f.endless("fix_checks")
	f.ok(anna, "cancel_check", f001())
}
