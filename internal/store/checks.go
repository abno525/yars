package store

import (
	"context"

	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/workflow"
)

// CheckUser is the author of the chat threads and events check runs write.
const CheckUser = "yars"

// EventCheckFixed is the chat event earlier versions wrote when a run no
// longer found a violation; runs now resolve its thread silently, and the
// event is kept only to show old chats.
const EventCheckFixed = "check_fixed"

// StepChecker is a Linter that also runs rule by rule (rules.Engine): the
// rules a run has, and a run (or one rule alone) telling hooks about each
// rule. Only tests have a Linter that is none.
type StepChecker interface {
	CheckRules() []rules.Rule
	CheckWith(ctx context.Context, f *finding.Finding, h rules.Hooks) []rules.Violation
}

// CheckStatus is a finding's latest check run as seen now.
type CheckStatus struct {
	Ref       FindingRef
	Run       db.CheckRun
	HasRun    bool
	Running   bool // in progress in this server
	Queued    bool // … waiting for a slot (Running too; Run.State is RunQueued)
	Stale     bool // the finding or the rules changed since the run started
	Results   []db.CheckResult
	Steps     []db.CheckStep          // each rule of the run, in order
	Dismissed map[string]db.Dismissal // by db.DismissKey
}

// ViolationHash identifies a violation of a rule for dismissals and
// comments: where it is and its quote, so that one dismissal covers one
// result row only (db.ViolationHash; ResultOf for one without a quote).
func ViolationHash(target, quote string) string { return db.ViolationHash(target, quote) }

// ResultOf is v as a check run stores it, with the key of its row: what a
// dismissal is looked up by (db.Covering).
func ResultOf(v rules.Violation) db.CheckResult {
	key := ViolationHash(v.Target, v.Quote)
	if v.Quote == "" && !v.One {
		key = db.SaidHash(v.Target, v.Message)
	}
	return db.CheckResult{Rule: v.Rule, Level: v.Level, Message: v.Message, Target: v.Target, Quote: v.Quote, QuoteHash: key, Matches: v.Matches()}
}

// storedViolation is the result r as its rule reported it: ResultOf gives it
// the key it has.
func storedViolation(r db.CheckResult) rules.Violation {
	return rules.Violation{Rule: r.Rule, Level: r.Level, Message: r.Message, Target: r.Target, Quote: r.Quote, Count: rules.CountOf(r.Matches),
		One: r.Quote == "" && r.QuoteHash == ViolationHash(r.Target, "")}
}

func checkKey(eng, fid string) string { return eng + "/" + fid }

// notice reports a violation about the rules themselves (a broken rule
// file, a rule that could not run, AI not configured): stored with the run
// but never posted as a comment.
func notice(v rules.Violation) bool { return v.Target == "rules" || v.Target == "ai" }

// SignsOff reports whether an action hands a finding on towards a director
// (Sign off, Approve) or completes it (Complete, the simple workflow's
// approval): it needs the finding clean, warnings dismissed too.
func SignsOff(act workflow.Action) bool {
	return act == workflow.Clear || act == workflow.Approve || act == workflow.Complete
}
