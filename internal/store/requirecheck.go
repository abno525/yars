package store

import (
	"errors"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/workflow"
)

// RequireCheckKey is the server setting (Admin) that makes Sign off and
// Approve wait for a finished check run on the finding's current content.
// Unset means on; off is stored as "off".
const RequireCheckKey = "require_check"

// Why Sign off and Approve wait while Require Check is on.
const (
	GateNoRun   = "run check first: no check run yet"
	GateStale   = "run check first: the content changed since the last check"
	GateRunning = "run check first: a check is still running"
	GateFailed  = "run check first: the last check failed"
	// the rules changed after the run
	GateRules = "run check first: the rules changed since the last check"
	// a run left running by an earlier server: a restart cut it off
	GateInterrupted = "run check first: the last check was interrupted"
)

// GateLabel is how the finding page shows any of them on the disabled
// buttons.
const GateLabel = "Run Check first"

// RequireCheck reports whether the setting is on (the default; a database
// error counts as on).
func (s *Store) RequireCheck() bool {
	if s.db == nil {
		return false
	}
	v, err := s.db.Setting(RequireCheckKey)
	return err != nil || v != "off"
}

// SetRequireCheck turns the setting on or off as actor (admins only), audited
// when it changes.
func (s *Store) SetRequireCheck(on bool, actor config.User) error {
	if s.db == nil {
		return ErrNoDB
	}
	if !actor.IsAdmin {
		return &workflow.Denied{Reason: "only an admin can change Require Check"}
	}
	was, err := s.db.Setting(RequireCheckKey)
	if err != nil || on == (was != "off") {
		return err
	}
	v := "off"
	if on {
		v = "on"
	}
	return s.setSettings(actor, "setting.require_check", v, [2]string{RequireCheckKey, v})
}

// gating reports whether the check gate applies at all: the setting is on,
// there is a rules engine (without one nobody could ever press Check) and
// it has a rule turned on. With none, Check would run nothing, so Sign off
// and Approve need not wait for it (the user's call, 2026-11-23: a new data
// folder has no rules).
func (s *Store) gating() bool {
	return s.Linter != nil && s.db != nil && s.RequireCheck() && s.rulesOn()
}

// rulesOn reports whether the linter has a rule turned on; a linter that
// cannot list its rules counts as having one. A rules file that does not
// load is no rule: its error, on every finding, blocks Submit instead.
func (s *Store) rulesOn() bool {
	l, ok := s.Linter.(interface{ Rules() *rules.Set })
	if !ok {
		return true
	}
	return slices.ContainsFunc(l.Rules().Rules, rules.Rule.On)
}

// checkGate is why Sign off and Approve must wait for a check run on the
// finding fid of engID with content hash, its ApprovalHash ("" = they need
// not): the latest run must have finished, not failed, on this content. An
// AI rule that could not run in it does not make them wait: its step failed,
// the run did not (aiStayedOpen).
func (s *Store) checkGate(engID, fid, hash string) (string, error) {
	if !s.gating() {
		return "", nil
	}
	run, ok, running, err := s.latestSettled(engID, fid)
	if err != nil || !ok {
		return GateNoRun, err
	}
	return gateOf(run.State, run.ContentHash, hash, running, run.Rules, s.RulesVersion()), nil
}

// latestTries is how often a reader takes the finding's latest run anew
// because the one it read was cancelled meanwhile (each needs one more
// cancel in the same instant).
const latestTries = 4

// latestSettled is the finding's latest run as it is now (ok: it has one)
// and whether it is in progress in this server. A run read as running that
// is not in progress is read again: it finished meanwhile (judged as it
// ended) or an earlier server left it. Cancelled meanwhile, it is gone, and
// the run before it is the latest again: that one is read. It reads
// checks.runs only and never takes checks.start (the gate runs inside Sign
// off's transaction).
func (s *Store) latestSettled(engID, fid string) (run db.CheckRun, ok, running bool, err error) {
	for range latestTries {
		run, ok, err = s.db.LatestRun(engID, fid)
		if err != nil || !ok {
			return db.CheckRun{}, false, false, err
		}
		if s.beforeGateMap != nil {
			s.beforeGateMap()
		}
		if run.State != db.RunRunning {
			return run, true, false, nil
		}
		if s.inProgress(checkKey(engID, fid), run.ID) {
			return run, true, true, nil
		}
		again, err := s.db.Run(run.ID)
		// cancelled: gone, or its number went to a run started since
		if errors.Is(err, db.ErrNotFound) || (err == nil && (again.Eng != engID || again.Fid != fid)) {
			continue
		}
		return again, err == nil, false, err
	}
	return db.CheckRun{}, false, false, ErrBusy // its runs keep being cancelled
}

// RulesVersion is the version of the rules in use ("" when the linter has
// none to tell).
func (s *Store) RulesVersion() string {
	if l, ok := s.Linter.(interface{ Version() string }); ok {
		return l.Version()
	}
	return ""
}

// signedRules is a linter that tells the rules folder's signature with its
// version (rules.Engine): a change undone moves the signature too.
type signedRules interface {
	Loaded() (version, stamp string)
	Holds(stamp string) bool
}

// rulesNow is the rules' version and the folder's signature, taken
// together; a linter without a signature gives its version for both.
func (s *Store) rulesNow() (ver, stamp string) {
	if l, ok := s.Linter.(signedRules); ok {
		return l.Loaded()
	}
	v := s.RulesVersion()
	return v, v
}

// rulesHold reports whether the rules are still as rulesNow's stamp says.
func (s *Store) rulesHold(stamp string) bool {
	if l, ok := s.Linter.(signedRules); ok {
		return l.Holds(stamp)
	}
	return s.RulesVersion() == stamp
}

// RulesChanged reports whether a run with the rules at version runRules is
// out of date against the rules at nowRules (both known and different).
func RulesChanged(runRules, nowRules string) bool {
	return runRules != "" && nowRules != "" && runRules != nowRules
}

// aiSetUp reports whether an AI provider is set up. Without one AI rules can
// never run: that is a state of the server, not a failure worth a line.
func (s *Store) aiSetUp() bool {
	l, ok := s.Linter.(interface{ AIConfigured() bool })
	return ok && l.AIConfigured()
}

// aiStayedOpen reports whether the gate is open for the finding's content
// (hash) although an AI rule could not run: the latest check run finished
// on this content with a failed AI step, while a provider is set up. AI
// rules fail open: such a run holds neither Sign off nor Approve, and the
// transition that goes through writes the fact to the log
// (Store.transition). It is not read where the gate is only looked at.
func (s *Store) aiStayedOpen(engID, fid, hash string) (bool, error) {
	if s.db == nil || !s.aiSetUp() {
		return false, nil
	}
	run, ok, err := s.db.LatestRun(engID, fid)
	if err != nil || !ok || run.State == db.RunRunning || !db.SameContent(run.ContentHash, hash) {
		return false, err
	}
	failed, err := s.db.FailedAIRuns([]int64{run.ID})
	return failed[run.ID], err
}

// gateOf decides from the latest run's state and content (running: in
// progress in this server; a run left running by an earlier server was
// cut off, so it failed; runRules and nowRules: the rules' versions then and
// now). A script rule that could not run fails the run, and the run blocks;
// an AI rule that could not run fails its step only.
func gateOf(state, runHash, hash string, running bool, runRules, nowRules string) string {
	switch {
	case state == db.RunRunning && running:
		return GateRunning
	case state == db.RunRunning:
		return GateInterrupted
	case !db.SameContent(runHash, hash):
		return GateStale
	case RulesChanged(runRules, nowRules):
		return GateRules
	case state != db.RunDone:
		return GateFailed
	}
	return ""
}

// CheckGate is checkGate for the finding as ref has it.
func (s *Store) CheckGate(ref FindingRef) (string, error) {
	if !s.gating() {
		return "", nil
	}
	return s.checkGate(ref.EngID, ref.F.Meta.ID, ref.Full)
}

// GateKey names a finding for CheckGates: its engagement, id and content
// (the ApprovalHash of finding.md, FindingRef.Full).
type GateKey struct{ Eng, Fid, Hash string }

// CheckGates is checkGate for many findings at once (Ready to approve), by
// "eng/fid"; findings that need not wait are left out.
func (s *Store) CheckGates(keys []GateKey) (map[string]string, error) {
	out := map[string]string{}
	if !s.gating() || len(keys) == 0 {
		return out, nil
	}
	ks := make([][2]string, len(keys))
	for i, k := range keys {
		ks[i] = [2]string{k.Eng, k.Fid}
	}
	runs, err := s.db.LatestRuns(ks)
	if err != nil {
		return nil, err
	}
	if s.beforeGateMap != nil {
		s.beforeGateMap()
	}
	// each run's state as it is now (a run may finish meanwhile)
	type judged struct {
		state, runHash, rules string
		running               bool
	}
	now := map[string]judged{}
	for _, k := range keys {
		name := k.Eng + "/" + k.Fid
		r, ok := runs[name]
		if !ok {
			continue
		}
		j := judged{state: r.State, runHash: r.ContentHash, rules: r.Rules}
		j.running = j.state == db.RunRunning && s.inProgress(checkKey(k.Eng, k.Fid), r.ID)
		if j.state == db.RunRunning && !j.running {
			run, err := s.db.Run(r.ID) // finished meanwhile, or left by an earlier server
			if errors.Is(err, db.ErrNotFound) || (err == nil && (run.Eng != k.Eng || run.Fid != k.Fid)) {
				// cancelled meanwhile (gone, or its number went to a run
				// started since): the run before it is the latest again
				var has bool
				if run, has, j.running, err = s.latestSettled(k.Eng, k.Fid); err == nil && !has {
					delete(runs, name) // it was the only one: never checked
					continue
				}
			}
			if err != nil {
				return nil, err
			}
			j.state, j.runHash, j.rules = run.State, run.ContentHash, run.Rules // its end may mark the rules changed
		}
		now[name] = j
	}
	nowRules := s.RulesVersion()
	for _, k := range keys {
		name := k.Eng + "/" + k.Fid
		if _, ok := runs[name]; !ok {
			out[name] = GateNoRun
			continue
		}
		j := now[name]
		if g := gateOf(j.state, j.runHash, k.Hash, j.running, j.rules, nowRules); g != "" {
			out[name] = g
		}
	}
	return out, nil
}

// IsGate reports whether a refusal is the check gate's.
func IsGate(reason string) bool { return strings.Contains(reason, "run check first: ") }
