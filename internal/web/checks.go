package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// checkRow is one violation in the checks panel.
type checkRow struct {
	N                                  int // row number (ids of its reason form)
	Rule, Level, Message, Quote, Where string
	Target                             string // identifies it with Rule and Quote, or without a quote Message
	CanDismiss                         bool
	By, At, Reason                     string // dismissed rows: who, when and why
	// Covers is how many matches a dismissed row's dismissal covers; "—" for
	// one made before counts were kept and for the row that counts the rest
	Covers string
}

// stepRow is one rule of the latest run: its kind, how it went and how long
// it took (script and AI rules).
type stepRow struct {
	Rule, Kind, State, Label, Time string
	CanRetry, Fast                 bool // Fast: a pattern or built-in rule
}

type checksView struct {
	Enabled                                 bool
	URL, DismissURL, UndismissURL, RetryURL string
	// State of the latest run: "" (none), queued (waiting for a slot,
	// checks.max_running), running, done, failed, invalid (a script printed
	// no JSON) or stale (the finding changed since).
	State, StateLabel, Error string
	Refused                  string // why the Dismiss or Restore just pressed was refused
	Running, Queued          bool   // Queued: Running too
	ReadOnly                 bool   // archived engagement: Check is off, no Dismiss
	Done, Total              int    // rules done of the run's rules
	Progress                 string
	Steps, AIFailed          []stepRow // AI rules that failed are grouped
	AIHead                   string    // the AI provider and its time limit
	ConfigErrors             int       // rule files with problems
	Rows, Dismissed          []checkRow
	NoAct                    bool // the viewer may dismiss nothing on the finding: no Action column
	Errors, Warnings         int  // rows not dismissed
	// Gate: the fast rules' errors that are not dismissed; they block
	// submit and approve like the store's gate.
	Gate []string
	OOB  bool // sent along with the workflow bar (out of band)
	Open bool // the strip starts open: a check is running, or the author's draft has errors
	// Withdrawn: no strip, only its hidden place, which keeps listening so
	// a restore brings the strip back (and a withdraw takes it away) live
	Withdrawn bool
	// Fix with AI: the button's slot is drawn for a viewer who may
	// edit (FixShow); it is enabled with a provider, something to fix and
	// nothing running; Fixing while a fix runs
	FixURL         string
	FixShow        bool
	CanFix, Fixing bool
	Fixable        int // open results the AI can work on
	// Cancel stops the check or the fix under way; its slot is always drawn,
	// and holds the button while one runs that the viewer may stop
	CancelURL string
	CanCancel bool
}

// Cols is how many columns the open checks have.
func (v checksView) Cols() int {
	if v.NoAct {
		return 4
	}
	return 5
}

// kindTag is a rule kind's short tag on a step row.
var kindTag = map[string]string{"pattern": "Regex", "builtin": "Built-in", "script": "Script", "ai": "AI"}

// secs shows a duration like "0.8 s" or "12 s".
func secs(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < 10*time.Second {
		return fmt.Sprintf("%.1f s", d.Seconds())
	}
	return fmt.Sprintf("%d s", int(d.Round(time.Second).Seconds()))
}

func parseStep(at string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, at)
	return t, err == nil && at != ""
}

// stepView describes a stored step for the panel.
func stepView(x db.CheckStep, level string, canRetry bool, now time.Time) stepRow {
	row := stepRow{Rule: x.Rule, Kind: kindTag[x.Kind], State: x.State, Fast: x.Kind == "pattern" || x.Kind == "builtin"}
	if row.Kind == "" {
		row.Kind = x.Kind
	}
	switch x.State {
	case db.StepQueued:
		row.Label = "Queued"
	case db.StepRunning:
		row.Label = "Running"
	case db.StepPass:
		row.Label = "Pass"
	case db.StepHits:
		if level == "" {
			level = "hit"
		}
		row.Label = plural(x.Hits, level)
	case db.StepFailed:
		row.Label, row.CanRetry = x.Message, canRetry
		if row.Label == "" {
			row.Label = "rule failed"
		}
	}
	if x.Kind == "script" || x.Kind == "ai" {
		st, ok := parseStep(x.Started)
		switch end, done := parseStep(x.Finished); {
		case ok && done:
			row.Time = secs(end.Sub(st))
		case ok && x.State == db.StepRunning:
			row.Time = secs(now.Sub(st))
		}
	}
	return row
}

var checkStateLabel = map[string]string{"queued": "Queued", "running": "Running", "done": "Done", "failed": "Failed",
	"invalid": "Invalid output", "stale": "Stale"}

func (s *Server) routesChecks(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/f/{fid}/checks", s.checksGet)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/checks", s.checksRun)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/checks/retry", s.checksRetry)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/checks/fix", s.checksFix)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/checks/cancel", s.checksCancel)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/checks/dismiss", s.checksDismiss(true))
	mux.HandleFunc("POST /e/{eng}/f/{fid}/checks/undismiss", s.checksDismiss(false))
}

// where names the part of the finding a violation is about.
func where(target string) string {
	if name, ok := strings.CutPrefix(target, "section:"); ok {
		return name
	}
	if name, ok := strings.CutPrefix(target, "details:"); ok {
		return name
	}
	// the row that counts a rule's results not shown is about no one part
	if _, ok := rules.More(rules.Violation{Target: target}); ok {
		return ""
	}
	switch target {
	case "title":
		return "Title"
	case "cvss":
		return "CVSS"
	case "rules": // a rule or a rules file that could not be used
		return "Rules"
	case "ai": // the AI gave no answer
		return "AI"
	}
	return target
}

// checksFor builds the Checks strip: what the store's open checks read (the
// fast rules now and the results stored for this content, Store.CheckItems)
// and the workflow gate's problems, split into open and dismissed rows, with
// what the viewer may dismiss; the latest run's state and steps.
func (s *Server) checksFor(r *http.Request, ref store.FindingRef) checksView {
	base := findingURL(ref.EngID, ref.Dir) + "/checks"
	v := checksView{URL: base, DismissURL: base + "/dismiss", UndismissURL: base + "/undismiss", RetryURL: base + "/retry", ReadOnly: s.Store.Archived(ref.EngID)}
	if s.Rules == nil {
		return v
	}
	v.Enabled = true
	if v.Withdrawn = ref.F.Meta.Status == workflow.Withdrawn; v.Withdrawn {
		return v
	}
	set := s.Rules.Rules()
	for _, pr := range set.Problems {
		if pr.Level == "error" {
			v.ConfigErrors++
		}
	}
	u := s.in(r, ref.EngID)
	// asked once and not per row
	mayErr, mayWarn := s.Store.CanDismiss(u, ref.EngID, ref.F.Meta, "error"), s.Store.CanDismiss(u, ref.EngID, ref.F.Meta, "warning")
	canDismiss := func(level string) bool { return level == "error" && mayErr || level != "error" && mayWarn }
	v.NoAct = !mayErr && !mayWarn // not by ReadOnly: an archived finding keeps its places
	items := s.Rules.Lint(r.Context(), ref.F, rules.Fast)
	st, err := s.Store.CheckStatusOf(ref)
	if err != nil && !errors.Is(err, store.ErrNoDB) {
		v.State, v.Error = "failed", err.Error()
	}
	ds := st.Dismissed
	dismissed := func(it rules.Violation) (db.Dismissal, bool) {
		// the row as it is now: one with more matches, or an error dismissed
		// as a warning, is open
		return db.Covering(ds, store.ResultOf(it))
	}
	gated := map[string]bool{} // one line per result row, as the panel lists them
	for _, it := range items {
		k := it.Rule + "\x00" + store.ResultOf(it).QuoteHash
		if _, ok := dismissed(it); !ok && it.Level == "error" && !gated[k] {
			gated[k] = true
			v.Gate = append(v.Gate, it.Message)
		}
	}
	if st.HasRun {
		v.Error = st.Run.Error
		switch {
		case st.Queued:
			v.State, v.Running, v.Queued = "queued", true, true
		case st.Running:
			v.State, v.Running = "running", true
		case st.Stale:
			v.State = "stale"
		case st.Run.State == db.RunFailed && st.Run.Error == rules.InvalidOutput:
			v.State = "invalid"
		default:
			v.State = st.Run.State
		}
	}
	// the rows are what the store's open checks read, so the strip, the
	// bar and the gate count alike: the fast rules now and the results stored
	// for this content (a run in progress, out of date or cut off adds
	// nothing of its own)
	if s.Store.Linter != nil {
		listed, err := s.Store.CheckItems(ref)
		switch {
		case err == nil:
			items = listed
		case !errors.Is(err, store.ErrNoDB):
			v.State, v.Error = "failed", err.Error()
		}
	}
	v.StateLabel = checkStateLabel[v.State]
	v.Fixing = s.Store.FixRunning(ref.EngID, ref.F.Meta.ID)
	if st.HasRun {
		v.Done, v.Total = st.Run.Done, st.Run.Total
		now := time.Now()
		if len(st.Steps) > 0 {
			v.Done, v.Total = 0, len(st.Steps)
		}
		for _, x := range st.Steps {
			if x.State != db.StepQueued && x.State != db.StepRunning {
				v.Done++
			}
			level := ""
			if rl, ok := s.Rules.Rule(x.Rule); ok {
				level = rl.Level
			}
			row := stepView(x, level, !v.ReadOnly && !st.Running && !st.Stale && !v.Fixing, now)
			if x.Kind == "ai" && x.State == db.StepFailed {
				v.AIFailed = append(v.AIFailed, row)
				continue
			}
			v.Steps = append(v.Steps, row)
		}
		v.Progress = fmt.Sprintf("%d of %d · %s", v.Done, v.Total, clock(st.Run.Started))
		if len(v.AIFailed) > 0 {
			v.AIHead = s.aiHead()
		}
	}
	stepped := map[string]bool{}
	for _, x := range st.Steps {
		stepped[x.Rule] = true
	}
	seen := map[string]bool{} // rule, level and key (store.ResultOf): one row each
	for n, it := range items {
		notice := it.Target == "rules" || it.Target == "ai"
		if notice && it.Level != "error" && stepped[it.Rule] {
			// its rule's step says it (AI checks failed). The error of a rule
			// file holds the finding, also under the ID of a rule that has a step
			continue
		}
		k := it.Rule + "\x00" + it.Level + "\x00" + store.ResultOf(it).QuoteHash
		if seen[k] {
			continue
		}
		seen[k] = true
		row := checkRow{N: n, Rule: it.Rule, Level: it.Level, Message: it.Message, Quote: it.Quote, Where: where(it.Target), Target: it.Target}
		if d, ok := dismissed(it); ok && !notice {
			row.By, row.At, row.Reason, row.Covers = d.By, stamp(d.At), d.Reason, "—"
			if _, rest := rules.More(it); d.Covers > 0 && !rest {
				row.Covers = strconv.Itoa(d.Covers)
			}
			row.CanDismiss = !v.ReadOnly && canDismiss(d.Level)
			v.Dismissed = append(v.Dismissed, row)
			continue
		}
		row.CanDismiss = !v.ReadOnly && !notice && canDismiss(it.Level)
		switch {
		case notice && it.Level != "error": // listed, not counted: the gate does not count it
		case it.Level == "error": // a broken rule file's too: Submit refuses it
			v.Errors++
		default:
			v.Warnings++
		}
		v.Rows = append(v.Rows, row)
	}
	gate := s.gateRows(ref.F.Meta, set, v.Rows) // first, and counted
	v.Errors += len(gate)
	v.Rows = append(gate, v.Rows...)
	m := ref.F.Meta
	v.FixURL = base + "/fix"
	// an approved or withdrawn finding is not fixed, not even by a director
	if v.FixShow = workflow.CanEdit(u, m) && store.FixOpen(m.Status); v.FixShow {
		v.Fixable = store.FixCount(st)
		// an engagement that takes no AI, or is archived, keeps the button in
		// its slot, disabled
		v.CanFix = !v.ReadOnly && s.Store.AICanFix() && rules.AIOff(ref.F) == "" && v.Fixable > 0 && !v.Running && !v.Fixing
	}
	// a check is stopped by anyone who sees the finding (they can start one),
	// a fix by those who may edit it; in an archived engagement too, since a
	// cancel only stops work
	v.CancelURL = base + "/cancel"
	v.CanCancel = (v.Running && !v.Fixing) || (v.Fixing && workflow.CanEdit(u, m))
	v.Open = v.Running || v.Fixing || (m.Status == "draft" && m.IsAuthor(u.Username) && v.Errors > 0)
	return v
}

// gateRule names the strip's rows that are the workflow gate's problems
// (their title; they have no Dismiss).
const gateRule = "workflow"

// gateRows are what the workflow gate asks for, as rows of the strip, for a
// draft or a finding in verification. An unexplained CVSS value is left
// to a cvss-explained rule only while that rule's open error names the same
// metric (a warning or a dismissed row does not stand for the gate's error).
func (s *Server) gateRows(m finding.Meta, set *rules.Set, rows []checkRow) []checkRow {
	if m.Status != "draft" && m.Status != "verification" {
		return nil
	}
	cvssRule := map[string]bool{}
	for _, r := range set.Rules {
		if r.On() && r.Check == "cvss-explained" {
			cvssRule[r.ID] = true
		}
	}
	said := map[string]bool{} // metric keys ("AC") an open cvss-explained error names
	for _, r := range rows {
		if key, _, ok := strings.Cut(r.Quote, ":"); ok && cvssRule[r.Rule] && r.Level == "error" {
			said[key] = true
		}
	}
	vec, _ := cvss.Parse(m.CVSS) // the gate asks no reason without a vector
	metrics := vec.Metrics()
	var out []checkRow
	for _, p := range workflow.Gate(m, s.conf()) {
		if name, ok := strings.CutPrefix(p, "explain the non-standard CVSS value for "); ok {
			if i := slices.IndexFunc(metrics, func(mt cvss.Metric) bool { return mt.Name == name }); i >= 0 && said[metrics[i].Key] {
				continue
			}
		}
		out = append(out, checkRow{Level: "error", Rule: gateRule, Message: p, Where: "Workflow"})
	}
	return out
}

// stamp and clock are a stored RFC 3339 time for a place that holds no
// element (the strip's title attributes): UTC, and marked so, since the
// page's script writes the viewer's zone into time elements only.

// stamp is date and minute, "2026-03-01 22:40 UTC".
func stamp(at string) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return at
	}
	return t.UTC().Format("2006-01-02 15:04") + " UTC"
}

// clock is the minute, "22:40 UTC".
func clock(at string) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return ""
	}
	return t.UTC().Format("15:04") + " UTC"
}

// aiHead names the AI provider in use and its time limit ("anthropic · 60 s").
func (s *Server) aiHead() string {
	rn, ok := s.Rules.Runner.(*rules.Runner)
	if !ok {
		return ""
	}
	c, _, _ := rn.Effective()
	p := c.Provider
	if p == "" {
		p = "no provider"
	}
	return p + " · " + secs(rn.AITimeout)
}

// checksGet answers the checks panel alone (live refreshes).
func (s *Server) checksGet(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.partRef(w, r)
	if !ok {
		return
	}
	s.exec(w, "finding.html", "checks_panel", s.checksFor(r, ref))
}

// checksRun starts a run of every rule kind (scripts and AI included) in
// the background and answers the panel, running.
func (s *Server) checksRun(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.findingRef(w, r)
	if !ok {
		return
	}
	if s.Rules == nil {
		http.NotFound(w, r)
		return
	}
	if _, err := s.Store.StartCheck(ref.EngID, ref.Dir, auth.UserFrom(r.Context())); err != nil {
		if !checksRefused(w, r, err) {
			s.fail(w, err)
		}
		return
	}
	s.checksStarted(w, r, ref)
}

// checksStarted answers a started run: the workflow bar (its Check button
// shows the progress) with the checks panel out of band.
func (s *Server) checksStarted(w http.ResponseWriter, r *http.Request, ref store.FindingRef) {
	wf, checks := s.wfGated(r, ref)
	// both fetch themselves again once in the page (load): check events
	// sent before this answer was swapped in are not lost
	checks.OOB, wf.Refetch = true, true
	s.exec(w, "finding.html", "check_started", struct {
		WF     wfView
		Checks checksView
	}{wf, checks})
}

// checksCancel stops the check or the Fix with AI that runs on the finding
// and answers the bar and the strip, as a start does. It names no run: it is
// the finding's own. With nothing running it is 400 with the store's words
// (422 for htmx, a toast).
func (s *Server) checksCancel(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.findingRef(w, r)
	if !ok {
		return
	}
	if s.Rules == nil {
		http.NotFound(w, r)
		return
	}
	err := s.Store.CancelRun(ref.EngID, ref.Dir, auth.UserFrom(r.Context()))
	if checksRefused(w, r, err) {
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.checksStarted(w, r, ref)
}

// checksRetry runs one rule of the latest run again.
func (s *Server) checksRetry(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.findingRef(w, r)
	if !ok {
		return
	}
	if s.Rules == nil {
		http.NotFound(w, r)
		return
	}
	_, err := s.Store.RetryCheck(ref.EngID, ref.Dir, r.FormValue("rule"), auth.UserFrom(r.Context()))
	if checksRefused(w, r, err) {
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.checksStarted(w, r, ref)
}

// checksDismiss dismisses (on) or restores the violation the row names and
// answers the panel. One the store has no such result for (the text was
// corrected meanwhile) is 400 with the panel as it is now and the store's words
// in it: htmx puts the answer in the panel's place. Without a reason it is 400,
// for htmx 422: a toast, and the open form stays.
func (s *Server) checksDismiss(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ref, ok := s.findingRef(w, r)
		if !ok {
			return
		}
		u := auth.UserFrom(r.Context())
		it := store.Named{Rule: r.FormValue("rule"), Target: r.FormValue("target"), Quote: r.FormValue("quote"), Message: r.FormValue("message")}
		var err error
		if on {
			reason := strings.TrimSpace(r.FormValue("reason"))
			if reason == "" {
				checksRefused(w, r, fmt.Errorf("%w: Reason is required", store.ErrInvalidValue))
				return
			}
			err = s.Store.DismissNamed(ref.EngID, ref.Dir, it, reason, u)
		} else {
			err = s.Store.RestoreNamed(ref.EngID, ref.Dir, it, u)
		}
		if errors.Is(err, store.ErrInvalidValue) {
			v := s.checksFor(r, ref)
			v.Refused, v.Open = store.Refusal(err), true
			s.execStatus(w, http.StatusBadRequest, "finding.html", "checks_panel", v)
			return
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		s.exec(w, "finding.html", "checks_panel", s.checksFor(r, ref))
	}
}
