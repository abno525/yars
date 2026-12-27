package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

type wfAction struct {
	Name                  string // the action (submit, return, clear, …)
	Label, URL, Title     string
	NeedsReason, Disabled bool
	Gated                 bool // submit/approve/complete: blocked by gate and rule errors
}

type wfReviewer struct {
	Name    string
	Cleared bool
}

type wfCandidate struct {
	Name    string
	Checked bool
}

// wfNames is a form of the picker: a list of names to tick. Base is the hash of
// the list its boxes were ticked from: a save from an older one is refused.
type wfNames struct {
	Head, Field, URL, Base string
	Boxes                  []wfCandidate
}

// wfPeople are who wrote and who found the finding, and who can write it from
// now on: HandTo, instead of the author From.
type wfPeople struct {
	Lists         []wfNames
	HandURL, From string
	HandTo        []string
}

type wfView struct {
	Status  string
	Shown   string   // the current step: Status, or signed off (workflow.Shown)
	Steps   []string // the flow's ShownSteps
	Simple  bool     // the simple workflow: its slots (wfSimpleLayout), no reviewers
	Author  string   // the one chip of the simple bar, in the reviewers' place
	Actions []wfAction
	Gate    []string
	// open check errors and warnings keeping Sign off or Approve disabled
	OpenErrors, OpenWarnings int
	// Problems: the Checks strip's Errors count, shown as "N errors to fix"
	// to a viewer who may submit or approve, and as "N errors open" to one
	// who signs off (one count)
	Problems int
	// Require Check: Sign off and Approve wait for a check run on this content
	NeedsCheck   bool
	Reviewers    []wfReviewer
	Candidates   []wfCandidate
	CanAssign    bool
	HasGated     bool
	ReviewersURL string
	// ReviewersBase is the list the picker's boxes were ticked from
	// (store.ReviewersHash): a save from an older list is refused.
	ReviewersBase string
	// the co-authors' and the finders' boxes and Hand over, beside the
	// reviewers' (in the simple bar alone, beside the author), for who may
	// change them (workflow.CanSetCoAuthors); nil for the others
	People      *wfPeople
	URL         string // the bar alone (live refresh)
	Seen        string // the full digest of the version shown (store.ApprovalHash): Sign off, Approve and Complete are for it
	SeenFiles   string // and the attachments shown (store.AttachmentsHash)
	Returned    *finding.Returned
	Withdrawn   *wfWithdrawn    // who withdrew the finding, as what and why
	IsWithdrawn bool            // no step is current or done
	ReadOnly    bool            // the engagement is archived: every button is off
	AssignOff   bool            // … and so is the one that changes its people, for who had it
	withdraw    *withdrawFields // of the Withdraw panel; nil when the viewer may not

	// The bar as drawn: the first chips, how many more, the fixed button
	// slots of the status, the reason forms they open and the state text.
	Chips      []wfReviewer
	More       int
	Slots      []wfSlot
	Panels     []wfSlot
	State      string
	StateError bool
	Check      wfCheck // the Check button and its state slot

	// Refetch: the bar answers a started check; it fetches itself again once
	// swapped in, since check events may have come before it was
	Refetch bool
}

// wfCheck is the Check button of the bar (152 px) and the slot before it:
// stale checks, a rule that failed, AI checks that failed, rule file errors.
type wfCheck struct {
	On, Show        bool // checks configured; the button works (not archived)
	URL             string
	Running, Queued bool // Queued: the run waits for a slot (Running too)
	Busy            bool // a fix runs: Check waits (disabled)
	Done, Total     int
	Class           string // secondary, or primary when stale
	Flag, FlagClass string // slot text and its look ("" = empty slot)
	FlagN           int    // a count after the text (0 = none)
	FlagTag         bool   // the slot holds a tag (stale) rather than a chip
}

// checkOf is the bar's Check button for the checks panel v.
func checkOf(v checksView) wfCheck {
	c := wfCheck{On: v.Enabled, Show: v.Enabled && !v.ReadOnly, URL: v.URL, Running: v.Running, Queued: v.Queued, Busy: v.Fixing, Done: v.Done, Total: v.Total, Class: "secondary"}
	failed := 0
	for _, x := range v.Steps {
		if x.State == "failed" {
			failed++
		}
	}
	switch {
	case v.Running:
	case v.State == "stale":
		c.Flag, c.FlagTag = "Checks stale", true
		if c.Show {
			c.Class = "primary"
		}
	case v.ConfigErrors > 0:
		c.Flag, c.FlagClass = plural(v.ConfigErrors, "config error"), "bad text"
	case failed > 0:
		c.Flag, c.FlagClass, c.FlagN = "Rule failed", "bad", failed
	case len(v.AIFailed) > 0:
		c.Flag, c.FlagClass, c.FlagN = "AI checks failed", "warn", len(v.AIFailed)
	}
	return c
}

// wfSlot is one fixed place in the button row. Present is false when the
// viewer may not take the action: an empty slot of the same width is drawn.
type wfSlot struct {
	wfAction
	Slot, Width, Class string
	Present            bool
	DescribedBy        string          // the id of the state text saying why it is disabled
	PanelID, PanelHead string          // a reason form under the bar (Return, Withdraw, the reverts)
	Key                string          // aria-keyshortcuts of the button ("" = none)
	Open               bool            // the reason panel is shown: its action was just denied
	Reason             string          // the reason typed before the denial
	Fields             *withdrawFields // the Withdraw panel's Type and Duplicate of
}

// wfDenial is a denied action, kept for the finding page the POST
// redirects to: the error, the typed reason and, of Withdraw, the type and
// the other finding come back with it.
type wfDenial struct {
	Path, Act, Reason, Error string
	Type, Dup                string
}

// reopen shows the denied action's reason panel again, as it was sent.
func (v *wfView) reopen(d *wfDenial) {
	for _, list := range [][]wfSlot{v.Slots, v.Panels} {
		for i := range list {
			if list[i].Slot == d.Act && list[i].PanelID != "" {
				list[i].Open, list[i].Reason = true, d.Reason
				if f := list[i].Fields; f != nil {
					f.pick(d.Type, d.Dup)
				}
			}
		}
	}
}

// wfKeys maps an action to its key. A key is on the rendered button
// only, so it follows the viewer's rights; a disabled button's does nothing.
var wfKeys = map[workflow.Action]string{
	workflow.Submit: "Shift+S", workflow.Clear: "Shift+O", workflow.Approve: "Shift+A", workflow.Report: "Shift+P",
	workflow.Return: "Shift+R", workflow.Withdraw: "Shift+W", workflow.Reopen: "Shift+U", workflow.Unreport: "Shift+U",
	workflow.Revise: "Shift+U", workflow.TakeBack: "Shift+T",
	// Approve's key: Shift+A completes a finding in either workflow
	workflow.Complete: "Shift+A",
}

type wfSlotSpec struct {
	act   workflow.Action
	width string
}

// wfLayout fixes the button slots of each status, left to right. Withdraw
// is always last, so it sits at the bar's right edge in every status. Take
// back stands right before it: the author, who has no review button, sees
// the two side by side, and a reviewer's bar ends before both. All have the
// width of the title row's buttons over them.
var wfLayout = map[string][]wfSlotSpec{
	"draft": {{workflow.Submit, "w120"}, {workflow.Withdraw, "w120"}},
	"verification": {{workflow.Return, "w120"}, {workflow.Clear, "w120"}, {workflow.Approve, "w120"},
		{workflow.TakeBack, "w120"}, {workflow.Withdraw, "w120"}},
	"complete":         {{workflow.Reopen, "w120"}, {workflow.Report, "w120"}, {workflow.Withdraw, "w120"}},
	"reported":         {{workflow.Unreport, "w120"}, {workflow.Withdraw, "w120"}},
	workflow.Withdrawn: {{workflow.Revise, "w120"}},
}

// wfSimpleLayout is wfLayout for the simple workflow: Complete takes
// Submit's slot; the other statuses keep theirs.
var wfSimpleLayout = map[string][]wfSlotSpec{
	"draft":            {{workflow.Complete, "w120"}, {workflow.Withdraw, "w120"}},
	"complete":         {{workflow.Reopen, "w120"}, {workflow.Report, "w120"}, {workflow.Withdraw, "w120"}},
	"reported":         {{workflow.Unreport, "w120"}, {workflow.Withdraw, "w120"}},
	workflow.Withdrawn: {{workflow.Revise, "w120"}},
}

// barLabel is the short button label; the full label is its title.
func barLabel(a workflow.Action) string {
	switch a {
	case workflow.Submit:
		return "Submit"
	case workflow.Return:
		return "Return"
	}
	return workflow.Label(a)
}

const wfChips = 3 // reviewer chips shown before "+N"

// arrange lays the actions out in the status's fixed slots and sets the
// state text. Run it after gating.
func (v *wfView) arrange(u config.User, m finding.Meta) {
	if len(v.Reviewers) > wfChips {
		v.Chips, v.More = v.Reviewers[:wfChips], len(v.Reviewers)-wfChips
	} else {
		v.Chips = v.Reviewers
	}
	have := map[string]wfAction{}
	for _, a := range v.Actions {
		have[a.Name] = a
	}
	director := workflow.AtLeast(u, "director")
	signed := slices.Contains(m.ClearedBy, u.Username)
	var needsSignOff bool
	base := strings.TrimSuffix(v.URL, "/workflow") + "/action/"
	f, layout := workflow.Flow{Simple: v.Simple}, wfLayout
	if v.Simple {
		layout = wfSimpleLayout
	}
	for _, sp := range layout[m.Status] {
		name := string(sp.act)
		sl := wfSlot{Slot: name, Width: sp.width}
		sl.URL = base + name
		if a, ok := have[name]; ok {
			sl.wfAction, sl.Present = a, true
		} else if m.Status == "verification" {
			// kept in place, disabled: an earlier sign-off, or Approve
			// waiting for one
			switch {
			case sp.act == workflow.Clear && signed && (director || slices.Contains(m.Reviewers, u.Username)):
				sl.wfAction = wfAction{Name: name, Label: workflow.Label(sp.act), URL: sl.URL, Disabled: true}
				sl.Present = true
			case sp.act == workflow.Approve && director:
				sl.wfAction = wfAction{Name: name, Label: workflow.Label(sp.act), URL: sl.URL, Disabled: true}
				sl.Present, needsSignOff = true, !v.ReadOnly
			}
		}
		if sl.Present {
			sl.Title = sl.Label
			sl.Label = barLabel(sp.act)
			sl.Key = wfKeys[sp.act]
			switch {
			case sp.act == workflow.Return || sp.act == workflow.Withdraw:
				sl.Class = "danger"
			case sp.act == workflow.Reopen || sp.act == workflow.Unreport || sp.act == workflow.Revise || sp.act == workflow.TakeBack:
				sl.Class = "secondary"
			default:
				sl.Class = "primary"
			}
			if sp.act == workflow.Reopen || sp.act == workflow.Unreport {
				sl.Title = f.RevertName(sp.act) // both read "Revert": the title says which
			}
			if workflow.NeedsReason(sp.act) && !v.ReadOnly {
				// a reason panel under the bar; its button is red as the slot's,
				// or navy (the slot's button is wf-<slot>)
				sl.PanelID = "wf-" + name + "-reason"
				sl.PanelHead = map[workflow.Action]string{workflow.Return: "Return to draft", workflow.Withdraw: "Withdraw finding",
					workflow.Reopen: sl.Title, workflow.Unreport: sl.Title}[sp.act]
				if sp.act == workflow.Withdraw {
					sl.Fields = v.withdraw
				}
				v.Panels = append(v.Panels, sl)
			}
		}
		v.Slots = append(v.Slots, sl)
	}
	// the viewer's last button ends at the right edge (under Export): the
	// slots after it are ones this viewer never fills here
	for len(v.Slots) > 0 && !v.Slots[len(v.Slots)-1].Present {
		v.Slots = v.Slots[:len(v.Slots)-1]
	}
	// and the ones before the first: Check sits beside it (asked after the run)
	for len(v.Slots) > 0 && !v.Slots[0].Present {
		v.Slots = v.Slots[1:]
	}
	switch {
	case v.Problems > 0 && v.HasGated:
		v.State, v.StateError = plural(v.Problems, "error")+" to fix", true
	case v.OpenErrors > 0:
		// the strip's count where it lists them (one count)
		n := v.OpenErrors
		if v.Problems > 0 {
			n = v.Problems
		}
		v.State, v.StateError = plural(n, "error")+" open", true
	case v.OpenWarnings > 0:
		v.State = plural(v.OpenWarnings, "warning") + " open"
	case v.NeedsCheck:
		v.State = store.GateLabel
	case needsSignOff:
		v.State = "Needs 1 sign-off"
	case m.Status == "verification" && m.IsAuthor(u.Username):
		v.State = "Own finding"
	}
	// a disabled Sign off or Approve is described by the state: why it waits
	for i, sl := range v.Slots {
		if act, _ := workflow.ParseAction(sl.Name); sl.Present && sl.Disabled && store.SignsOff(act) && v.State != "" {
			v.Slots[i].DescribedBy = "wf-state"
		}
	}
}

// oneMain leaves one orange button on the bar, the finding's main step now:
// Check while the checks are stale, else the last step that can be taken
// (Approve comes after Sign off), else the last one that waits. The other steps
// are navy. Run it after arrange, with the Check button set.
func (v *wfView) oneMain() {
	check := v.Check.Class == "primary"
	if check && v.Check.Busy {
		check, v.Check.Class = false, "secondary"
	}
	main := -1
	for i, sl := range v.Slots {
		if sl.Class == "primary" && (main < 0 || !sl.Disabled || v.Slots[main].Disabled) {
			main = i
		}
	}
	for i := range v.Slots {
		if v.Slots[i].Class == "primary" && (check || i != main) {
			v.Slots[i].Class = "save"
		}
	}
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

func (s *Server) routesWorkflow(mux *http.ServeMux) {
	mux.Handle("POST /e/{eng}/f/{fid}/action/{act}", s.lintLived(http.HandlerFunc(s.wfAction))) // approve and complete may run every rule (Require Check off)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/reviewers", s.wfReviewers)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/coauthors", s.wfPeople(func(ref store.FindingRef, f url.Values, u config.User) error {
		return s.Store.SetCoAuthors(ref.EngID, ref.Dir, f.Get("base"), f["coauthor"], u)
	}))
	mux.HandleFunc("POST /e/{eng}/f/{fid}/finders", s.wfPeople(func(ref store.FindingRef, f url.Values, u config.User) error {
		return s.Store.SetFinders(ref.EngID, ref.Dir, f.Get("base"), f["finder"], u)
	}))
	mux.HandleFunc("POST /e/{eng}/f/{fid}/handover", s.wfPeople(func(ref store.FindingRef, f url.Values, u config.User) error {
		return s.Store.HandOver(ref.EngID, ref.Dir, f.Get("to"), f.Get("from"), f.Get("stay") != "", u)
	}))
	mux.HandleFunc("GET /e/{eng}/f/{fid}/workflow", s.workflowBar)
}

func (s *Server) wfFor(ref store.FindingRef, r *http.Request) wfView {
	u := s.in(r, ref.EngID)
	m := ref.F.Meta
	base := findingURL(ref.EngID, ref.Dir)
	archived := s.Store.Archived(ref.EngID)
	f := s.flow()
	assign, people := f.HasReviewers() && workflow.CanAssign(u, m), workflow.CanSetCoAuthors(u, m)
	v := wfView{Status: m.Status, Shown: workflow.Shown(m), Steps: f.ShownSteps(), CanAssign: assign && !archived, AssignOff: archived && (assign || f.Simple && people),
		ReviewersURL: base + "/reviewers", ReviewersBase: store.ReviewersHash(m), URL: base + "/workflow", Seen: ref.Full, Returned: m.Returned, Withdrawn: s.withdrawnView(ref.EngID, m.Withdrawn, auth.UserFrom(r.Context())),
		IsWithdrawn: m.Status == workflow.Withdrawn, ReadOnly: archived, Simple: f.Simple, Author: m.Author}
	if v.IsWithdrawn {
		v.Returned = nil // the withdrawal is what counts now
	}
	for _, n := range m.Reviewers {
		v.Reviewers = append(v.Reviewers, wfReviewer{Name: n, Cleared: slices.Contains(m.ClearedBy, n)})
	}
	// the bar is drawn at every refresh of every open page: one read of the team
	// for all its lists
	if (assign || people) && !archived {
		team := s.team(ref.EngID)
		if v.CanAssign {
			v.Candidates = s.reviewerBoxes(team, m)
		}
		if people {
			v.People = s.peopleOf(team, base, m)
		}
	}
	for _, a := range f.Actions() {
		if f.Check(u, m, a) != nil {
			continue
		}
		act := wfAction{Name: string(a), Label: workflow.Label(a), URL: base + "/action/" + string(a),
			NeedsReason: workflow.NeedsReason(a)}
		if archived { // off, in its place: what else keeps it waiting is not asked
			act.Disabled = true
			v.Actions = append(v.Actions, act)
			continue
		}
		if workflow.Gated(a) {
			act.Gated, v.HasGated = true, true
			if v.Gate = workflow.Gate(m, s.conf()); len(v.Gate) > 0 {
				act.Disabled = true
			}
		}
		if a == workflow.Withdraw {
			v.withdraw = s.withdrawFieldsFor(ref.EngID, m.ID)
		}
		v.Actions = append(v.Actions, act)
	}
	return v
}

// canReview reports whether the account n of team (Store.Team) can be a
// reviewer of m.
func canReview(team []config.User, n string, m finding.Meta) bool {
	return slices.ContainsFunc(team, func(c config.User) bool { return c.Username == n && workflow.ReviewerCandidate(c, m) })
}

// reviewerBoxes are the accounts of team that can be a reviewer of m, and ticked
// every reviewer it has, also one who can no longer be chosen (another role, off
// the team, no account): a Save drops nobody whose box was not there. An author's
// own sign-off has none: the store keeps it.
func (s *Server) reviewerBoxes(team []config.User, m finding.Meta) []wfCandidate {
	var out []wfCandidate
	for _, c := range s.Auth.Users() {
		on := slices.Contains(m.Reviewers, c.Username) && !m.IsAuthor(c.Username)
		if on || canReview(team, c.Username, m) {
			out = append(out, wfCandidate{Name: c.Username, Checked: on})
		}
	}
	for _, n := range m.Reviewers { // no account
		if !m.IsAuthor(n) && !slices.ContainsFunc(out, func(c wfCandidate) bool { return c.Name == n }) {
			out = append(out, wfCandidate{Name: n, Checked: true})
		}
	}
	return out
}

// peopleOf are the lists of m's co-authors (accounts of team that neither wrote
// nor review it) and finders (any enabled account), and who it can be handed over
// to: a co-author too.
func (s *Server) peopleOf(team []config.User, base string, m finding.Meta) *wfPeople {
	hand := slices.DeleteFunc(usernames(team), func(n string) bool { return n == m.Author || slices.Contains(m.Reviewers, n) })
	co := slices.DeleteFunc(slices.Clone(hand), m.IsAuthor)
	return &wfPeople{HandURL: base + "/handover", From: m.Author, HandTo: hand, Lists: []wfNames{
		{Head: "Co-authors", Field: "coauthor", URL: base + "/coauthors", Base: store.CoAuthorsHash(m), Boxes: nameBoxes(m.CoAuthors, co)},
		{Head: "Found by", Field: "finder", URL: base + "/finders", Base: store.FindersHash(m), Boxes: nameBoxes(m.FoundBy, usernames(s.Auth.Users()))},
	}}
}

// nameBoxes are the names that can be ticked, and ticked every one on the list,
// whoever that is: a Save drops nobody whose box was not there.
func nameBoxes(on, can []string) []wfCandidate {
	var out []wfCandidate
	for _, n := range slices.Compact(slices.Sorted(slices.Values(slices.Concat(can, on)))) {
		out = append(out, wfCandidate{Name: n, Checked: slices.Contains(on, n)})
	}
	return out
}

// byline is who wrote a finding, as its head and the list say it: the author,
// how many co-authors, and all names.
type byline struct {
	Name, All string
	More      int
}

func bylineOf(author string, co []string) byline {
	all := finding.Meta{Author: author, CoAuthors: co}.Authors()
	return byline{Name: author, More: len(co), All: strings.Join(all, ", ")}
}

// wfGated is the workflow bar with the fast style rules applied: their
// errors (unless dismissed) also block submit and approve. It returns the
// checks panel it built.
func (s *Server) wfGated(r *http.Request, ref store.FindingRef) (wfView, checksView) {
	checks := s.checksFor(r, ref)
	wf := s.wfFor(ref, r)
	// a director gets clean findings only: any open check (warnings too)
	// keeps Sign off and Approve disabled until it is fixed or dismissed
	// (the store's own source: Store.OpenChecks)
	signs := !wf.ReadOnly && slices.ContainsFunc(wf.Actions, func(a wfAction) bool {
		act, _ := workflow.ParseAction(a.Name)
		return store.SignsOff(act)
	})
	if signs {
		open, err := s.Store.OpenChecksOf(ref)
		if err != nil {
			s.log().Error("workflow bar: the open checks are not read", "eng", ref.EngID, "finding", ref.F.Meta.ID, "err", err)
		}
		for _, v := range open {
			if v.Level == "warning" {
				wf.OpenWarnings++
			} else {
				wf.OpenErrors++
			}
		}
		// Require Check: a finished run on this content first (the store's
		// own gate)
		gate, gerr := s.Store.CheckGate(ref)
		if gerr != nil {
			s.log().Error("workflow bar: the check gate is not read", "eng", ref.EngID, "finding", ref.F.Meta.ID, "err", gerr)
		}
		wf.NeedsCheck = gate != "" || gerr != nil
		// a sign-off covers the attachments shown too
		files, ferr := s.Store.AttachmentsHash(ref.EngID, ref.Dir)
		if ferr != nil {
			s.log().Error("workflow bar: the attachments are not read", "eng", ref.EngID, "finding", ref.F.Meta.ID, "err", ferr)
		}
		wf.SeenFiles = files
		for i, a := range wf.Actions {
			if act, _ := workflow.ParseAction(a.Name); store.SignsOff(act) && (len(open) > 0 || err != nil || wf.NeedsCheck || ferr != nil) {
				wf.Actions[i].Disabled = true
			}
		}
	}
	if errs := checks.Gate; len(errs) > 0 && wf.HasGated {
		wf.Gate = append(wf.Gate, errs...)
	}
	// Approve and Complete wait while the strip counts an error: the fast
	// rules' now, or one the last run found on this content. Submit runs the
	// fast rules only (the store's Submit): it waits for their open errors
	// and for the workflow gate, not for an error a script or an AI rule left
	// in the last run. The count shown stays the strip's
	for i, a := range wf.Actions {
		if !a.Gated {
			continue
		}
		if len(checks.Gate) > 0 || (checks.Errors > 0 && a.Name != string(workflow.Submit)) {
			wf.Actions[i].Disabled = true
		}
	}
	wf.Problems = checks.Errors
	if !checks.Enabled && wf.HasGated { // no rules, no strip: the gate's own count
		wf.Problems = len(wf.Gate)
	}
	wf.arrange(s.in(r, ref.EngID), ref.F.Meta)
	wf.Check = checkOf(checks)
	wf.oneMain()
	return wf, checks
}

// openedHeader is the status the finding had when an editor was opened. Every
// request of the editor has it (the template "opened"), and what a script sends
// for one. A header, because allowEdit answers before a body is read.
const openedHeader = "X-Yars-Opened"

// allowEdit answers 403 when the user may not change the finding's content, or
// when the finding was closed since the editor that asks was opened. The store
// asks both again under its lock (saver); here they also keep Add row or a CVSS
// pick from drawing that editor again with the status now. A GET opens an editor
// anew (Take theirs, inside one).
func (s *Server) allowEdit(w http.ResponseWriter, r *http.Request, ref store.FindingRef) bool {
	if s.Store.Archived(ref.EngID) {
		http.Error(w, store.ErrArchived.Error(), http.StatusForbidden)
		return false
	}
	if err := store.ClosedSince(r.Header.Get(openedHeader), ref.F.Meta); err != nil && r.Method != http.MethodGet {
		http.Error(w, err.Error(), http.StatusForbidden)
		return false
	}
	if workflow.CanEdit(s.in(r, ref.EngID), ref.F.Meta) {
		return true
	}
	http.Error(w, "this finding is "+ref.F.Meta.Status+"; only a director or a lead can edit it", http.StatusForbidden)
	return false
}

// saver is the request's account for what an editor sends: the store refuses it
// when the finding was closed since the editor was opened.
func saver(r *http.Request) config.User {
	return openedAs(r, auth.UserFrom(r.Context()))
}

// openedAs is u with the status the editor of r was opened in.
func openedAs(r *http.Request, u config.User) config.User {
	u.Opened = r.Header.Get(openedHeader)
	return u
}

// wfBack sends the browser to the page to after a workflow action: 303 for
// a plain form, and for a form htmx sent (a reason panel) HX-Redirect, which
// loads the page (a 303 would be followed inside the request and its page
// would land in the form).
func wfBack(w http.ResponseWriter, r *http.Request, to string) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) wfDone(w http.ResponseWriter, r *http.Request, err error) {
	var d *workflow.Denied
	switch {
	case err == nil:
		wfBack(w, r, findingURL(r.PathValue("eng"), r.PathValue("fid")))
	case errors.As(err, &d):
		// back to the finding's own URL (a reload re-posts nothing), with the
		// error and the typed reason kept for it
		to := findingURL(r.PathValue("eng"), r.PathValue("fid"))
		// kept up to the store's cap: a reason refused for its length is not
		// parked here whole
		reason := r.FormValue("reason")
		if rs := []rune(reason); len(rs) > store.MaxReason {
			reason = string(rs[:store.MaxReason])
		}
		typ, dup := offered(r.FormValue("wtype"), r.FormValue("wdup"))
		js, _ := json.Marshal(wfDenial{Path: to, Act: r.PathValue("act"), Reason: reason, Error: d.Reason, Type: typ, Dup: dup})
		s.flash.put(r, "wfdenied", string(js))
		wfBack(w, r, to)
	case errors.Is(err, store.ErrBusy) && r.Header.Get("HX-Request") == "true":
		// htmx swaps a 409 without a word and the reason form swaps nothing:
		// 422 is shown as a toast, and the reason stays in its box
		http.Error(w, store.ErrBusy.Error(), http.StatusUnprocessableEntity)
	default:
		s.fail(w, err)
	}
}

func (s *Server) wfAction(w http.ResponseWriter, r *http.Request) {
	act, ok := workflow.ParseAction(r.PathValue("act"))
	if !ok {
		s.renderFinding(w, r, http.StatusBadRequest, "unknown action")
		return
	}
	ref, ok := s.findingRef(w, r)
	if !ok {
		return
	}
	u := auth.UserFrom(r.Context())
	// where the finding stands in the account's queue, read before the action
	// takes it out
	queue, before := wfQueue(s.flow(), act), []inboxRow(nil)
	if queue != workflow.InboxNone {
		before = s.queueOf(u, queue)
	}
	var err error
	if act == workflow.Withdraw {
		as := store.WithdrawAs{Type: r.FormValue("wtype"), DuplicateOf: r.FormValue("wdup")}
		err = s.Store.Withdraw(ref.EngID, ref.Dir, as, r.FormValue("reason"), u, nil)
	} else {
		// Sign off and Approve are for the version the page showed (its hash
		// and its attachments)
		err = s.Store.TransitionSeen(ref.EngID, ref.Dir, act, r.FormValue("reason"), r.FormValue("seen"), r.FormValue("seenfiles"), u)
	}
	if err == nil && len(before) > 0 {
		if to := nextInQueue(before, s.queueOf(u, queue), ref.EngID+"/"+ref.Dir); to != "" {
			wfBack(w, r, to)
			return
		}
	}
	s.wfDone(w, r, err)
}

// wfQueue is the Inbox queue an action of the finding page works through:
// Sign off the account's Awaiting my review, Approve its Ready to approve.
// No other action has one, and the simple workflow has neither queue.
func wfQueue(f workflow.Flow, act workflow.Action) workflow.Inbox {
	switch {
	case f.Simple:
	case act == workflow.Clear:
		return workflow.InboxReview
	case act == workflow.Approve:
		return workflow.InboxApprove
	}
	return workflow.InboxNone
}

// queueOf is u's queue k as the Inbox lists it now: the findings of the open
// engagements u sees, and for Ready to approve only those that may be
// approved (withoutOpenChecks). A queue that cannot be read is nil (logged):
// the action it is read for is not held up by it.
func (s *Server) queueOf(u config.User, k workflow.Inbox) []inboxRow {
	vis, err := s.Store.Visible(u)
	var v inboxView
	if err == nil {
		var engs []store.Engagement
		if engs, err = s.Index.EngagementsFor(vis); err == nil {
			if v, err = s.inboxFor(u, engs); err == nil {
				v, err = s.withoutOpenChecks(v)
			}
		}
	}
	if err != nil {
		s.log().Error("the queue is not read for the next finding", "user", u.Username, "err", err)
		return nil
	}
	return v.Lists[k]
}

// nextInQueue is the page of the finding that follows key ("eng/dir") in
// the queue before, among those still in the queue now: the first one after
// it, and from the end on from the top. "" when key was not in the queue or
// nothing else is left.
func nextInQueue(before, now []inboxRow, key string) string {
	at := slices.IndexFunc(before, func(r inboxRow) bool { return r.Key == key })
	if at < 0 {
		return ""
	}
	left := map[string]bool{}
	for _, r := range now {
		left[r.Key] = true
	}
	for _, r := range append(slices.Clone(before[at+1:]), before[:at]...) {
		if r.Key != key && left[r.Key] {
			return findingURL(r.EngID, r.row.Dir)
		}
	}
	return ""
}

// wfPeople answers a form of the picker that changes who wrote or found the
// finding, by set; the store judges the names.
func (s *Server) wfPeople(set func(store.FindingRef, url.Values, config.User) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ref, ok := s.findingRef(w, r)
		if !ok {
			return
		}
		r.ParseForm()
		err := set(ref, r.PostForm, auth.UserFrom(r.Context()))
		var d *workflow.Denied
		if errors.Is(err, store.ErrConflict) && !errors.As(err, &d) { // another change came in: said on the page
			err = &workflow.Denied{Reason: err.Error(), Err: err}
		}
		s.wfDone(w, r, err)
	}
}

func (s *Server) wfReviewers(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.findingRef(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	names := r.PostForm["reviewer"]
	if r.PostForm.Get("all") != "" && s.flow().HasReviewers() {
		team, err := s.Store.Team(ref.EngID, s.Auth.Users())
		if err != nil {
			s.wfDone(w, r, err)
			return
		}
		// add every reviewer there (of the account's role, also one that leads
		// here, or of the team's) to the list as it is inside the change:
		// whoever is assigned stays, also someone added since the page was
		// read, and a director author's own sign-off
		names = nil
		for _, c := range team {
			if (c.Role == "reviewer" || workflow.Role(c) == "reviewer") && workflow.ReviewerCandidate(c, ref.F.Meta) {
				names = append(names, c.Username)
			}
		}
		if len(names) == 0 { // nobody to add: the list stays
			s.wfDone(w, r, nil)
			return
		}
		s.wfDone(w, r, s.Store.AddReviewers(ref.EngID, ref.Dir, names, auth.UserFrom(r.Context())))
		return
	}
	// the ticked names are the list as the page read it: a list changed
	// since is refused, not replaced
	s.wfDone(w, r, s.Store.SetReviewersFrom(ref.EngID, ref.Dir, r.PostForm.Get("base"), names, auth.UserFrom(r.Context())))
}
