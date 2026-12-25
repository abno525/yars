package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// bulkItem is the outcome for one selected finding. Key is "eng/ID" (the
// selected id as sent when it names no finding).
type bulkItem struct {
	Key, Eng, ID, Dir, Title string
	OK                       bool
	Reason                   string // why it was refused
}

type bulkView struct {
	Action     string // a workflow action of the role's bulk menu, or reviewers
	Items      []bulkItem
	OK, Denied int
}

// A bulk run takes at most maxBulkIDs findings (each moved row sends its
// notifications) and a reason of at most store.MaxReason characters (the
// store's cap, refused here once for the whole run). It starts new rows for
// at most bulkTime (approve and complete without the check gate run every
// rule, AI too, per row; submit runs the fast rules only); the rows after
// that are skipped, to run again.
const (
	maxBulkIDs = 500
	bulkTime   = 2 * time.Minute
)

// bulkAction reads the posted action in workflow f: "reviewers" or an
// action on u's bulk menu. An unknown name is 400; one u's role may not run
// in bulk 403, and in the simple workflow so are reviewers and the standard
// workflow's actions, as it words them.
func bulkAction(f workflow.Flow, u config.User, name string) (workflow.Action, int, string) {
	if name == "reviewers" {
		switch {
		case !f.HasReviewers():
			return "", http.StatusForbidden, "the simple workflow has no reviewers"
		case !f.BulkAssign(u):
			return "", http.StatusForbidden, "only a reviewer, a director or a lead can assign reviewers to several findings"
		}
		return "", 0, ""
	}
	a, ok := workflow.ParseAction(name)
	if !ok {
		return "", http.StatusBadRequest, "unknown bulk action"
	}
	if from, _ := f.Target(a); from == nil {
		if f.Simple {
			// submit, sign off, approve…: not part of the simple workflow
			return "", http.StatusForbidden, f.Check(u, finding.Meta{}, a).Error()
		}
		// complete, the simple workflow's, is unknown to the standard bar
		return "", http.StatusBadRequest, "unknown bulk action"
	}
	if !f.BulkAllowed(u, a) {
		if f.Simple {
			// one menu for every account: no role to name
			return "", http.StatusForbidden, f.BulkCheck(u, finding.Meta{}, a).Error()
		}
		return "", http.StatusForbidden, "a " + workflow.Role(u) + " cannot " + strings.ToLower(workflow.Label(a)) + " several findings"
	}
	return a, 0, ""
}

// bulkBad refuses a malformed bulk request with 400. htmx swaps 400
// answers, so from the inbox it answers 422 instead: htmx then leaves the
// lists alone and the message shows as a toast.
func bulkBad(w http.ResponseWriter, r *http.Request, msg string) {
	code := http.StatusBadRequest
	if r.Header.Get("HX-Request") == "true" {
		code = http.StatusUnprocessableEntity
	}
	http.Error(w, msg, code)
}

func (s *Server) routesBulk(mux *http.ServeMux) {
	// approve and complete may run every rule, once per row
	mux.Handle("POST /e/{eng}/bulk", s.lintLived(http.HandlerFunc(s.bulk)))
	mux.Handle("POST /inbox/bulk", s.lintLived(http.HandlerFunc(s.bulk)))
}

// bulk applies one action to selected findings, each through the same store
// call (and checks) as on the finding page, and answers with a result per
// finding. In an engagement ids are finding numbers or folders; on the inbox
// they are "eng/fid". From the engagement's findings list (htmx) it answers
// with the list again, the run's outcome marked on it.
func (s *Server) bulk(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	r.ParseForm()
	action, ids := r.PostForm.Get("action"), r.PostForm["id"]
	f := s.flow()
	eng := r.PathValue("eng")
	if eng != "" {
		// an engagement's run: its team only, and not once it is archived
		if !store.ValidID(eng) || !s.Store.CanSee(u, eng) {
			http.NotFound(w, r)
			return
		}
		if s.Store.Archived(eng) {
			http.Error(w, store.ErrArchived.Error(), http.StatusForbidden)
			return
		}
	}
	// the account's role, or the one it has in the run's engagement
	act, code, msg := bulkAction(f, s.Store.In(u, eng), action)
	switch {
	case code == http.StatusBadRequest:
		bulkBad(w, r, msg)
		return
	case code != 0:
		http.Error(w, msg, code)
		return
	}
	switch {
	case len(ids) == 0:
		bulkBad(w, r, "select at least one finding")
		return
	case len(ids) > maxBulkIDs:
		bulkBad(w, r, "select at most "+strconv.Itoa(maxBulkIDs)+" findings")
		return
	}
	// one reason for every selected finding (Return, Withdraw, the reverts)
	reason := strings.TrimSpace(r.PostForm.Get("reason"))
	switch {
	case act != "" && workflow.NeedsReason(act) && reason == "":
		bulkBad(w, r, "give a reason")
		return
	case utf8.RuneCountInString(reason) > store.MaxReason:
		bulkBad(w, r, "the reason is longer than "+strconv.Itoa(store.MaxReason)+" characters")
		return
	}
	// and one type; a duplicate's other finding is looked up row by row (store)
	as := store.WithdrawAs{Type: r.PostForm.Get("wtype"), DuplicateOf: r.PostForm.Get("wdup")}
	if act == workflow.Withdraw {
		if eng == "" && strings.TrimSpace(as.Type) == workflow.Duplicate {
			// the ticked findings can be of several engagements, a duplicate
			// repeats one of its own
			bulkBad(w, r, "withdraw duplicates from the engagement's findings list")
			return
		}
		if err := as.Check(); err != nil {
			bulkBad(w, r, s.bulkSkip(err))
			return
		}
	}
	var names []string
	for _, n := range r.PostForm["reviewer"] {
		if n = strings.TrimSpace(n); n != "" && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	if action == "reviewers" && len(names) == 0 {
		bulkBad(w, r, "choose at least one reviewer")
		return
	}
	users := s.Auth.Users()
	// from the inbox, the lists as the user saw them, to show results in place
	inPlace := eng == "" && r.Header.Get("HX-Request") == "true"
	var all, before inboxView // before: all, or its side of the filter Led by others
	if inPlace {
		p, err := s.base(r, "")
		if err == nil {
			err = p.inboxErr // nothing to show the results against
		}
		if err != nil {
			s.fail(w, err)
			return
		}
		all, before = p.Inbox, p.Inbox
		if s.ledOn(r, u) {
			before = all.ledOnly()
		}
	}
	v := bulkView{Action: action}
	seen := map[string]bool{} // a finding named twice runs once
	budget := s.bulkBudget
	if budget <= 0 {
		budget = bulkTime
	}
	start, late := time.Now(), false
	for _, id := range ids {
		it := bulkItem{Key: id}
		e, fid := eng, id
		if eng == "" {
			e, fid, _ = strings.Cut(id, "/")
		} else {
			it.Key = eng + "/" + id
		}
		ref, err := s.bulkRef(u, e, fid)
		if err == nil {
			if seen[e+"/"+ref.Dir] {
				continue
			}
			seen[e+"/"+ref.Dir] = true
			it.Key, it.Eng, it.ID, it.Dir, it.Title = e+"/"+ref.F.Meta.ID, e, ref.F.Meta.ID, ref.Dir, ref.F.Meta.Title
			switch {
			case late:
				err = &workflow.Denied{Reason: "not run: time limit reached; run again"}
			case act == "":
				err = s.bulkReviewers(ref, names, users, u)
			default:
				// the bulk menu's own limits, then the store's checks; both
				// again on the finding as it is inside the change
				in := s.Store.In(u, e)
				if err = f.BulkCheck(in, ref.F.Meta, act); err == nil {
					if workflow.Gated(act) || store.SignsOff(act) {
						s.lintDeadline(w) // an approve or complete row may run every rule
					}
					check := func(m finding.Meta) error { return f.BulkCheck(in, m, act) }
					if act == workflow.Withdraw {
						err = s.Store.Withdraw(e, ref.Dir, as, reason, u, check)
					} else {
						err = s.Store.TransitionChecked(e, ref.Dir, act, reason, u, check)
					}
				}
			}
			late = late || time.Since(start) > budget
		} else if seen[it.Key] {
			continue
		} else {
			seen[it.Key] = true
		}
		if err == nil {
			it.OK = true
			v.OK++
		} else {
			it.Reason = s.bulkSkip(err)
			v.Denied++
		}
		v.Items = append(v.Items, it)
	}
	if inPlace {
		// the rows of this run, and those the page kept from earlier ones
		keep := map[string]bool{}
		for _, k := range r.PostForm["along"] {
			keep[k] = true
		}
		for _, it := range v.Items {
			keep[it.Eng+"/"+it.Dir] = true
		}
		// the user's own layout (only a director's has the bar)
		l, err := s.inboxAfterBulk(u, before.alongLed(all, keep), v)
		if err != nil {
			s.fail(w, err)
			return
		}
		s.exec(w, "inbox.html", "inbox_lists", l)
		return
	}
	if eng != "" && r.Header.Get("HX-Request") == "true" {
		keep := map[string]bool{}
		for _, it := range v.Items {
			if it.Dir != "" {
				keep[it.Dir] = true
			}
		}
		p, err := s.engPage(r, eng, keep)
		if err != nil {
			s.fail(w, err)
			return
		}
		p.Bulk.ran(v)
		// the progress panel above the list counts the moved rows too
		p.BarsOOB = true
		s.exec(w, "engagement.html", "findings_ran", p)
		return
	}
	s.exec(w, "engagement.html", "bulk_result", v)
}

// bulkBar is the bulk toolbar above an engagement's findings table and the
// table's pick column.
type bulkBar struct {
	On       bool   // the engagement is open: checkboxes and the bar
	URL      string // where the bar posts: /e/<eng>/bulk with the list's query
	Cross    bool   // across engagements (the inbox): rows are keyed "eng/dir", not by folder
	Options  []bulkMenuItem
	Withdraw *withdrawFields   // of the Withdraw dialog; nil when the menu has no Withdrawn
	Assign   bool              // Assign reviewers (reviewers and directors)
	Users    []string          // who may be assigned
	Pick     map[string]bool   // rows the user may select, by key
	Acts     map[string]string // the menu actions each row can take ("submit withdraw")
	Picked   map[string]bool   // ticked rows
	Skipped  map[string]string // rows the last run skipped: why
	Selected int               // ticked rows shown
	Ran      bool              // a run's summary is shown
	Moved    int
	Skip     int
}

// bulkMenuItem is one Set state entry; Reason entries open the reason
// panel, Withdrawn the one with the type; an entry no ticked row can take is
// disabled.
type bulkMenuItem struct {
	workflow.BulkOption
	Reason, Enabled bool
	Key             string // aria-keyshortcuts: the bar's key, for Submit, Approve, Complete and Mark reported only
}

// menuItem is o's Set state entry.
func menuItem(o workflow.BulkOption) bulkMenuItem {
	it := bulkMenuItem{BulkOption: o, Reason: workflow.NeedsReason(o.Action)}
	switch o.Action {
	case workflow.Submit, workflow.Approve, workflow.Complete, workflow.Report:
		it.Key = wfKeys[o.Action]
	}
	return it
}

// bulkBarFor builds the bar for the rows of an open engagement, as u's role
// there has it.
func (s *Server) bulkBarFor(u config.User, eng, query string, rows []index.Row) bulkBar {
	u = s.Store.In(u, eng)
	f := s.flow()
	b := bulkBar{On: true, URL: "/e/" + eng + "/bulk", Assign: f.BulkAssign(u),
		Pick: map[string]bool{}, Acts: map[string]string{}}
	if query != "" {
		b.URL += "?" + query
	}
	opts := f.BulkOptions(u)
	for _, o := range opts {
		b.Options = append(b.Options, menuItem(o))
	}
	s.addWithdraw(&b, eng, opts)
	var blocked map[string]bool
	if f.BulkAllowed(u, workflow.Clear) || f.BulkAllowed(u, workflow.Approve) || f.BulkAllowed(u, workflow.Complete) {
		blocked = s.gatedRows(f, rows)
	}
	for _, row := range rows {
		b.addRow(f, u, row, opts, blocked[row.EngID+"/"+row.Dir])
	}
	if b.Assign {
		in, err := s.membersIn(eng)
		if err != nil {
			s.log().Error("bulk bar: the roles on the team are not read; the accounts' count", "eng", eng, "err", err)
			in = func(c config.User) config.User { return c }
		}
		for _, c := range s.Auth.Users() {
			// below director nobody makes themselves a reviewer
			self := c.Username == u.Username && !workflow.AtLeast(u, "director")
			if workflow.AtLeast(in(c), "reviewer") && !c.Disabled && !self && s.Store.CanSee(c, eng) {
				b.Users = append(b.Users, c.Username)
			}
		}
	}
	return b
}

// key is how the bar names a row: its folder, or "eng/dir" on a bar across
// engagements (two engagements can both have F-001).
func (b *bulkBar) key(eng, dir string) string {
	if b.Cross {
		return eng + "/" + dir
	}
	return dir
}

// addRow makes row pickable when u may tick it in workflow f, with the menu
// actions it can take; a gated row (an open check, or no current check)
// takes none that signs off (Sign off, Approve, Complete).
func (b *bulkBar) addRow(f workflow.Flow, u config.User, row index.Row, opts []workflow.BulkOption, gated bool) {
	if row.Meta == nil || !f.BulkPick(u, *row.Meta) {
		return
	}
	k := b.key(row.EngID, row.Dir)
	b.Pick[k] = true
	var acts []string
	for _, o := range opts {
		if gated && store.SignsOff(o.Action) {
			continue
		}
		if f.BulkCheck(u, *row.Meta, o.Action) == nil {
			acts = append(acts, string(o.Action))
		}
	}
	b.Acts[k] = strings.Join(acts, " ")
}

// gatedRows are the rows ("eng/dir") whose sign-off the store would refuse
// now (in workflow f: Sign off and Approve of a row in verification, or in
// the simple workflow Complete of a draft), read as Ready to approve reads
// them (withoutOpenChecks): open checks, or with Require Check on no
// finished check on the content. When they cannot be read, every such
// row counts as gated.
func (s *Server) gatedRows(f workflow.Flow, rows []index.Row) map[string]bool {
	from, what := "verification", "Sign off and Approve"
	if f.Simple {
		from, what = "draft", "Complete"
	}
	var cand []index.Row
	for _, r := range rows {
		if r.Status == from {
			cand = append(cand, r)
		}
	}
	if len(cand) == 0 || s.Store.Linter == nil {
		return nil
	}
	gated := map[string]bool{}
	all := func(err error) map[string]bool {
		s.log().Error("bulk bar: an action is left out of its rows", "action", what, "rows", len(cand), "err", err)
		for _, r := range cand {
			gated[r.EngID+"/"+r.Dir] = true
		}
		return gated
	}
	keys := make([]store.GateKey, 0, len(cand))
	for _, r := range cand {
		keys = append(keys, store.GateKey{Eng: r.EngID, Fid: r.ID, Hash: r.Full})
	}
	gates, err := s.Store.CheckGates(keys)
	if err != nil {
		return all(err)
	}
	known, key, err := s.openCache.valid(s)
	if err != nil {
		return all(err)
	}
	for _, r := range cand {
		k := r.EngID + "/" + r.Dir
		if gates[r.EngID+"/"+r.ID] != "" {
			gated[k] = true
			continue
		}
		open, ok := known[k]
		if !ok {
			vs, err := s.Store.OpenChecks(r.EngID, r.Dir)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return all(err)
			}
			open = len(vs) > 0
			s.openCache.put(key, k, open)
		}
		if open {
			gated[k] = true
		}
	}
	return gated
}

// ran marks the outcome of a run on the bar: the selection stays ticked,
// skipped rows are tinted and the summary counts both.
func (b *bulkBar) ran(v bulkView) {
	b.Ran, b.Moved, b.Skip = true, v.OK, v.Denied
	b.Picked, b.Skipped = map[string]bool{}, map[string]string{}
	for _, it := range v.Items {
		if it.Dir == "" {
			continue
		}
		k := b.key(it.Eng, it.Dir)
		b.Picked[k] = true
		if !it.OK {
			b.Skipped[k] = it.Reason
		}
	}
	for dir := range b.Picked {
		if b.Pick[dir] {
			b.Selected++
		}
	}
	for i, o := range b.Options {
		for dir := range b.Picked {
			if b.Pick[dir] && slices.Contains(strings.Fields(b.Acts[dir]), string(o.Action)) {
				b.Options[i].Enabled = true
			}
		}
	}
}

// bulkSkip is why a row was skipped. Every per-row error is a skip, so a
// finding that changed or went away since the page was drawn never stops the
// run halfway with rows already moved.
func (s *Server) bulkSkip(err error) string {
	var d *workflow.Denied
	switch {
	case errors.As(err, &d):
		return d.Reason
	case errors.Is(err, store.ErrNotFound):
		return "unknown finding"
	case errors.Is(err, store.ErrArchived):
		return "archived"
	case errors.Is(err, store.ErrConflict):
		return "changed since the page was loaded; reload and try again"
	}
	s.log().Error("bulk: a row could not be changed", "err", err)
	return "could not be changed; try again"
}

// bulkRef loads one selected finding; a malformed id, or a finding of an
// engagement u is not on the team of, is ErrNotFound.
func (s *Server) bulkRef(u config.User, eng, fid string) (store.FindingRef, error) {
	if !store.ValidID(eng) || !store.ValidID(fid) || !s.Store.CanSee(u, eng) {
		return store.FindingRef{}, store.ErrNotFound
	}
	return s.Store.Finding(eng, fid)
}

// bulkReviewers adds names to the finding's reviewers as u, merged with the
// list as it is inside the change (Store.AddReviewers). A name that cannot
// review this finding (its author, say) is skipped for this row only; the
// row is refused when no name is left.
func (s *Server) bulkReviewers(ref store.FindingRef, names []string, users []config.User, u config.User) error {
	m := ref.F.Meta
	var ok, refused []string
	for _, n := range names {
		if slices.ContainsFunc(users, func(c config.User) bool {
			return c.Username == n && s.Store.CanReview(c, ref.EngID, m)
		}) {
			ok = append(ok, n)
		} else {
			refused = append(refused, n+" cannot review this finding")
		}
	}
	if len(ok) == 0 {
		return &workflow.Denied{Reason: strings.Join(refused, "; ")}
	}
	return s.Store.AddReviewers(ref.EngID, ref.Dir, ok, u)
}
