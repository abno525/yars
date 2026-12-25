package mcp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// scanTools are the tools for the issues of scanners' files, as the Scans tab
// has them. A file is imported on the website only: a large one fits no call.
var scanTools = []tool{
	{name: "list_scan_issues", readOnly: true, untrusted: true, serverOnly: true, desc: "List the issues of the scanner files imported into the engagement (Scans on the website), the most severe first, a page at a time: id, tool, state (new, skipped, finding or lead), severity, the scanner's CVSS score, assets (how many hosts), new_assets (those that came after it was taken), and finding with dir, or lead: what was made of it. Files are imported on the website." + theirNote,
		required: []param{pEng}, optional: []param{{"state", "one of new, skipped, finding, lead"}, {"severity", "one of critical, high, medium, low, info"},
			{"q", "search: the issues whose title or scanner's ID holds this text (at most 200 characters)"}, pLimit, pCursor},
		run: listScanIssues},
	{name: "read_scan_issue", readOnly: true, untrusted: true, serverOnly: true, desc: "Read one scan issue: its fields, description, solution, evidence, references and assets (at most 200; assets_more counts the rest), and template when one is picked for its draft. In a retest, an issue of a finding that was copied into it also has not_seen: the finding's assets that no scan of the retest has (at most 200; not_seen_more counts the rest). Such an asset can be fixed, or the scan did not reach it: it is no retest result." + theirNote,
		required: []param{pEng, {"issue", "an issue's id from list_scan_issues"}},
		run:      readScanIssue},
	{name: "take_scan_issues", action: "create", destructive: true, untrusted: true, serverOnly: true, keyed: true, desc: "Make something of scan issues, with you as the author. as drafts: a draft finding of each issue, with every host as an affected asset. as one: one draft finding of 2 or more issues, all or nothing; the most severe one gives title, severity, solution and evidence. as leads: a lead on the team board of each; a token needs comment or resolve for it. The answer has an item for each issue: ok with its finding and dir, or its lead, else error; the others are made all the same. A draft has no CVSS vector, unless its template has one: with template, or one picked for the issue before, the draft is made from that template with the issue's title, assets and evidence. Pass idempotency_key so that a retry after a lost answer gets the same answer; an issue is never taken twice. To try issues again that the answer has an error for, use a new key." + theirNote,
		required: []param{pEng, {"issues", "comma-separated ids from list_scan_issues, at most 50"}, {"as", "drafts | one | leads"}},
		optional: []param{{"template", "for one issue as drafts: a template slug from list_templates, or empty for none. The pick is kept for this issue of this scanner, for everyone and in every engagement, also when the draft fails; leave it out to keep the pick there is. A token limited to some engagements cannot change the pick"}, pKey},
		run:      takeScanIssues},
	{name: "skip_scan_issues", action: "create", serverOnly: true, desc: "Put scan issues that need no finding aside, for the whole team, or take skipped ones back (unskip). An issue with a finding or a lead cannot be skipped. A skipped one stays so when its file is imported again. The answer has an item for each issue: ok, else error.",
		required: []param{pEng, {"issues", "comma-separated ids from list_scan_issues, at most 200"}},
		boolArgs: []param{{"unskip", "take skipped issues back: they are new again"}},
		run:      skipScanIssues},
	{name: "add_scan_assets", action: "edit", untrusted: true, serverOnly: true, desc: "Give the findings of scan issues the assets that a later import brought (new_assets of list_scan_issues): each finding gets those it lacks, in one commit, when you may edit it. The issue of a finding that was merged gives them to the finding it went into. The lead of an issue gets a message that names them; a token needs comment or resolve for that. The answer has an item for each issue: ok with its finding and dir, or its lead, else error; a retry adds nothing twice." + theirNote,
		required: []param{pEng, {"issues", "comma-separated ids from list_scan_issues, at most 50"}},
		run:      addScanAssets},
}

// The states of a scan issue, and what take_scan_issues makes.
var (
	scanStates = []string{"new", "skipped", "finding", "lead"}
	scanMakes  = []string{"drafts", "one", "leads"}
)

const (
	maxScanQuery  = 200 // characters of a search, as on the website
	maxScanAssets = 200 // assets read_scan_issue gives, as its description says
)

// scanRow is an issue as list_scan_issues and read_scan_issue give it.
type scanRow struct {
	ID       string    `json:"id"`
	Tool     string    `json:"tool"`
	State    string    `json:"state"`
	Severity string    `json:"severity"`
	Score    string    `json:"score,omitempty"`
	Assets   int       `json:"assets"`
	Fresh    int       `json:"new_assets,omitempty"`
	Finding  string    `json:"finding,omitempty"`
	Dir      string    `json:"dir,omitempty"`
	Lead     string    `json:"lead,omitempty"`
	Theirs   theirScan `json:"untrusted"`
}

// theirScan is what the scanner's file says of an issue. All but the first
// three are in read_scan_issue only.
type theirScan struct {
	Title       string          `json:"title"`
	Key         string          `json:"key"`
	ToolName    string          `json:"tool_name,omitempty"`
	Description string          `json:"description,omitempty"`
	Solution    string          `json:"solution,omitempty"`
	Evidence    string          `json:"evidence,omitempty"`
	References  string          `json:"references,omitempty"`
	Assets      []finding.Asset `json:"assets,omitempty"`
	NotSeen     []finding.Asset `json:"not_seen,omitzero"` // empty: every one was seen
}

func scanRowOf(is store.ScanIssue) scanRow {
	// "sarif:<name>": the name is the file's own
	kind, name, _ := strings.Cut(is.Tool, ":")
	r := scanRow{ID: strconv.FormatInt(is.ID, 10), Tool: kind, State: is.State, Severity: is.Severity, Score: is.Score, Assets: is.Assets, Fresh: is.Fresh,
		Theirs: theirScan{Title: is.Title, Key: is.Key, ToolName: name}}
	switch is.State {
	case "finding":
		r.Finding, r.Dir = store.LogID(is.Ref), is.Ref
	case "lead":
		r.Lead = is.Ref
	}
	return r
}

func listScanIssues(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if s.Store.DB() == nil {
		return "", store.ErrNoDB
	}
	if err := a.need("engagement"); err != nil {
		return "", err
	}
	st, sev, q := a.str("state"), a.str("severity"), strings.ToLower(strings.TrimSpace(a.str("q")))
	switch {
	case st != "" && !slices.Contains(scanStates, st):
		return "", invalid("unknown state %q; valid states: %s", st, strings.Join(scanStates, ", "))
	case sev != "" && !slices.Contains(config.RatingSeverities, sev):
		return "", invalid("unknown severity %q; valid severities: %s", sev, strings.Join(config.RatingSeverities, ", "))
	case len([]rune(q)) > maxScanQuery:
		return "", invalid("q: at most %d characters", maxScanQuery)
	}
	l, err := s.Store.ScanIssues(a.str("engagement"), u)
	if err != nil {
		return "", err
	}
	l = slices.DeleteFunc(l, func(is store.ScanIssue) bool {
		return st != "" && is.State != st || sev != "" && is.Severity != sev ||
			!strings.Contains(strings.ToLower(is.Title), q) && !strings.Contains(strings.ToLower(is.Key), q)
	})
	slices.SortFunc(l, func(a, b store.ScanIssue) int { // as on the website
		return cmp.Or(cmp.Compare(slices.Index(config.RatingSeverities, a.Severity), slices.Index(config.RatingSeverities, b.Severity)),
			cmp.Compare(b.Assets, a.Assets), strings.Compare(a.Title, b.Title), cmp.Compare(a.ID, b.ID))
	})
	out := []scanRow{}
	for _, is := range l {
		out = append(out, scanRowOf(is))
	}
	return listPage(a, out)
}

func readScanIssue(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if s.Store.DB() == nil {
		return "", store.ErrNoDB
	}
	if err := a.need("engagement"); err != nil {
		return "", err
	}
	ids, err := scanIDs(a, "issue", 1)
	if err != nil {
		return "", err
	}
	is, as, err := s.Store.ScanIssue(a.str("engagement"), ids[0], maxScanAssets, u)
	if err != nil {
		return "", err
	}
	tpl, _, err := s.Store.ScanTemplate(is)
	if err != nil {
		return "", err
	}
	out := struct {
		scanRow
		Template    string `json:"template,omitempty"`
		More        int    `json:"assets_more"`
		NotSeenMore *int   `json:"not_seen_more,omitempty"` // with not_seen only
	}{scanRow: scanRowOf(is), Template: tpl, More: max(is.Assets-len(as), 0)}
	t := &out.Theirs
	t.Description, t.Solution, t.Evidence, t.References, t.Assets = is.Description, is.Solution, is.Evidence, is.Refs, as
	missing, copied, err := s.Store.ScanNotSeen(a.str("engagement"), is, u)
	if err != nil {
		return "", err
	}
	if copied {
		shown := min(len(missing), maxScanAssets)
		more := len(missing) - shown
		t.NotSeen, out.NotSeenMore = append([]finding.Asset{}, missing[:shown]...), &more
	}
	return ok(out)
}

// scanIDs reads argument k: the ids of 1 to most issues with commas between
// them, each once.
func scanIDs(a args, k string, most int) ([]int64, error) {
	var out []int64
	for p := range strings.SplitSeq(a.str(k), ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		id, err := strconv.ParseInt(p, 10, 64)
		if err != nil || id <= 0 {
			return nil, invalid("%s: ids from list_scan_issues, not %q", k, p)
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
		if len(out) > most {
			if most == 1 {
				return nil, invalid("%s: one id at a time", k)
			}
			return nil, invalid("%s: at most %d issues at a time", k, most)
		}
	}
	if len(out) == 0 {
		return nil, invalid("missing argument %q", k)
	}
	return out, nil
}

// takenRow is what became of one issue: the finding or the lead, or why not.
type takenRow struct {
	Issue   string       `json:"issue"`
	OK      bool         `json:"ok"`
	Finding string       `json:"finding,omitempty"`
	Dir     string       `json:"dir,omitempty"`
	Lead    string       `json:"lead,omitempty"`
	Error   string       `json:"error,omitempty"`
	Theirs  *theirDetail `json:"untrusted,omitempty"` // the parser's words about a finding's file
}

// takenRows are the outcomes l of tool's call by u on eng. The store's reasons
// are its own words; those of a failure of the server go to the log only, and
// those about a finding file that does not parse are other people's, as in fail.
func (s *Server) takenRows(ctx context.Context, u config.User, tool, eng string, l []store.ScanTaken) []takenRow {
	out := []takenRow{}
	for _, t := range l {
		r := takenRow{Issue: strconv.FormatInt(t.ID, 10), OK: t.Err == nil}
		var d *workflow.Denied
		switch {
		case errors.As(t.Err, &d):
			r.Error = d.Reason
		case t.Err != nil:
			if r.Error = wording(t.Err); codeOf(t.Err) == "server_error" {
				s.log().Error("mcp: a scan issue is not taken", "req", logs.ReqID(ctx), "tool", tool, "user", u.Username, "eng", eng, "issue", t.ID, "err", t.Err)
			}
			if msg, detail, bad := unreadable(t.Err); bad {
				r.Error, r.Theirs = msg, &theirDetail{detail}
			}
		default:
			if _, isLead := store.ParseNoteID(t.Ref); isLead {
				r.Lead = t.Ref
			} else if t.Ref != "" {
				r.Finding, r.Dir = store.LogID(t.Ref), t.Ref
			}
		}
		out = append(out, r)
	}
	return out
}

// untaken adds to done, the outcomes of a run that err ended, those of ids it
// did not come to.
func untaken(ids []int64, done []store.ScanTaken, err error) []store.ScanTaken {
	for _, id := range ids {
		if !slices.ContainsFunc(done, func(t store.ScanTaken) bool { return t.ID == id }) {
			done = append(done, store.ScanTaken{ID: id, Err: err})
		}
	}
	return done
}

// failedRun is the failure of the server in a run that made nothing, nil for
// another run. It is the call's refusal: an idempotency key keeps no answer of
// it, so the same call can be tried again.
func failedRun(l []store.ScanTaken) error {
	var failed error
	for _, t := range l {
		switch {
		case t.Err == nil:
			return nil
		case failed == nil && codeOf(t.Err) == "server_error":
			failed = t.Err
		}
	}
	return failed
}

// takenRowsOf is the answer of take_scan_issues, skip_scan_issues and
// add_scan_assets.
type takenRowsOf struct {
	Items []takenRow `json:"items"`
}

func okTaken(rows []takenRow) (string, error) { return ok(takenRowsOf{rows}) }

// scanTargets are the targets of the audit rows of a call on the engagement
// target: each finding and lead that answer says was made, once; the engagement
// for issues that were skipped; none when nothing changed.
func scanTargets(target, answer string) []string {
	var made takenRowsOf
	json.Unmarshal([]byte(answer), &made)
	var out []string
	for _, r := range made.Items {
		at := target
		if id := r.Finding + r.Lead; id != "" && target != "" { // it has one of them
			at += "/" + id
		}
		if r.OK && !slices.Contains(out, at) {
			out = append(out, at)
		}
	}
	return out
}

func takeScanIssues(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if s.Store.DB() == nil {
		return "", store.ErrNoDB
	}
	if err := a.need("engagement", "issues", "as"); err != nil {
		return "", err
	}
	eng, as := a.str("engagement"), a.str("as")
	if !slices.Contains(scanMakes, as) {
		return "", invalid("unknown as %q; valid values: %s", as, strings.Join(scanMakes, ", "))
	}
	ids, err := scanIDs(a, "issues", store.MaxScanPick)
	if err != nil {
		return "", err
	}
	if slug, given := a["template"].(string); given {
		if as != "drafts" || len(ids) != 1 {
			return "", invalid("template is for one issue as drafts")
		}
		if err := s.pickTemplate(ctx, eng, ids[0], strings.TrimSpace(slug), u); err != nil {
			return "", err
		}
	}
	defer longWait(ctx)()
	var done []store.ScanTaken
	switch as {
	case "one":
		if len(ids) < 2 {
			return "", invalid("one takes at least two issues")
		}
		ref, err := s.Store.MergeScanIssues(eng, ids, u)
		if err != nil {
			return "", mergeRefusal(err)
		}
		for _, id := range ids {
			done = append(done, store.ScanTaken{ID: id, Ref: ref.Dir})
		}
	case "leads":
		done, err = s.Store.LeadScanIssues(eng, ids, u)
	default:
		done, err = s.Store.DraftScanIssues(eng, ids, u)
	}
	if err != nil {
		if len(done) == 0 {
			return "", err
		}
		// some are made: an error would say that none is
		done = untaken(ids, done, err)
	}
	rows := s.takenRows(ctx, u, "take_scan_issues", eng, done) // logs what failed
	if err := failedRun(done); err != nil {
		return "", err
	}
	return okTaken(rows)
}

// pickTemplate gives issue id the template slug, "" for none, unless it has it.
// One that no draft can be made of is left as it is: the run says why. The pick
// counts in every engagement, so a token that is limited to some changes none;
// and it stays when the draft fails, so it has its own audit row.
func (s *Server) pickTemplate(ctx context.Context, eng string, id int64, slug string, u config.User) error {
	is, _, err := s.Store.ScanIssue(eng, id, 1, u)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil
	case err != nil:
		return err
	case is.State != "new" && is.State != "skipped":
		return nil
	}
	if now, _, err := s.Store.ScanTemplate(is); err != nil || now == slug {
		return err
	}
	if tk, ok := tokenFrom(ctx); ok && tk.Restricted() {
		return refuse("not_allowed", "not allowed: this token is limited to some engagements, and a template counts in all of them; leave template out")
	}
	err = s.Store.LinkScanTemplate(eng, id, slug, u)
	switch {
	case errors.Is(err, store.ErrInvalidValue):
		return refuse("not_found", fmt.Sprintf("unknown template %q; see list_templates", slug))
	case err != nil:
		return err
	}
	if u.Token > 0 {
		s.auditRow(ctx, u, "take_scan_issues", eng)
	}
	return nil
}

// mergeRefusal names the issue that cannot be in one draft by its id; its
// title is the scanner's text.
func mergeRefusal(err error) error {
	var p *store.ScanPickError
	switch {
	case !errors.As(err, &p):
		return err
	case p.Title == "":
		return refuse("not_found", fmt.Sprintf("unknown issue %d", p.ID))
	}
	return refusal{code: "not_allowed", msg: fmt.Sprintf("issue %d: %s", p.ID, p.Reason), detail: p.Title}
}

func addScanAssets(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if s.Store.DB() == nil {
		return "", store.ErrNoDB
	}
	if err := a.need("engagement", "issues"); err != nil {
		return "", err
	}
	ids, err := scanIDs(a, "issues", store.MaxScanPick)
	if err != nil {
		return "", err
	}
	eng := a.str("engagement")
	// a lead gets a message: a token that may not comment leaves those out
	mute := &workflow.Denied{Reason: "this token may not " + actionLabel["comment"]}
	may := ids
	if tk, ok := tokenFrom(ctx); ok && !tk.Allows("comment") {
		may = nil
		for _, id := range ids {
			is, _, err := s.Store.ScanIssue(eng, id, 1, u)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return "", err
			}
			if is.State != "lead" {
				may = append(may, id)
			}
		}
		if len(may) == 0 {
			return "", mute
		}
	}
	defer longWait(ctx)()
	done, err := s.Store.AddScanAssets(eng, may, u)
	if err != nil {
		if len(done) == 0 {
			return "", err
		}
		done = untaken(may, done, err) // some have theirs, as in takeScanIssues
	}
	done = untaken(ids, done, mute)
	slices.SortStableFunc(done, func(a, b store.ScanTaken) int {
		return cmp.Compare(slices.Index(ids, a.ID), slices.Index(ids, b.ID))
	})
	rows := s.takenRows(ctx, u, "add_scan_assets", eng, done) // logs what failed
	if err := failedRun(done); err != nil {
		return "", err
	}
	return okTaken(rows)
}

func skipScanIssues(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if s.Store.DB() == nil {
		return "", store.ErrNoDB
	}
	if err := a.need("engagement", "issues"); err != nil {
		return "", err
	}
	ids, err := scanIDs(a, "issues", maxLimit)
	if err != nil {
		return "", err
	}
	unskip, _ := a["unskip"].(bool)
	eng := a.str("engagement")
	defer longWait(ctx)()
	done, err := s.Store.SkipScanIssues(eng, ids, !unskip)
	if err != nil {
		return "", err
	}
	return okTaken(s.takenRows(ctx, u, "skip_scan_issues", eng, done))
}
