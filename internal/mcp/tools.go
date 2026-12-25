package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/chat"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/logs"
	"github.com/abno525/yars/internal/refs"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

type args map[string]any

func (a args) str(k string) string {
	v, _ := a[k].(string)
	return v
}

func (a args) need(keys ...string) error {
	for _, k := range keys {
		if strings.TrimSpace(a.str(k)) == "" {
			return invalid("missing argument %q", k)
		}
	}
	return nil
}

// badType names the first required argument of t that is left out, or the
// first declared one whose JSON type is wrong (null included), so it is
// refused instead of read as "" or false. An empty string stays valid.
func (t tool) badType(a args) string {
	for _, p := range t.required {
		if _, ok := a[p.name]; !ok {
			return fmt.Sprintf("missing argument %q", p.name)
		}
	}
	for _, ps := range [][]param{t.required, t.optional} {
		for _, p := range ps {
			v, ok := a[p.name]
			if !ok {
				continue
			}
			_, isStr := v.(string)
			_, isNum := v.(float64) // a JSON number
			switch {
			case p.whole() && !isStr && !isNum:
				return fmt.Sprintf("argument %q must be a whole number", p.name)
			case !p.whole() && !isStr:
				return fmt.Sprintf("argument %q must be a string", p.name)
			}
		}
	}
	for _, p := range t.boolArgs {
		if v, ok := a[p.name]; ok {
			if _, isBool := v.(bool); !isBool {
				return fmt.Sprintf("argument %q must be a boolean", p.name)
			}
		}
	}
	return ""
}

type param struct{ name, desc string }

// whole reports whether p is a whole number: the paging arguments limit and
// cursor. Such an argument is taken as a JSON number or as its digits in a
// string (args.whole).
func (p param) whole() bool { return p.name == pLimit.name || p.name == pCursor.name }

// jsonType is p's type in the tool's schema and the catalogue. limit is an
// integer, so that a client sends a number; cursor stays a string there, as
// every answer's next is one (a number is taken too).
func (p param) jsonType() string {
	if p.name == pLimit.name {
		return "integer"
	}
	return "string"
}

// whole reads argument k as a whole number: a JSON number without a
// fraction, or its digits as a string. given is false when k is left out or
// empty; ok is false when what is given is no such number.
func (a args) whole(k string) (n int, given, ok bool) {
	switch v := a[k].(type) {
	case nil:
		return 0, false, true
	case string:
		if v == "" {
			return 0, false, true
		}
		n, err := strconv.Atoi(v)
		return n, true, err == nil
	case float64:
		if v != math.Trunc(v) || math.Abs(v) > 1<<31 {
			return 0, true, false
		}
		return int(v), true, true
	}
	return 0, true, false
}

type tool struct {
	name, desc string
	// action is what a scoped token needs to call the tool ("" = read);
	// also is a second action it needs too (fix_checks rewrites text: edit)
	action, also string
	// serverOnly: the tool needs the server's database (workflow, chat,
	// checks, notifications); on a local clone it answers ErrNoDB
	serverOnly bool
	// untrusted: the tool's answers carry other people's text, under keys
	// named "untrusted"; its descriptions end with theirNote
	untrusted bool
	// The tool's annotations in tools/list (readOnlyHint, destructiveHint,
	// openWorldHint), set by hand for each tool: a client may skip its
	// confirmation for a read-only tool, so none is derived from the token
	// action. readOnly: no call changes anything. destructive: a call
	// replaces or removes what is there (a tool that only adds says false,
	// since the protocol reads a missing hint as true). openWorld: a call can
	// send text to the AI provider or to a destination outside YARS.
	readOnly, destructive, openWorld bool
	// keyed: the tool takes idempotency_key (pKey), so a retry of a call
	// that wrote gets its answer again instead of writing twice (once)
	keyed    bool
	required []param
	optional []param
	boolArgs []param
	run      func(s *Server, ctx context.Context, u config.User, a args) (string, error)
	// simple is the tool's text in the simple workflow (nil: the same)
	simple *toolText
}

// toolText is a tool's text as the simple workflow words it: its
// description ("" keeps the tool's) and its parameters' by name (one left
// out keeps its own).
type toolText struct {
	desc   string
	params map[string]string
}

// in is t as workflow f words it: the simple workflow's text where t has
// one, else t itself.
func (t tool) in(f workflow.Flow) tool {
	if !f.Simple || t.simple == nil {
		return t
	}
	if t.simple.desc != "" {
		t.desc = t.simple.desc
	}
	reword := func(ps []param) []param {
		out := slices.Clone(ps) // the tool's own stay as they are
		for i, p := range out {
			if d, ok := t.simple.params[p.name]; ok {
				out[i].desc = d
			}
		}
		return out
	}
	t.required, t.optional, t.boolArgs = reword(t.required), reword(t.optional), reword(t.boolArgs)
	return t
}

// actionOf is the token action a call needs: the tool's, except that
// set_field on reviewers needs "reviewers", lint_finding with all=true
// (script and AI rules) needs "checks", take_scan_issues as leads needs
// "comment" as create_lead does, and the transition steps that pass a
// finding on need their own: submit "submit", clear (sign_off)
// "sign_off", approve and the simple workflow's complete "approve", and
// marking a finding reported (the delivery to the client) "export". Every
// other step (return, reopen, unreport, revert, withdraw, revise, take
// back) needs "status".
func actionOf(t tool, a args) string {
	if t.name == "set_field" && a.str("field") == "reviewers" {
		return "reviewers"
	}
	if all, _ := a["all"].(bool); t.name == "lint_finding" && all {
		return "checks"
	}
	if t.name == "take_scan_issues" && a.str("as") == "leads" {
		return "comment"
	}
	if act, ok := workflow.ParseAction(a.str("action")); t.name == "transition" && ok {
		switch act {
		case workflow.Report:
			return "export"
		case workflow.Submit:
			return "submit"
		case workflow.Clear:
			return "sign_off"
		case workflow.Approve, workflow.Complete:
			return "approve"
		}
	}
	if t.action == "" {
		return db.ScopeRead
	}
	return t.action
}

// actionIn is actionOf in workflow f. The simple workflow has no reviewers,
// nor a token action for them, for a submit or for a sign-off (Settings ›
// Tokens offers none): set_field on reviewers is an edit there, and submit
// and sign_off are status steps, which the store refuses.
func actionIn(f workflow.Flow, t tool, a args) string {
	act := actionOf(t, a)
	if (act == "reviewers" || act == "submit" || act == "sign_off") && !f.HasReviewers() {
		return t.action
	}
	return act
}

var actionLabel = map[string]string{"read": "read", "create": "create findings", "edit": "edit findings",
	"comment": "comment or resolve", "submit": "submit findings", "sign_off": "sign off findings", "approve": "approve findings",
	"status": "change status", "reviewers": "assign reviewers", "checks": "run checks", "export": "export",
	"engagements": "create engagements"}

// labelIn is a token action as a refusal names it in workflow f: approve
// is complete in the simple workflow.
func labelIn(f workflow.Flow, act string) string {
	if f.Simple && act == "approve" {
		return "complete findings"
	}
	return actionLabel[act]
}

func (t tool) schema() map[string]any {
	props := map[string]any{}
	var req []string
	for _, p := range t.required {
		props[p.name] = map[string]any{"type": p.jsonType(), "description": p.desc}
		req = append(req, p.name)
	}
	for _, p := range t.optional {
		props[p.name] = map[string]any{"type": p.jsonType(), "description": p.desc}
	}
	for _, p := range t.boolArgs {
		props[p.name] = map[string]any{"type": "boolean", "description": p.desc}
	}
	s := map[string]any{"type": "object", "properties": props}
	if len(req) > 0 {
		s["required"] = req
	}
	return s
}

// ParamDoc describes one argument of a tool.
type ParamDoc struct {
	Name, Type, Desc string
	Required         bool
}

// ToolDoc describes a tool for the developer docs: generated from the
// definitions below, so it can't drift. Action is the token action it needs
// ("read" for reading tools).
type ToolDoc struct {
	Name, Desc, Action string
	Also               string // a second action a token needs ("" = none)
	ServerOnly         bool
	Params             []ParamDoc
}

// Catalog lists the tools in the order tools/list returns them, as the
// standard workflow words them.
func Catalog() []ToolDoc { return CatalogFor(workflow.Flow{}) }

// CatalogFor lists the tools as tools/list returns them in workflow f.
func CatalogFor(f workflow.Flow) []ToolDoc {
	var out []ToolDoc
	for _, t := range tools {
		t = t.in(f)
		d := ToolDoc{Name: t.name, Desc: t.desc, Action: actionOf(t, args{}), Also: t.also, ServerOnly: t.serverOnly}
		for _, p := range t.required {
			d.Params = append(d.Params, ParamDoc{p.name, p.jsonType(), p.desc, true})
		}
		for _, p := range t.optional {
			d.Params = append(d.Params, ParamDoc{p.name, p.jsonType(), p.desc, false})
		}
		for _, p := range t.boolArgs {
			d.Params = append(d.Params, ParamDoc{p.name, "boolean", p.desc, false})
		}
		out = append(out, d)
	}
	return out
}

// ProtocolVersions are the MCP versions the server speaks, newest first.
func ProtocolVersions() []string { return slices.Clone(protocols) }

var (
	pEng     = param{"engagement", "engagement ID, e.g. 2026-11-acme-webapp"}
	pFinding = param{"finding", "finding ID (F-001) or directory name (F-001-sql-injection)"}
	pKey     = param{"idempotency_key", "a name of your own for this call (1 to 128 printable ASCII characters, no spaces): a retry with the same key and arguments gets the first answer and writes nothing more; kept per token for 24 hours, on the server only"}
)

// actionNames lists the actions transition takes in workflow f, as an
// unknown action's refusal names them: clear with its alias sign_off, and
// revert (the step back, by status) after unreport.
func actionNames(f workflow.Flow) string {
	var names []string
	for _, act := range f.Actions() {
		switch act {
		case workflow.Clear:
			names = append(names, "clear or sign_off")
		case workflow.Unreport:
			names = append(names, string(act), "revert")
		default:
			names = append(names, string(act))
		}
	}
	return strings.Join(names, ", ")
}

// missingBase is the refusal of a sign-off, an approval or a completion
// called without base, in workflow f's words: the argument and where its
// value comes from.
func missingBase(f workflow.Flow) string {
	if f.Simple {
		return `missing argument "base": call read_finding and pass its hash as base, so that you complete the version you read`
	}
	return `missing argument "base": call read_finding and pass its hash as base, so that you sign off or approve the version you read`
}

// explain turns store/workflow errors into messages for the assistant.
func explain(err error) string {
	var d *workflow.Denied
	var r refusal
	var field *store.FieldError
	switch {
	case errors.As(err, &r):
		return r.msg
	case errors.Is(err, store.ErrConflict): // a Denied too: a stale base, a race with an edit
		return "the finding changed since you read it; read_finding again and retry"
	case errors.Is(err, store.ErrBoardStale):
		return "the lead changed since you read it; read_lead again and retry"
	case errors.Is(err, store.ErrBoardLocked):
		return "not allowed: the lead is a finding now (read only)"
	case errors.As(err, &d):
		return "not allowed: " + d.Reason
	case errors.Is(err, store.ErrNotFound):
		return "not found"
	case errors.Is(err, store.ErrArchived):
		return "not allowed: " + store.ErrArchived.Error()
	case errors.As(err, &field) && field.Msg == "Required":
		return field.Field + ": " + field.Msg // the website says it at the field
	case errors.Is(err, store.ErrInvalidValue):
		// the store's words, as the website shows them
		return strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": ")
	}
	return err.Error()
}

var (
	findingID = regexp.MustCompile(`^F-\d+$`)
	// anyID is a finding id in any case, or its number alone ("f-7", "7")
	anyID = regexp.MustCompile(`^(?i:f-)?(\d+)$`)
	// folderNum is the number a folder name starts with (F-001-sqli: 1)
	folderNum = regexp.MustCompile(`^F-(\d+)(?:-|$)`)
)

// errAmbiguous: a finding id names more than one folder.
var errAmbiguous = errors.New("ambiguous")

// normalID turns "f-7", "F-7", "f-007" or "7" into "F-007" (at least three
// digits); other names (a folder name) are returned unchanged.
func normalID(s string) string {
	m := anyID.FindStringSubmatch(s)
	if m == nil {
		return s
	}
	n := strings.TrimLeft(m[1], "0")
	if len(n) > 9 { // no finding has such a number
		return s
	}
	k := 0
	fmt.Sscan(n, &k)
	return fmt.Sprintf("F-%03d", k)
}

// ambiguous names the folders an id could mean.
type ambiguous struct {
	id   string
	dirs []string
}

func (e ambiguous) Error() string {
	return fmt.Sprintf("%s names more than one finding folder (%s); use the folder name", e.id, strings.Join(e.dirs, ", "))
}

func (e ambiguous) Is(target error) bool { return target == errAmbiguous }

// resolve finds a finding by folder name or by ID (in any case, with or
// without its zeros). An ID names the folder called just that (as given or
// in its normal form), else every folder of that number and every finding
// whose front-matter ID it is (the index); more than one is ambiguous,
// never the first. Only the one found is read, so a finding that does not
// parse says why.
func (s *Server) resolve(eng, raw string) (store.FindingRef, error) {
	f := normalID(raw)
	if !store.ValidID(eng) || !store.ValidID(raw) || !store.ValidID(f) {
		return store.FindingRef{}, store.ErrNotFound
	}
	if !findingID.MatchString(f) {
		return s.Store.Finding(eng, f)
	}
	dirs, err := s.Store.FindingDirs(eng)
	if err != nil {
		return store.FindingRef{}, err
	}
	for _, name := range []string{raw, f} {
		if slices.Contains(dirs, name) {
			return s.Store.Finding(eng, name) // a folder called just that
		}
	}
	num := strings.TrimLeft(strings.TrimPrefix(f, "F-"), "0")
	hits := map[string]bool{}
	for _, d := range dirs {
		if m := folderNum.FindStringSubmatch(d); m != nil && strings.TrimLeft(m[1], "0") == num {
			hits[d] = true
		}
	}
	for _, d := range s.idFolders(eng, f) {
		hits[d] = true
	}
	found := slices.Sorted(maps.Keys(hits))
	switch len(found) {
	case 0:
		return store.FindingRef{}, store.ErrNotFound
	case 1:
		return s.Store.Finding(eng, found[0])
	}
	return store.FindingRef{}, ambiguous{id: f, dirs: found}
}

// idFolders are the folders of eng whose front-matter ID is f, in any form
// (the index's rows, withdrawn findings too).
func (s *Server) idFolders(eng, f string) []string {
	if s.Index == nil {
		return nil
	}
	var out []string
	for _, st := range []string{"", workflow.Withdrawn} {
		rows, err := s.Index.Rows(index.Query{EngID: eng, Status: st})
		if err != nil {
			continue
		}
		for _, r := range rows {
			if normalID(r.ID) == f {
				out = append(out, r.Dir)
			}
		}
	}
	return out
}

func (s *Server) ref(a args) (store.FindingRef, error) {
	if err := a.need("engagement", "finding"); err != nil {
		return store.FindingRef{}, err
	}
	return s.resolve(a.str("engagement"), a.str("finding"))
}

// statusUnknown is the status a finding has in the answers of yars mcp on a
// clone, which holds no workflow state. It is no status of a workflow: no
// filter takes it and get_config does not list it.
const statusUnknown = "unknown"

// onClone ends the description of the tools that give a status.
const onClone = " On a local clone (yars mcp) the status is unknown: workflow state is kept on the server."

// readFindingRest is what read_finding gives besides the workflow state, as
// both workflows word it. The numbers are maxOpenThreads and
// maxThreadReplies.
const readFindingRest = ", its front matter as fields (id, author, co_authors (they have the author's rights), found_by (who found it, when that is not the author alone: credit, no rights), severity, cvss_rating (the severity the vector gives), cvss, references (its CWE, OWASP and CVE IDs, each with kind, name and url when known; references_base for set_field); under untrusted: title, details, cvss_reasons, severity_reason (why the severity is not cvss_rating), references (text under the file's key that is no such ID), template_fields (the values its template's placeholders got), assets, template (only a text that is no template name)), template (the template it was made from: slug, version and commit it took, current_version and current_commit, updated (a later version changed something the finding took and nobody dismissed it) and dismissed (the version last dismissed on the website)), the file's hash (transition's base) and attachments_hash (transition's attachments_base), each section's name (under untrusted when the configuration does not name the section; pass it to update_section all the same), body and base hash for safe edits, the open chat threads (at most 20, the oldest first, each with its last 20 replies; an AI reply is marked ai; open_threads_more and replies_more count what is left out, and read_chat has all of it), style-rule violations, tracker (the Jira issues it was sent to, the latest first: destination, key, url, category (new, indeterminate, done, unknown, or notfound: the issue is gone or not visible to the server), read (when the server read it) and, under untrusted, status; it says nothing about the finding's own status), and allowed_actions: every action of the status with whether you may take it now (enabled), why not (reason) and what it needs (needs: reason or base). Workflow state is not in finding.md; raw=true adds the file as it is (untrusted.finding_md)." + onClone + " There the rest of the state, the open threads, can_edit and allowed_actions are not known either: they read as for a new draft. Only state.retest_result is there: it is in the file. Which finding a retest's copy came from is known on the server only. So is template.dismissed, and template.updated counts no dismissal there. tracker is empty there." + theirNote

// retestOutcome is how a finished retest of a finding ended: the copy and its
// result.
type retestOutcome struct {
	Engagement string `json:"engagement"`
	Finding    string `json:"finding"`
	Result     string `json:"result"`
}

// outcomeOf is the outcome of ref's latest finished retest among those that u
// can see with the call's token; nil without one, and on a clone, which does
// not know which findings are copies.
func (s *Server) outcomeOf(ctx context.Context, u config.User, ref store.FindingRef) (*retestOutcome, error) {
	if s.Store.DB() == nil {
		return nil, nil
	}
	vis, err := s.visible(ctx, u)
	if err != nil {
		return nil, err
	}
	all, err := s.Index.Outcomes(ref.EngID, vis)
	if err != nil {
		return nil, err
	}
	o, ok := all[ref.F.Meta.ID]
	if !ok {
		return nil, nil
	}
	return &retestOutcome{Engagement: o.EngID, Finding: o.ID, Result: o.Result}, nil
}

// trackerIssue is a Jira issue a finding was sent to, and the status it had
// when the server read it last (Read). Its key passed the form of one and the
// category is a word of YARS; the status is a name people gave in Jira.
type trackerIssue struct {
	Destination string         `json:"destination"`
	Key         string         `json:"key"`
	URL         string         `json:"url"`
	Category    string         `json:"category,omitempty"`
	Read        string         `json:"read,omitempty"`
	Theirs      *trackerStatus `json:"untrusted,omitempty"`
}

type trackerStatus struct {
	Status string `json:"status"`
}

// trackersOf are ref's Jira issues, the one sent to last first; none on a
// clone, which does not know them.
func (s *Server) trackersOf(ref store.FindingRef) ([]trackerIssue, error) {
	out := []trackerIssue{}
	d := s.Store.DB()
	if d == nil {
		return out, nil
	}
	l, err := d.Trackers(ref.EngID, ref.F.Meta.ID)
	for _, rm := range l {
		if !export.IsIssueKey(rm.RemoteID) {
			continue // a Confluence page
		}
		x := trackerIssue{Destination: rm.Destination, Key: rm.RemoteID, URL: rm.URL, Category: rm.StatusCat, Read: rm.StatusRead}
		if rm.Status != "" {
			x.Theirs = &trackerStatus{rm.Status}
		}
		out = append(out, x)
	}
	return out, err
}

// tools are every tool, in the order tools/list gives them.
var tools = slices.Concat(coreTools, readingTools, writingTools, findingActs, engagementTools, reportTools, coverageTools, diffTools, boardTools, scanTools, exportTools, searchTools)

var coreTools = []tool{
	{name: "list_engagements", readOnly: true, untrusted: true, desc: "List the engagements you work on (pentests and retests). Archived engagements are read only." + theirNote,
		optional: []param{pLimit, pCursor},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			es, err := s.Store.ListEngagements()
			if err != nil {
				return "", err
			}
			vis, err := s.Store.Visible(u)
			if err != nil {
				return "", err
			}
			tk, hasTok := tokenFrom(ctx)
			type eng struct {
				ID       string `json:"id"`
				Type     string `json:"type"`
				Source   string `json:"source,omitempty"`
				Archived bool   `json:"archived,omitempty"`
				Theirs   struct {
					Name   string `json:"name"`
					Client string `json:"client,omitempty"`
				} `json:"untrusted"`
			}
			out := []eng{}
			for _, e := range es {
				if (vis != nil && !vis[e.ID]) || (hasTok && !tk.AllowsEng(e.ID)) {
					continue
				}
				x := eng{ID: e.ID, Type: e.Type, Source: e.Source, Archived: e.Archived}
				x.Theirs.Name, x.Theirs.Client = e.Name, e.Client
				out = append(out, x)
			}
			return listPage(a, out)
		}},
	{name: "list_findings", readOnly: true, untrusted: true, desc: "List the findings of an engagement, optionally filtered by status, severity or finder or searched (q), most severe first, a page at a time." + onClone + " The status filter is refused there, and withdrawn findings are in the list." + theirNote,
		required: []param{pEng}, optional: []param{{"status", "one of draft, verification, complete, reported, withdrawn (withdrawn findings are listed only with this filter)"}, {"severity", "one of the configured severities (by default critical, high, medium, low, info)"},
			{"q", "search: the findings whose ID (as written: F-002), title, an asset's host or URL, or CWE, OWASP or CVE ID holds this text, in any case"},
			{"found_by", "a username: the findings this person found; one without found_by was found by its author"}, pLimit, pCursor},
		simple: &toolText{params: map[string]string{"status": "one of draft, complete, reported, withdrawn (withdrawn findings are listed only with this filter)"}},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			if err := a.need("engagement"); err != nil {
				return "", err
			}
			// an unknown filter is refused with the valid values, not
			// answered with an empty list
			if st, valid := a.str("status"), s.flow().AllStatuses(); st != "" && !slices.Contains(valid, st) {
				return "", invalid("unknown status %q; valid statuses: %s", st, strings.Join(valid, ", "))
			}
			if sev, valid := a.str("severity"), s.conf().Severities; sev != "" && !slices.Contains(valid, sev) {
				return "", invalid("unknown severity %q; valid severities: %s", sev, strings.Join(valid, ", "))
			}
			if _, err := s.Store.Engagement(a.str("engagement")); err != nil {
				return "", err
			}
			// a clone holds no workflow state: no status to filter by (the
			// store reads every finding there as a draft, so that it can be
			// edited; that is not the finding's status)
			clone := s.Store.DB() == nil
			if clone && a.str("status") != "" {
				return "", store.ErrNoDB
			}
			rows, err := s.Index.Rows(index.Query{EngID: a.str("engagement"), Status: a.str("status"), Severity: a.str("severity"), Finder: strings.TrimSpace(a.str("found_by")), Text: strings.TrimSpace(a.str("q")), Sort: "severity"})
			if err != nil {
				return "", err
			}
			type row struct {
				ID           string   `json:"id"`
				Dir          string   `json:"dir"`
				Status       string   `json:"status"`
				Severity     string   `json:"severity,omitempty"`
				Score        string   `json:"cvss_score,omitempty"`
				Author       string   `json:"author"`
				CoAuthors    []string `json:"co_authors,omitempty"` // usernames only
				FoundBy      []string `json:"found_by,omitempty"`   // the same
				Reviewers    []string `json:"reviewers,omitempty"`
				OpenThreads  int      `json:"open_threads,omitempty"`
				RetestResult string   `json:"retest_result,omitempty"`
				WithdrawType string   `json:"withdraw_type,omitempty"`
				Theirs       struct {
					Title string `json:"title"`
				} `json:"untrusted"`
			}
			out := []row{}
			for _, r := range rows {
				x := row{ID: r.ID, Dir: r.Dir, Status: r.Status, Severity: r.Severity, Score: r.Score, Author: r.Author, CoAuthors: r.CoAuthors, FoundBy: r.Finders, Reviewers: r.Reviewers,
					OpenThreads: r.OpenThreads, RetestResult: r.RetestResult}
				x.Theirs.Title = r.Title
				if r.Meta.Withdrawn != nil {
					x.WithdrawType = r.Meta.Withdrawn.Type
				}
				if clone {
					x.Status = statusUnknown
				}
				out = append(out, x)
			}
			return listPage(a, out)
		}},
	{name: "read_finding", readOnly: true, untrusted: true, desc: "Read one finding: its workflow state (status, reviewers, clearances, return reason, retest, and retest_outcome: how its latest finished retest ended, when you can open that retest)" + readFindingRest,
		required: []param{pEng, pFinding},
		boolArgs: []param{{"raw", "also give the file as it is (YAML front matter + ## sections) as untrusted.finding_md; the sections and fields already hold its text"}},
		simple:   &toolText{desc: "Read one finding: its workflow state (status, withdrawal, retest, and retest_outcome: how its latest finished retest ended, when you can open that retest)" + readFindingRest},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			// other people's text is under "untrusted", in the object it
			// belongs to (untrusted.go)
			// a section's name is outside when the configuration names it,
			// else under "untrusted" (sectionOf); so is a thread's section
			type sec struct {
				Name   string `json:"name,omitempty"`
				Base   string `json:"base"`
				Theirs struct {
					Name string `json:"name,omitempty"`
					Body string `json:"body"`
				} `json:"untrusted"`
			}
			type msg struct {
				User    string    `json:"user"`
				AI      bool      `json:"ai,omitempty"`      // the AI wrote it for user (Fix with AI)
				Deleted bool      `json:"deleted,omitempty"` // taken back: no text
				Theirs  theirText `json:"untrusted"`
			}
			type thread struct {
				ID      string      `json:"id"`
				User    string      `json:"user"`
				Section string      `json:"section,omitempty"`
				Deleted bool        `json:"deleted,omitempty"`
				Theirs  theirThread `json:"untrusted"`
				Replies []msg       `json:"replies"`      // the last maxThreadReplies
				More    int         `json:"replies_more"` // earlier replies left out
			}
			type state struct {
				Status       string           `json:"status"`
				Reviewers    []string         `json:"reviewers"`
				ClearedBy    []string         `json:"cleared_by"`
				Returned     *theirReason     `json:"returned,omitempty"`
				Withdrawn    *theirWithdrawal `json:"withdrawn,omitempty"`
				RetestSource string           `json:"retest_source,omitempty"`
				RetestResult string           `json:"retest_result,omitempty"`
				Outcome      *retestOutcome   `json:"retest_outcome,omitempty"` // of its latest finished retest
			}
			// the front matter as fields: the sections carry the text, so the
			// raw file (finding_md) comes only when asked for (raw)
			type theirs struct {
				Title     string            `json:"title"`
				Details   map[string]string `json:"details"`
				Reasons   map[string]string `json:"cvss_reasons"`
				SevReason string            `json:"severity_reason,omitempty"` // only for an override
				Assets    []finding.Asset   `json:"assets"`
				Refs      []string          `json:"references,omitempty"` // what is no ID
				Template  string            `json:"template,omitempty"`   // one that is no template name
				Fields    map[string]string `json:"template_fields,omitempty"`
				Markdown  string            `json:"finding_md,omitempty"`
			}
			m := ref.F.Meta
			rating, over := store.Override(m)
			st := state{Status: m.Status, Reviewers: append([]string{}, m.Reviewers...), ClearedBy: append([]string{}, m.ClearedBy...),
				Returned: reasonOf(m.Returned), Withdrawn: withdrawalOf(m.Withdrawn)}
			clone := s.Store.DB() == nil
			if m.Retest != nil {
				st.RetestSource = m.Retest.Source
			}
			copied := m.Retest != nil || clone // a clone does not know which are copies
			if copied {
				st.RetestResult = m.Result()
			}
			if st.Outcome, err = s.outcomeOf(ctx, u, ref); err != nil {
				// left out: the finding is read all the same
				s.log().Error("mcp: a finding's retest outcome is not read", "req", logs.ReqID(ctx), "tool", "read_finding", "user", u.Username,
					"eng", ref.EngID, "finding", store.LogID(ref.Dir), "err", err)
			}
			assets := append([]finding.Asset{}, m.Assets...)
			for i := range assets {
				r := assets[i].Outcome()
				if !copied {
					r = ""
				}
				assets[i].Result = r
			}
			known, other := store.ReferencesOf(m)
			if clone {
				// a clone: the status is the server's to say. The answer only:
				// the workflow's checks and the store never see this word
				st.Status = statusUnknown
			}
			out := struct {
				Engagement  string             `json:"engagement"`
				Dir         string             `json:"dir"`
				ID          string             `json:"id"`
				Author      string             `json:"author"`
				CoAuthors   []string           `json:"co_authors,omitempty"` // usernames only
				FoundBy     []string           `json:"found_by,omitempty"`   // the same
				Severity    string             `json:"severity"`
				Rating      string             `json:"cvss_rating,omitempty"` // the severity of a valid vector
				CVSS        string             `json:"cvss"`
				Refs        []refs.Ref         `json:"references"` // of a known form, with YARS's own names: not people's text
				Template    *madeFrom          `json:"template,omitempty"`
				State       state              `json:"state"`
				Hash        string             `json:"hash"`             // the file's as stored, its full SHA-256: transition's base
				Files       string             `json:"attachments_hash"` // the attachments' as they are: transition's attachments_base
				Sections    []sec              `json:"sections"`
				CVSSBase    string             `json:"cvss_base"`
				DetailsBase string             `json:"details_base"`
				Bases       map[string]string  `json:"field_bases"`
				AssetsBase  string             `json:"assets_base"`
				RefsBase    string             `json:"references_base"`
				CanEdit     bool               `json:"can_edit"`
				Threads     []thread           `json:"open_threads"`      // the first maxOpenThreads
				ThreadsMore int                `json:"open_threads_more"` // open threads left out
				Violations  []violation        `json:"violations"`
				Allowed     []workflow.Allowed `json:"allowed_actions"`
				Tracker     []trackerIssue     `json:"tracker"`
				Theirs      theirs             `json:"untrusted"`
			}{Engagement: ref.EngID, Dir: ref.Dir, ID: m.ID, Author: m.Author, CoAuthors: m.CoAuthorNames(), FoundBy: m.FinderNames(), Severity: m.Severity, Rating: rating, CVSS: m.CVSS,
				Refs: append([]refs.Ref{}, known...), RefsBase: store.ReferencesHash(m), State: st, Hash: ref.Full, CVSSBase: store.CVSSHash(ref.F.Meta),
				DetailsBase: store.DetailsHash(ref.F.Meta), AssetsBase: store.AssetsHash(ref.F.Meta),
				CanEdit: workflow.CanEdit(u, ref.F.Meta), Threads: []thread{}, Violations: []violation{}, Bases: s.fieldBases(ref.F.Meta),
				Theirs: theirs{Title: m.Title, Details: map[string]string{}, Reasons: map[string]string{}, Assets: assets, Refs: other}}
			maps.Copy(out.Theirs.Details, m.Details)
			maps.Copy(out.Theirs.Reasons, m.CVSSReasons)
			out.Theirs.Fields, _ = store.TemplateFields(m.Extra[store.TemplateFieldsKey])
			if over {
				out.Theirs.SevReason = store.CleanSeverityReason(m.SeverityReason)
			}
			if out.Template, out.Theirs.Template, err = s.templateOf(ref); err != nil {
				// left out: the finding is read all the same
				s.log().Error("mcp: the finding's template is not read", "req", logs.ReqID(ctx), "tool", "read_finding", "user", u.Username,
					"eng", ref.EngID, "finding", store.LogID(ref.Dir), "err", err)
			}
			if out.Tracker, err = s.trackersOf(ref); err != nil {
				// left out: the finding is read all the same
				s.log().Error("mcp: the finding's Jira issues are not read", "req", logs.ReqID(ctx), "tool", "read_finding", "user", u.Username,
					"eng", ref.EngID, "finding", store.LogID(ref.Dir), "err", err)
			}
			if raw, _ := a["raw"].(bool); raw {
				out.Theirs.Markdown = string(ref.F.Bytes())
			}
			// the group bases carry each row's own: sent again with every
			// edit, each is checked against its row only
			out.DetailsBase = rowsToken(out.Bases, "details.")
			out.CVSSBase = rowsToken(out.Bases, "cvss")
			if out.Files, err = s.Store.AttachmentsHash(ref.EngID, ref.Dir); err != nil {
				return "", err
			}
			if e, err := s.Store.Engagement(ref.EngID); err != nil || e.Archived {
				out.CanEdit = false // every write is refused while archived
			}
			if tk, ok := tokenFrom(ctx); ok && !tk.Allows("edit") {
				out.CanEdit = false // the token may not edit, whatever the account may
			}
			for _, sct := range ref.F.Sections {
				x := sec{Base: store.BodyHash(sct.Body)}
				x.Name, x.Theirs.Name = s.sectionOf(sct.Name)
				x.Theirs.Body = sct.Body
				out.Sections = append(out.Sections, x)
			}
			out.Allowed = s.allowedActions(ctx, u, ref)
			// a chat that cannot be read fails the call: an empty list would
			// say that nobody objects (nil on a clone: the chat is the server's)
			msgs, err := s.Store.ChatOf(ref)
			if err != nil {
				return "", err
			}
			for _, it := range chat.Timeline(msgs) {
				if it.Thread == nil || it.Thread.Resolved {
					continue
				}
				if len(out.Threads) == maxOpenThreads {
					out.ThreadsMore++
					continue
				}
				t := it.Thread
				th := thread{ID: t.Root.ID, User: t.Root.User, Deleted: t.Root.Deleted, Theirs: theirThread{Text: t.Root.Text}, Replies: []msg{}}
				th.Section, th.Theirs.Section = s.sectionOf(t.Root.Section)
				replies := t.Replies
				if th.More = len(replies) - maxThreadReplies; th.More > 0 {
					replies = replies[th.More:]
				} else {
					th.More = 0
				}
				for _, r := range replies {
					th.Replies = append(th.Replies, msg{User: r.User, AI: r.Kind == chat.KindAI, Deleted: r.Deleted, Theirs: theirText{r.Text}})
				}
				out.Threads = append(out.Threads, th)
			}
			if s.Rules != nil {
				for _, v := range s.Rules.Lint(ctx, ref.F, rules.Fast) {
					out.Violations = append(out.Violations, violationOf(v))
				}
			}
			return ok(out)
		}},
	{name: "list_templates", readOnly: true, untrusted: true, desc: "List the finding templates (.yars/templates): slug, title, severity, version (the newest one's number) and how many findings were made from each. Pass a slug to create_finding as template." + theirNote,
		optional: []param{pLimit, pCursor},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ts, err := s.Store.Templates()
			if err != nil {
				return "", err
			}
			uses, err := s.Index.TemplateUse()
			if err != nil {
				return "", err
			}
			hs, err := s.Store.TemplateHistories()
			if err != nil {
				return "", err
			}
			type tpl struct {
				Slug     string `json:"slug"`
				Version  int    `json:"version,omitempty"`
				Severity string `json:"severity,omitempty"`
				CVSS     string `json:"cvss,omitempty"`
				Uses     int    `json:"uses"`
				Theirs   struct {
					Title string `json:"title"`
				} `json:"untrusted"`
			}
			out := []tpl{}
			for _, t := range ts {
				m := t.F.Meta
				// the severity a finding made from it gets
				x := tpl{Slug: t.Slug, Version: len(hs[t.Slug]), Severity: cvss.Derive(m.CVSS, m.Severity), CVSS: m.CVSS, Uses: uses[t.Slug]}
				x.Theirs.Title = m.Title
				out = append(out, x)
			}
			return listPage(a, out)
		}},
	{name: "create_finding", action: "create", keyed: true, desc: "Create a new draft finding in an engagement, empty or from a template (its sections, severity, CVSS, details and references). The template's placeholders are filled once: {{host}} and {{url}} from host and url, which are the finding's first affected asset too, {{client}}, {{engagement}} and {{title}} from the engagement and the title. One without a value stays in the text and must be replaced there before the finding can go on from draft (allowed_actions of read_finding names it). On a local clone (yars mcp) the template is taken as last committed there, without edits that are not committed. Pass idempotency_key so that a retry after a lost answer makes no second finding.",
		required: []param{pEng, {"title", "finding title"}}, optional: []param{{"template", "template slug from list_templates"}, {"host", "affected host, for {{host}} (with template only)"}, {"url", "affected URL with its scheme, for {{url}} (with template only)"}, {"found_by", "comma-separated usernames of who found it, when that is not you alone"}, pKey},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			if err := a.need("engagement", "title"); err != nil {
				return "", err
			}
			var ref store.FindingRef
			var err error
			fill, finders := store.TemplateFill{Host: a.str("host"), URL: a.str("url")}, usernames(a.str("found_by"))
			if slug := a.str("template"); slug != "" {
				ref, err = s.Store.CreateFindingFound(a.str("engagement"), a.str("title"), slug, fill, finders, u.GitAuthor())
				var sec *store.SectionError
				if errors.As(err, &sec) && !s.ownSection(sec.Name) { // a pushed template's heading
					return "", refusal{"invalid", store.ErrInvalidBody.Error() + ": " + sec.Err.Error(), sec.Name}
				}
				if errors.Is(err, store.ErrNotFound) {
					if _, eerr := s.Store.Engagement(a.str("engagement")); eerr == nil {
						return "", refuse("not_found", fmt.Sprintf("unknown template %q; see list_templates", slug))
					}
				}
			} else if fill != (store.TemplateFill{}) {
				return "", refuse("invalid", "host and url need template")
			} else {
				ref, err = s.Store.CreateFindingFound(a.str("engagement"), a.str("title"), "", fill, finders, u.GitAuthor())
			}
			if err != nil {
				return "", err
			}
			note := ""
			if ref.LocalNumber {
				note = "the server gave no number: another person may take this one; the push tells"
			}
			return ok(struct {
				ID   string `json:"id"`
				Dir  string `json:"dir"`
				Note string `json:"note,omitempty"`
			}{ref.F.Meta.ID, ref.Dir, note})
		}},
	{name: "update_section", action: "edit", destructive: true, desc: "Replace the Markdown body of one ## section. Pass base (from read_finding) to refuse the edit if the section changed since you read it. Use ### or deeper headings inside the body.",
		required: []param{pEng, pFinding, {"section", "section name, e.g. Impact"}, {"body", "new Markdown body"}},
		optional: []param{{"base", "section base hash from read_finding"}},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			if err := a.need("section"); err != nil {
				return "", err
			}
			// same rule as the web: a configured section or one already in the file
			own := s.conf().Sections
			var theirs []string // a pushed file's headings
			for _, sct := range ref.F.Sections {
				if !slices.Contains(own, sct.Name) && !slices.Contains(theirs, sct.Name) {
					theirs = append(theirs, sct.Name)
				}
			}
			if sec := a.str("section"); !slices.Contains(own, sec) && !slices.Contains(theirs, sec) {
				return "", refusal{"invalid", fmt.Sprintf("unknown section %q; valid sections: %s", sec, strings.Join(own, ", ")), strings.Join(theirs, "\n")}
			}
			if err := s.Store.UpdateSection(ref.EngID, ref.Dir, a.str("section"), a.str("body"), a.str("base"), u); err != nil {
				return "", err
			}
			return okMsg("updated " + a.str("section"))
		}},
	{name: "set_field", action: "edit", destructive: true, desc: "Set a field: title, severity (with a CVSS vector: a severity other than its rating needs reason, the rating itself removes the override), cvss (a base vector in cvss_version of get_config, or in the version the finding's vector has; empty to clear; a metric whose value changes loses its cvss_reason, and clearing removes every reason; a changed rating removes a severity override), cvss_reason.<METRIC> (a reason for any metric, required for a non-standard value, e.g. cvss_reason.AC), details.<Row> (details table, e.g. details.Location), reviewers (comma-separated usernames; replaces the whole list, so a reviewer who is not the author, a director or a lead must include the current names and cannot add themselves; with base, the list's field_bases entry, it is refused when the list changed since, so nobody added meanwhile is dropped), co_authors (comma-separated usernames; replaces the whole list, empty to clear; the author, a director or a lead, in draft or verification; a co-author has the author's rights and cannot review), found_by (comma-separated usernames of who found it, enabled accounts, on the team or not; replaces the whole list, empty to clear: then the author found it; the author, a director or a lead, in draft or verification; credit only, no rights), retest_result (fixed | partially_fixed | not_fixed | risk_accepted | not_retested), assets (the whole affected-asset list as JSON: [{\"host\":\"app.example\",\"url\":\"https://app.example/x\",\"port\":\"443\",\"note\":\"…\"}], [] to clear; only in a retest's copy an asset may also have \"result\", one of the values of retest_result; an asset sent without it has none), references (the whole list of CWE, OWASP and CVE IDs as JSON: [\"CWE-89\",\"A03:2021\",\"CVE-2024-3094\"], [] to clear). Use transition for status.",
		required: []param{pEng, pFinding, {"field", "field name"}, {"value", "new value"}},
		optional: []param{{"base", "the field's entry in field_bases from read_finding (title, severity, co_authors, found_by, retest_result, details.*, cvss, cvss_reason.*: refused only if that one field changed since; each of these set_field answers gives the field's new base; after cvss, one base for the vector, every reason and the severity), or cvss_base, details_base, assets_base (assets) or references_base (references); refuses the edit if it changed since you read it"},
			{"reason", "severity only: why it differs from the CVSS rating; required then"}},
		simple: &toolText{desc: "Set a field: title, severity (with a CVSS vector: a severity other than its rating needs reason, the rating itself removes the override), cvss (a base vector in cvss_version of get_config, or in the version the finding's vector has; empty to clear; a metric whose value changes loses its cvss_reason, and clearing removes every reason; a changed rating removes a severity override), cvss_reason.<METRIC> (a reason for any metric, required for a non-standard value, e.g. cvss_reason.AC), details.<Row> (details table, e.g. details.Location), co_authors (comma-separated usernames; replaces the whole list, empty to clear; only in draft), found_by (comma-separated usernames of who found it, enabled accounts; replaces the whole list, empty to clear: then the author found it; only in draft; credit only), retest_result (fixed | partially_fixed | not_fixed | risk_accepted | not_retested), assets (the whole affected-asset list as JSON: [{\"host\":\"app.example\",\"url\":\"https://app.example/x\",\"port\":\"443\",\"note\":\"…\"}], [] to clear; only in a retest's copy an asset may also have \"result\", one of the values of retest_result; an asset sent without it has none), references (the whole list of CWE, OWASP and CVE IDs as JSON: [\"CWE-89\",\"A03:2021\",\"CVE-2024-3094\"], [] to clear). Use transition for status."},
		run:    setField},
	{name: "transition", action: "status", destructive: true, serverOnly: true, desc: "Move a finding through the workflow: submit (draft→verification), return (verification→draft, needs reason), clear or sign_off (an assigned reviewer or a director; a director also on their own finding), approve (a director or a lead of the engagement, after a sign-off by an assigned reviewer other than them; an author of the finding needs one from a reviewer who is no author: verification→complete), reopen (author or director: complete→verification, needs reason), report (author or director: complete→reported), unreport (author or director: reported→complete, needs reason; the approval stays), revert (the step back from where the finding is: reopen or unreport), withdraw (author while draft or verification, director also when complete or reported; needs reason and withdraw_type; takes it out of the report), revise (author or director: withdrawn→draft), take_back (author or director: verification→draft, no reason; sign-offs start over). A lead of the engagement may do what a director may. The statuses are draft, verification, complete, reported, withdrawn. clear, sign_off and approve need base, the hash from read_finding: they are refused without it, and when the finding changed since you read it. With attachments_base (read_finding's attachments_hash) they are refused when an attachment changed since, too." + confirmNote,
		required: []param{pEng, pFinding, {"action", "submit | return | clear | sign_off | approve | reopen | report | unreport | revert | withdraw | revise | take_back"}},
		optional: []param{{"reason", "required for return, withdraw, reopen, unreport and revert"},
			{"base", "the hash from read_finding: required for clear, sign_off and approve, which are refused if the finding changed since you read it (other actions ignore it)"},
			{"attachments_base", "attachments_hash from read_finding: clear, sign_off and approve are refused if an attachment was added, replaced or removed since you read it (other actions ignore it)"},
			{"withdraw_type", "required for withdraw: duplicate | false_positive | out_of_scope | risk_accepted | not_reproducible | other (other actions ignore it)"},
			{"duplicate_of", "required for withdraw as duplicate: the ID of the other finding of this engagement, which is not withdrawn (other actions ignore it)"}},
		simple: &toolText{desc: "Move a finding through the simple workflow, draft → complete → reported: complete (draft→complete), reopen (complete→draft, needs reason), report (complete→reported), unreport (reported→complete, needs reason; the completion stays), revert (the step back from where the finding is: reopen or unreport), withdraw (from draft, complete or reported; needs reason and withdraw_type; takes it out of the report), revise (withdrawn→draft). The statuses are draft, complete, reported, withdrawn. complete needs base, the hash from read_finding: it is refused without it, and when the finding changed since you read it. With attachments_base (read_finding's attachments_hash) it is refused when an attachment changed since, too." + confirmNote,
			params: map[string]string{"action": "complete | reopen | report | unreport | revert | withdraw | revise",
				"reason":           "required for withdraw, reopen, unreport and revert",
				"base":             "the hash from read_finding: required for complete, which is refused if the finding changed since you read it (other actions ignore it)",
				"attachments_base": "attachments_hash from read_finding: complete is refused if an attachment was added, replaced or removed since you read it (other actions ignore it)"}},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			f := s.flow()
			act, ok := workflow.ParseAction(a.str("action"))
			if from, _ := f.Target(act); ok && from == nil && !f.Simple {
				// complete, the simple workflow's: unknown in the standard one,
				// as before it came. The simple workflow refuses the standard
				// one's steps by name (Check: not part of the simple workflow).
				ok = false
			}
			if !ok && strings.EqualFold(strings.TrimSpace(a.str("action")), "revert") {
				// the step back from the finding's status
				if act, ok = workflow.RevertOf(ref.F.Meta.Status); !ok {
					// as reopen or unreport on that status: not allowed
					return "", refuse("not_allowed", "nothing to revert: the finding is "+ref.F.Meta.Status)
				}
			}
			if !ok {
				return "", invalid("unknown action (%s)", actionNames(f))
			}
			// who may take an action is the workflow's (the store asks it), as
			// on the website: an agent follows its account's rules.
			// A missing reason is a missing argument, once the role and the
			// status allow the action and nothing else refuses it first (a
			// clone, the archive: the store's own refusals come then)
			may := f.Check(u, ref.F.Meta, act) == nil && s.Store.DB() != nil && !s.Store.Archived(ref.EngID)
			if workflow.NeedsReason(act) && strings.TrimSpace(a.str("reason")) == "" && may {
				what := map[workflow.Action]string{workflow.Return: "return", workflow.Withdraw: "withdraw"}[act]
				if what == "" {
					what = "revert"
				}
				return "", refuse("invalid", "a reason is required to "+what+" a finding")
			}
			if act == workflow.Withdraw {
				// withdraw_type and duplicate_of are arguments as the reason is.
				// The other finding is named as finding is; what is wrong with
				// it, but for an ID of two folders, the store says
				as := store.WithdrawAs{Type: a.str("withdraw_type"), DuplicateOf: a.str("duplicate_of")}
				if may {
					var d *workflow.Denied
					if errors.As(as.Check(), &d) {
						return "", refuse("invalid", d.Reason)
					}
					if as.DuplicateOf != "" {
						other, err := s.resolve(ref.EngID, strings.TrimSpace(as.DuplicateOf))
						if errors.Is(err, errAmbiguous) {
							return "", err
						}
						if err == nil {
							as.DuplicateOf = other.Dir
						}
					}
				}
				if err := s.Store.Withdraw(ref.EngID, ref.Dir, as, a.str("reason"), u, nil); err != nil {
					return "", err
				}
				return okMsg("withdraw done; status is now " + workflow.Withdrawn)
			}
			// base: the version read, as the website's page sends it (kept for
			// a sign-off, an approval or a completion only). Such a step
			// without it would sign a version nobody named, so it never
			// reaches the store: what refuses the step anyway is said first,
			// in the store's order, then the missing argument
			base := strings.TrimSpace(a.str("base"))
			if store.SignsOff(act) && base == "" {
				switch err := f.Check(u, ref.F.Meta, act); {
				case s.Store.DB() == nil:
					return "", store.ErrNoDB
				case s.Store.Archived(ref.EngID):
					return "", store.ErrArchived
				case err != nil:
					return "", err
				}
				return "", refuse("invalid", missingBase(f))
			}
			// attachments_base: the attachments as read (not compared when
			// left out)
			if err := s.Store.TransitionSeen(ref.EngID, ref.Dir, act, a.str("reason"), base, strings.TrimSpace(a.str("attachments_base")), u); err != nil {
				return "", err
			}
			_, to := f.Target(act)
			return okMsg(string(act) + " done; status is now " + to)
		}},
	{name: "add_chat_message", action: "comment", serverOnly: true, keyed: true, desc: "Post a message in the finding's chat, optionally about a section or as a reply to a thread. @name mentions notify that person; the answer's not_notified lists the names that got no notice (no such account on the team). Pass idempotency_key so that a retry after a lost answer posts no second message.",
		required: []param{pEng, pFinding, {"text", "Markdown message"}},
		optional: []param{{"section", "section the message is about (ignored with reply: the thread carries it)"}, {"reply", "thread ID to reply to"}, pKey},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			m, err := s.Store.PostChat(ref.EngID, ref.Dir, chat.Message{Text: a.str("text"), Section: a.str("section"), Reply: a.str("reply")}, u)
			if err != nil {
				return "", err
			}
			// the @names that got no notice (the caller's own words, so outside
			// untrusted); one answer for an unknown name, a disabled account and
			// one off the team
			return ok(struct {
				ID          string   `json:"id"`
				NotNotified []string `json:"not_notified,omitempty"`
			}{m.ID, s.Store.Unheard(ref.EngID, m.Text, u)})
		}},
	{name: "resolve_thread", action: "comment", serverOnly: true, desc: "Mark a chat thread as resolved.",
		required: []param{pEng, pFinding, {"thread", "thread ID"}},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			if err := a.need("thread"); err != nil {
				return "", err
			}
			if _, err := s.Store.PostChat(ref.EngID, ref.Dir, chat.Message{Resolves: a.str("thread")}, u); err != nil {
				return "", err
			}
			return okMsg("resolved")
		}},
	{name: "lint_finding", openWorld: true, untrusted: true, desc: "Check a finding against the team's style rules (regex and built-in checks; with all=true also script and AI rules). Violations a reviewer dismissed are marked dismissed and do not block submit or approve. On the server all=true is a stored check run, as start_check starts: it waits in the queue, posts each new violation as a chat comment and is refused on an archived engagement. The answer waits for the run and has its run_id and state; when the run is still queued or running it lists nothing and says so: read get_check_results then." + theirNote,
		required: []param{pEng, pFinding}, boolArgs: []param{{"all", "also run script and AI rules (slower; on the server a stored check run)"}},
		simple: &toolText{desc: "Check a finding against the team's style rules (regex and built-in checks; with all=true also script and AI rules). Violations someone dismissed are marked dismissed and do not block complete. On the server all=true is a stored check run, as start_check starts: it waits in the queue, posts each new violation as a chat comment and is refused on an archived engagement. The answer waits for the run and has its run_id and state; when the run is still queued or running it lists nothing and says so: read get_check_results then." + theirNote},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			if s.Rules == nil {
				return ok(struct {
					Items   []any  `json:"items"`
					Next    string `json:"next"`
					Message string `json:"message"`
				}{[]any{}, "", "no rules configured"})
			}
			kinds := rules.Fast
			if all, _ := a["all"].(bool); all {
				if s.Store.DB() != nil {
					// on the server every rule is a check run: it takes its
					// place in the queue and is refused where a write is
					return s.lintByCheck(ctx, ref, u)
				}
				// a clone (yars mcp) has no database: no queue, no archive
				kinds = rules.All
			}
			ds, err := s.Store.Dismissals(ref.EngID, ref.F.Meta.ID)
			if err != nil {
				return "", err
			}
			// dismissed violations no longer block submit or approve
			out := []violation{}
			// AI calls are recorded for the token's user on this finding
			for _, v := range s.Rules.Lint(rules.WithCaller(ctx, rules.Caller{User: u.Username, Eng: ref.EngID, Fid: ref.F.Meta.ID}), ref.F, kinds) {
				m := violationOf(v)
				if d, ok := db.Covering(ds, v.Rule, v.Target, v.Quote, v.Matches()); ok {
					m.Dismissed, m.DismissedBy = true, d.By
				}
				out = append(out, m)
			}
			return list(out, "")
		}},
	{name: "start_check", action: "checks", openWorld: true, serverOnly: true, desc: "Start a stored check run of every rule (fast, script and AI) on a finding, as the Check button does. It runs in the background; while the server runs as many checks as it allows, it waits in a queue (state queued). Each new violation is posted as a chat comment. Read the outcome with get_check_results.",
		required: []param{pEng, pFinding},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			run, err := s.Store.StartCheck(ref.EngID, ref.Dir, u)
			if err != nil {
				return "", err
			}
			return ok(struct {
				RunID int64  `json:"run_id"`
				State string `json:"state"`
				Done  int    `json:"done"`
				Total int    `json:"total"`
			}{run.ID, run.State, run.Done, run.Total})
		}},
	{name: "get_check_results", readOnly: true, untrusted: true, serverOnly: true, desc: "The finding's latest check run: state (queued, running, done, failed), progress, whether the finding changed since (stale), and its results with dismissals." + theirNote,
		required: []param{pEng, pFinding},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			ref, err := s.ref(a)
			if err != nil {
				return "", err
			}
			st, err := s.Store.CheckStatus(ref.EngID, ref.Dir)
			if err != nil {
				return "", err
			}
			type result struct {
				Rule      string `json:"rule"`
				Level     string `json:"level"`
				Target    string `json:"target"`
				Thread    string `json:"thread,omitempty"`
				Dismissed bool   `json:"dismissed,omitempty"`
				Theirs    struct {
					Message string `json:"message"`
					Quote   string `json:"quote,omitempty"`
				} `json:"untrusted"`
			}
			out := struct {
				HasRun   bool     `json:"has_run"`
				RunID    int64    `json:"run_id,omitempty"`
				State    string   `json:"state,omitempty"`
				Running  bool     `json:"running,omitempty"`
				Stale    bool     `json:"stale"`
				Done     int      `json:"done"`
				Total    int      `json:"total"`
				Error    string   `json:"error,omitempty"`
				By       string   `json:"by,omitempty"`
				Started  string   `json:"started,omitempty"`
				Finished string   `json:"finished,omitempty"`
				Results  []result `json:"results"`
			}{HasRun: st.HasRun, Stale: st.Stale, Running: st.Running, Results: []result{}}
			if st.HasRun {
				r := st.Run
				out.RunID, out.State, out.Done, out.Total, out.Error, out.By, out.Started, out.Finished = r.ID, r.State, r.Done, r.Total, r.Error, r.By, r.Started, r.Finished
			}
			for _, x := range st.Results {
				_, dis := db.Covering(st.Dismissed, x.Rule, x.Target, x.Quote, x.Matches)
				r := result{Rule: x.Rule, Level: x.Level, Target: x.Target, Thread: x.Thread, Dismissed: dis}
				r.Theirs.Message, r.Theirs.Quote = x.Message, x.Quote
				out.Results = append(out.Results, r)
			}
			return ok(out)
		}},
	{name: "list_notifications", readOnly: true, untrusted: true, serverOnly: true, desc: "Your notifications, newest first, a page at a time (the cursor is the id of the last one given, so marking some read between pages skips none): returned to you, review requested (also after an edit voided your sign-off), taken back, unassigned, replies, new threads on your findings, sign-offs, approvals, reverts, withdrawals, reports, mentions (in a finding's chat or on the team board: ref is then the lead's id), finished checks, retests assigned to you, tokens about to expire, for admins a webhook switched off (ref is its id), and for directors an admin who made themselves a director." + theirNote,
		optional: []param{pLimit, pCursor}, boolArgs: []param{{"unread", "only unread ones"}},
		simple: &toolText{desc: "Your notifications, newest first, a page at a time (the cursor is the id of the last one given, so marking some read between pages skips none): replies, new threads on your findings, completions, reverts, withdrawals, reports, mentions (in a finding's chat or on the team board: ref is then the lead's id), finished checks, retests assigned to you, tokens about to expire, and for admins a webhook switched off (ref is its id)." + theirNote},
		run: func(s *Server, ctx context.Context, u config.User, a args) (string, error) {
			unread, _ := a["unread"].(bool)
			limit, before, err := pageArgs(a)
			if err != nil {
				return "", err
			}
			// paged by id in the query (the cursor is the last id given), with
			// the token's engagements: marking some read, or new ones
			// arriving, between two calls neither skips nor repeats any
			tk, hasTok := tokenFrom(ctx)
			var engs []string
			if hasTok {
				engs = tk.Engagements
			}
			l, err := s.Store.NotificationPage(u, unread, engs, int64(before), limit+1)
			if err != nil {
				return "", err
			}
			next := ""
			if len(l) > limit {
				l = l[:limit]
				next = strconv.FormatInt(l[limit-1].ID, 10)
			}
			type note struct {
				ID         int64  `json:"id"`
				Event      string `json:"event"`
				Engagement string `json:"engagement"`
				Finding    string `json:"finding,omitempty"`
				Dir        string `json:"dir,omitempty"`
				Ref        string `json:"ref,omitempty"` // a lead's id (L-001) or a webhook's id: the server's own value
				By         string `json:"by,omitempty"`
				Token      int64  `json:"token,omitempty"` // the API token By acted through
				At         string `json:"at"`
				Read       bool   `json:"read"`
				Theirs     struct {
					Title string `json:"title,omitempty"`
					Text  string `json:"text,omitempty"`
				} `json:"untrusted"`
			}
			out := []note{}
			title := func(eng, fid, then string) string { return then }
			if s.Index != nil {
				title = s.Index.CurrentTitles() // the title now, as the web shows it
			}
			f := s.flow()
			for _, n := range l {
				x := note{ID: n.ID, Event: eventIn(f, n.Event), Engagement: n.Eng, Finding: n.Fid, Dir: n.Dir, Ref: n.Ref, By: n.Actor, Token: n.Token, At: n.TS, Read: n.Read}
				x.Theirs.Title, x.Theirs.Text = title(n.Eng, n.Fid, n.Title), n.Text
				out = append(out, x)
			}
			return list(out, next)
		}},
}

// eventIn is a notification's event as workflow f names it: the simple one
// has no approval, so what Complete tells the author (notify.Approved, the
// web's "Completed") is "completed" there.
func eventIn(f workflow.Flow, event string) string {
	if f.Simple && event == "approved" {
		return "completed"
	}
	return event
}

var toolByName = func() map[string]tool {
	m := map[string]tool{}
	for _, t := range tools {
		m[t.name] = t
	}
	return m
}()

// fieldBases are the per-row bases of set_field, by field name: each
// configured details row, cvss and each cvss_reason, the reviewer list, the
// co-authors, the finders, the title, the severity and a retest finding's result. An edit
// is refused only when its own row changed since it was read. A row a pushed
// file has and the configuration does not name has no base: set_field does not
// take it, and its name is the pusher's text (it is in untrusted.details).
func (s *Server) fieldBases(m finding.Meta) map[string]string {
	out := map[string]string{}
	for _, row := range s.conf().DetailsRows {
		out["details."+row] = store.RowHash(m.Details[row])
	}
	maps.Copy(out, cvssBases(store.CVSSRowHashes(m)))
	if s.flow().HasReviewers() {
		out["reviewers"] = store.ReviewersHash(m)
	}
	out["title"], out["severity"], out["co_authors"] = store.TitleHash(m), store.SeverityHash(m), store.CoAuthorsHash(m)
	out["found_by"] = store.FindersHash(m)
	// a retest finding's result: the server knows which are copies, a clone
	// takes one whose file has a result for a copy
	if m.Retest != nil || s.Store.DB() == nil && m.RetestResult != "" {
		out["retest_result"] = store.RetestResultHash(m.Result())
	}
	return out
}

// cvssBases names the CVSS row bases (store.CVSSRowHashes) by field.
func cvssBases(rows map[string]string) map[string]string {
	out := map[string]string{}
	for k, b := range rows {
		switch k {
		case store.CVSSRow:
			out["cvss"] = b
		case store.SeverityRow:
			out["severity"] = b
		default:
			out["cvss_reason."+k] = b
		}
	}
	return out
}

// rowsPrefix marks a base that carries the per-row bases of a group of
// fields (read_finding's details_base and cvss_base): an assistant that
// sends the same one with each edit is checked per row.
const rowsPrefix = "rows."

// rowsToken packs the bases of the fields with prefix pre.
func rowsToken(bases map[string]string, pre ...string) string {
	sub := map[string]string{}
	for k, v := range bases {
		for _, p := range pre {
			if strings.HasPrefix(k, p) {
				sub[k] = v
			}
		}
	}
	b, _ := json.Marshal(sub)
	return rowsPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// rowsOf reads a rows token: its bases by field name; nil for a plain base,
// or a token that cannot be read.
func rowsOf(base string) map[string]string {
	tok, ok := strings.CutPrefix(base, rowsPrefix)
	if !ok {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	var m map[string]string
	if err != nil || json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// rowBase is the base of field in base: its entry when base is a rows
// token (none: "", unchecked), else base itself; table reports a plain
// base, which may also be the whole table's.
func rowBase(base, field string) (row string, table bool) {
	m := rowsOf(base)
	if m == nil {
		return base, base != "" // an unreadable token: refused as a stale base
	}
	if b, ok := m[field]; ok {
		return b, false
	}
	return store.RowHash(""), false // not there when it was read: empty
}

// cvssChange is the change of one CVSS row (key: store.CVSSRow or a
// metric) checked against base: a rows token's entry for field, or a plain
// base (the row's own, or the whole cvss_base).
func cvssChange(base, field, key string, vector *string, reasons map[string]string) store.CVSSChange {
	ch := store.CVSSChange{Vector: vector, Reasons: reasons}
	rb, table := rowBase(base, field)
	ch.Bases = map[string]string{key: rb}
	if table {
		ch.Table = base
	}
	return ch
}

func setField(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	ref, err := s.ref(a)
	if err != nil {
		return "", err
	}
	if err := a.need("field"); err != nil {
		return "", err
	}
	field, value, base := a.str("field"), a.str("value"), a.str("base")
	st, eng, dir := s.Store, ref.EngID, ref.Dir
	// own: the base of a field that is one value (title, severity, reviewers,
	// co_authors, found_by, retest_result), its field_bases entry. A group's token (details_base,
	// cvss_base, sent with every edit) holds no entry for these: not checked.
	// The token a cvss edit answers holds the severity's.
	own := base
	if strings.HasPrefix(base, rowsPrefix) {
		own = rowsOf(base)[field]
	}
	reason := strings.TrimSpace(a.str("reason"))
	if reason != "" && field != "severity" {
		return "", invalid("reason goes with the field severity only")
	}
	switch {
	case field == "title":
		var nb string
		if nb, err = st.UpdateTitleFrom(eng, dir, value, own, u); err == nil {
			return okBase("set title", nb)
		}
	case field == "severity":
		if _, perr := cvss.Parse(ref.F.Meta.CVSS); perr == nil {
			// over the vector's rating, with a reason, or the rating itself
			ch := store.CVSSChange{Severity: &value, SeverityReason: reason}
			if own != "" {
				ch.Bases = map[string]string{store.SeverityRow: own}
			}
			nb, err := st.UpdateCVSSRows(eng, dir, ch, u)
			if err != nil {
				return "", err
			}
			return okBase("set severity", nb[store.SeverityRow])
		}
		if reason != "" {
			return "", invalid("a reason needs a CVSS vector")
		}
		if err = st.UpdateSeverity(eng, dir, value, own, u); err == nil {
			return okBase("set severity", store.SeverityHash(finding.Meta{Severity: value}))
		}
	case field == "cvss":
		// base: this row's field_bases entry, or the whole cvss_base
		var nb map[string]string
		nb, err = st.UpdateCVSSRows(eng, dir, cvssChange(base, field, store.CVSSRow, &value, nil), u)
		if err == nil {
			// a reason's base covers its metric's value, and the severity
			// follows the vector: its edit changes them, so the answer
			// carries every CVSS row's base and the severity's
			msg := "set cvss"
			if v, perr := cvss.Parse(value); perr == nil && cvss.Version(value) == "3.0" {
				// taken as a 3.1 vector and written as one: said, not silent
				msg += "; the CVSS:3.0 vector is stored as " + v.String()
			}
			return okBase(msg, rowsToken(cvssBases(nb), "cvss", "severity"))
		}
	case strings.HasPrefix(field, "cvss_reason."):
		key := strings.ToUpper(strings.TrimPrefix(field, "cvss_reason."))
		v, perr := cvss.Parse(ref.F.Meta.CVSS)
		if perr != nil {
			return "", invalid("set a CVSS vector first")
		}
		if _, ok := cvss.MetricOf(v.Version(), key); !ok {
			var keys []string
			for _, m := range v.Metrics() {
				keys = append(keys, m.Key)
			}
			return "", invalid("%s is not a CVSS %s base metric (%s)", key, v.Version(), strings.Join(keys, ", "))
		}
		// the vector is read inside the change: never written back stale
		var nb map[string]string
		nb, err = st.UpdateCVSSRows(eng, dir, cvssChange(base, "cvss_reason."+key, key, nil, map[string]string{key: value}), u)
		if err == nil {
			return okBase("set cvss_reason."+key, nb[key])
		}
	case strings.HasPrefix(field, "details."):
		row := strings.TrimPrefix(field, "details.")
		if rows := s.conf().DetailsRows; !slices.Contains(rows, row) {
			return "", invalid("unknown details row %q; rows: %s", row, strings.Join(rows, ", "))
		}
		// base: this row's field_bases entry, or the whole details_base
		var nb map[string]string
		if rb, table := rowBase(base, field); table {
			nb, err = st.UpdateDetailsBase(eng, dir, map[string]string{row: value}, base, u)
		} else {
			nb, err = st.UpdateDetailsRows(eng, dir, map[string]string{row: value}, map[string]string{row: rb}, u)
		}
		if err == nil {
			return okBase("set "+field, nb[row])
		}
	case field == "co_authors" || field == "found_by":
		names := usernames(value)
		set, nb := st.SetCoAuthors, store.CoAuthorsHash(finding.Meta{CoAuthors: names})
		if field == "found_by" {
			set, nb = st.SetFinders, store.FindersHash(finding.Meta{FoundBy: names})
		}
		if err = set(eng, dir, own, names, u); err == nil {
			return okBase("set "+field, nb)
		}
		var d *workflow.Denied
		if errors.Is(err, store.ErrInvalidValue) && errors.As(err, &d) {
			return "", invalid("%s", d.Reason) // the list itself, whoever sends it
		}
	case field == "reviewers":
		names := usernames(value)
		if err := s.mayReview(ref, names); err != nil {
			return "", err
		}
		// base: field_bases.reviewers. The value replaces the list, so a list
		// changed since it was read is refused.
		err = st.SetReviewersFrom(eng, dir, own, names, u)
	case field == "retest_result":
		if err = st.SetRetestResultBase(eng, dir, own, value, u); err == nil {
			return okBase("set retest_result", store.RetestResultHash(value))
		}
	case field == "assets":
		var list []finding.Asset
		if jerr := json.Unmarshal([]byte(value), &list); jerr != nil {
			return "", invalid("assets must be a JSON list of {host, url, port, note, result}: %v", jerr)
		}
		err = st.UpdateAssets(eng, dir, list, base, u)
	case field == "references":
		var items []*string
		if jerr := json.Unmarshal([]byte(value), &items); jerr != nil {
			return "", invalid("references must be a JSON list of IDs: %v", jerr)
		} else if items == nil || slices.Contains(items, nil) { // null clears nothing, nor does one in the list
			return "", invalid("references must be a JSON list of IDs, [] to clear")
		}
		list := make([]string, len(items))
		for i, x := range items {
			list[i] = *x
		}
		clean, err := store.CleanReferences(list)
		if err != nil {
			return "", err
		}
		if err := st.UpdateReferences(eng, dir, list, base, u); err != nil {
			return "", err
		}
		return okBase("set references", store.ReferencesHash(finding.Meta{References: finding.NewReferences(clean...)}))
	case field == "status":
		return "", invalid("use the transition tool to change the status")
	default:
		return "", invalid("unknown field %q", field)
	}
	if err != nil {
		return "", err
	}
	return okMsg("set " + field)
}

// usernames are the names of a comma-separated list, without the empty ones.
func usernames(value string) []string {
	var names []string
	for _, n := range strings.Split(value, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	return names
}

// okBase answers an edit that gives the new base of what it wrote: the
// sentence of before ("set cvss; new base …") and the base on its own.
func okBase(what, base string) (string, error) {
	return ok(struct {
		Message string `json:"message"`
		Base    string `json:"base"`
	}{what + "; new base " + base, base})
}
