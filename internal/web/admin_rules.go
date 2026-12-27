package web

import (
	"context"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/rules"
	"github.com/abno525/yars/internal/store"
)

// maxScript bounds an uploaded rule script, maxRuleForm how much of the
// editor's form is read, with a script that is too large in it.
const (
	maxScript   = 1 << 20
	maxRuleForm = 32 << 20
)

type option struct {
	Value, Label string
	On           bool
	Muted        bool // shown greyed (an archived engagement)
}

// ruleRow is one rule in the admin table.
type ruleRow struct {
	ID, Message, Kind, KindLabel, Level, Target, File string
	On, Editing                                       bool
	Class                                             string // off (disabled), editing
}

// ruleForm is the rule editor: the values shown and the field errors (by
// field: id, pattern, check, script, ai, engagements, form).
type ruleForm struct {
	New                              bool
	Old, File                        string
	Base                             string // store.RuleBase of the rule as shown ("" for a new one)
	ID, Kind, Level, Target, Message string
	Mode, Pattern, Check, Script, AI string
	// the pattern's flags as boxes: (?i) and (?m) in front of it; NonEmpty
	// is require_nonempty (Match mode only), NoCode is exclude: code
	ICase, Multiline, NonEmpty, NoCode bool
	Engagements                        string // the IDs the rule is limited to, "" for none
	Unseen                             int    // how many more there are that the admin does not see
	Targets                            []option
	Builtins                           []rules.Builtin
	Errs                               map[string]string
}

// Focus is where the editor of a refused save starts, "" for one that is not
// refused: the first refused field, from top to bottom. The editor is below
// the table of the rules, so without it nothing in view says that the save
// failed. A refusal about no field (form) has the focus itself and not Save,
// which would write with the next Enter.
func (f ruleForm) Focus() string {
	for _, k := range []string{"id", "pattern", "check", "script", "ai", "engagements", "form"} {
		if f.Errs[k] != "" {
			return k
		}
	}
	return ""
}

// benchView is the test bench: its choices, and the result of a run on
// one finding (Rows) or on a whole engagement (All: one row per finding).
type benchView struct {
	Rules, Engs, Findings []option
	Ran, All              bool
	Hits                  int
	Rows                  []checkRow
	FRows                 []benchFinding
	Summary               string        // "4 hits in 3 of 5 findings"
	At                    template.HTML // when it ran (timeEl, HH:MM)
}

// benchFinding is one finding of an engagement run: its hits and the first
// quote.
type benchFinding struct {
	ID, Title, URL, Quote string
	Hits                  int
}

type rulesAdmin struct {
	Rows     []ruleRow
	Problems []string
	Filters  []link
	Edit     string
	Form     ruleForm
	Bench    benchView
	// RequireCheck: Sign off and Approve (Complete in the simple workflow)
	// wait for a check run (a setting)
	RequireCheck bool
	// MaxRunning is checks.max_running (the check runs at once); MaxRunError
	// is why a save of it was refused (its row's slot)
	MaxRunning  int
	MaxRunError string
	// the Rule pack panel: its status slot (what a press added, or why it
	// was refused) and how many starter rules are not there yet
	PackMsg     string
	PackBad     bool
	StarterLeft int
}

var kindLabels = map[string]string{"pattern": "Pattern", "builtin": "Built-in", "script": "Script", "ai": "AI"}

func (s *Server) routesAdminRules(mux *http.ServeMux) {
	h := func(f http.HandlerFunc) http.HandlerFunc {
		return s.adminOnly(func(w http.ResponseWriter, r *http.Request) {
			if s.Rules == nil {
				http.NotFound(w, r)
				return
			}
			f(w, r)
		})
	}
	mux.HandleFunc("GET /admin/rules", h(s.rulesPage))
	mux.HandleFunc("POST /admin/rules/save", h(s.ruleSave))
	mux.HandleFunc("POST /admin/rules/toggle", h(s.ruleToggle))
	mux.HandleFunc("POST /admin/rules/delete", h(s.ruleDelete))
	mux.HandleFunc("POST /admin/rules/require-check", h(s.requireCheckToggle))
	mux.HandleFunc("POST /admin/rules/max-running", h(s.maxRunningSave))
	// a run starts scripts and AI calls: a POST (no link starts one), with
	// the write deadline of a lint run
	mux.Handle("POST /admin/rules/bench", s.lintLived(h(s.ruleBench)))
	mux.Handle("POST /admin/rules/try", s.lintLived(h(s.ruleTry)))
	mux.HandleFunc("POST /admin/rules/starter", h(s.rulesStarter))
	mux.HandleFunc("POST /admin/rules/import", h(s.rulesImport))
	mux.HandleFunc("GET /admin/rules/export", h(s.rulesExport))
	mux.HandleFunc("GET /admin/rules/bench/findings", h(s.benchFindings))
}

// tryID names a rule that is tried before it has an ID.
const tryID = "try"

// tryFields is the order a Try names a field error in (the first is said).
var tryFields = []string{"id", "form", "pattern", "check", "script", "ai", "engagements"}

// ruleTry runs the editor's values, saved or not, on the finding the bench
// has selected and answers the bench's output. It writes nothing: no rule
// file, no commit, no check run. Its values are the posted form's. A script
// rule runs the script it has saved: an upload cannot be tried, since the
// runner runs the file in the rules folder and a file put there for one run
// would make every stored check out of date.
func (s *Server) ruleTry(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2*maxScript)
	if err := r.ParseMultipartForm(maxScript); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		tryRefused(w, r, "the form does not read")
		return
	}
	r.Form = r.PostForm // nothing is read from the address
	if strings.TrimSpace(r.Form.Get("id")) == "" {
		r.Form.Set("id", tryID)
	}
	name, data, err := formFile(r, "script")
	if err != nil {
		tryRefused(w, r, "the form does not read")
		return
	}
	f, rule, errs := s.ruleFromForm(r, scriptUpload{name, data, len(data) > maxScript})
	if f.Kind == "script" && name != "" && errs["script"] == "" {
		errs["script"] = "save the rule to try an uploaded script"
	}
	for _, f := range tryFields {
		if msg := errs[f]; msg != "" {
			tryRefused(w, r, msg)
			return
		}
	}
	ref, err := s.benchRef(r, r.Form.Get("eng"), r.Form.Get("fid"))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.benchOne(w, r, ref, rule)
}

// benchOne runs x on one finding and answers the bench's output.
func (s *Server) benchOne(w http.ResponseWriter, r *http.Request, ref store.FindingRef, x rules.Rule) {
	if why := rules.AIOff(ref.F); x.AI != "" && why != "" {
		tryRefused(w, r, why) // words, not "0 hits": nothing was asked
		return
	}
	rows, hits := benchResults(s.Rules.RunRule(benchCaller(r, ref), x, rules.DocOf(ref.F)))
	v := benchView{Ran: true, Hits: hits}
	for _, it := range rows {
		v.Rows = append(v.Rows, checkRow{Rule: it.Rule, Level: it.Level, Message: it.Message, Quote: it.Quote, Where: where(it.Target)})
	}
	s.exec(w, "admin.html", "bench_out", v)
}

// benchResults is what a rule reported on a finding as a Check shows it, the
// same wording in one place as one row, and its number of hits. A rule that
// could not run is no 0, which would read as a finding that passes.
func benchResults(vs []rules.Violation) (rows []rules.Violation, hits int) {
	seen := map[string]bool{}
	for _, v := range vs {
		if k := v.Level + "\x00" + store.ResultOf(v).QuoteHash; !seen[k] {
			seen[k] = true
			rows = append(rows, v)
		}
	}
	if hits = store.Hits(rows); hits == 0 {
		hits = len(rows)
	}
	return rows, hits
}

// tryRefused answers a Try that cannot run with its words: 422 for htmx,
// which shows them as a toast and leaves the editor and the bench (as
// checksRefused), else 400.
func tryRefused(w http.ResponseWriter, r *http.Request, msg string) {
	code := http.StatusBadRequest
	if r.Header.Get("HX-Request") == "true" {
		code = http.StatusUnprocessableEntity
	}
	http.Error(w, msg, code)
}

// targetLabel names a rule target for people.
func targetLabel(t string) string {
	switch {
	case t == "":
		return "Whole finding"
	case t == "title":
		return "Title"
	case t == "text":
		return "All text"
	case t == "sections":
		return "All sections"
	case t == "details":
		return "All details"
	case strings.HasPrefix(t, "section:"):
		return strings.TrimPrefix(t, "section:")
	case strings.HasPrefix(t, "details:"):
		return "Details · " + strings.TrimPrefix(t, "details:")
	}
	return t
}

// targetOptions lists the targets a rule can have, cur selected (kept even
// when the config no longer knows it).
func targetOptions(cfg config.Config, cur string) []option {
	vals := []string{"", "title", "text", "sections", "details"}
	for _, n := range cfg.Sections {
		vals = append(vals, "section:"+n)
	}
	for _, n := range cfg.DetailsRows {
		vals = append(vals, "details:"+n)
	}
	if !slices.Contains(vals, cur) {
		vals = append(vals, cur)
	}
	var out []option
	for _, v := range vals {
		out = append(out, option{Value: v, Label: targetLabel(v), On: v == cur})
	}
	return out
}

// formOf fills the editor from a saved rule.
func (s *Server) formOf(r rules.Rule) ruleForm {
	f := ruleForm{Old: r.ID, File: r.File, Base: s.Store.RuleBase(r), ID: r.ID, Kind: r.KindName(), Level: r.Level, Target: r.Target, Message: r.Message,
		Mode: "forbid", Pattern: r.RegexForbid, Check: r.Check, Script: r.Script, AI: r.AI}
	if r.RegexRequire != "" {
		f.Mode, f.Pattern, f.NonEmpty = "require", r.RegexRequire, r.RequireNonempty
	}
	f.Pattern, f.ICase, f.Multiline = cutFlags(f.Pattern)
	f.NoCode = r.Exclude == rules.ExcludeCode
	return f
}

// cutFlags takes the flag groups the editor has boxes for off the front of
// a pattern: (?i), (?m), both in one group or in two, in any order. A group
// with any other flag, as (?s) or (?is), and all that follows it stay in
// the pattern as typed.
func cutFlags(p string) (rest string, icase, multiline bool) {
	for {
		g, after, ok := strings.Cut(p, ")")
		flags, isGroup := strings.CutPrefix(g, "(?")
		if !ok || !isGroup || flags == "" || strings.Trim(flags, "im") != "" {
			return p, icase, multiline
		}
		icase = icase || strings.Contains(flags, "i")
		multiline = multiline || strings.Contains(flags, "m")
		p = after
	}
}

// withFlags writes the boxes back as one group in front of the pattern:
// (?i), (?m) or (?im).
func withFlags(p string, icase, multiline bool) string {
	flags := ""
	if icase {
		flags += "i"
	}
	if multiline {
		flags += "m"
	}
	if flags == "" {
		return p
	}
	return "(?" + flags + ")" + p
}

func newRuleForm() ruleForm {
	return ruleForm{New: true, Kind: "pattern", Level: "error", Target: "text", Mode: "forbid"}
}

// fill completes a form with its choices.
func (s *Server) fill(f *ruleForm) {
	f.Targets = targetOptions(s.conf(), f.Target)
	f.Builtins = rules.Builtins
	if f.Errs == nil {
		f.Errs = map[string]string{}
	}
}

// rulesView builds the Rules tab around form f (the rule being edited, or a
// new one).
func (s *Server) rulesView(r *http.Request, p *page, f ruleForm) error {
	set := s.Rules.Rules()
	v := &p.Admin.Rules
	level := r.URL.Query().Get("level")
	if level != "error" && level != "warning" {
		level = ""
	}
	counts := map[string]int{}
	for _, x := range set.Rules {
		counts[x.Level]++
		if level != "" && x.Level != level {
			continue
		}
		row := ruleRow{ID: x.ID, Message: x.Message, Kind: x.KindName(), KindLabel: kindLabels[x.KindName()],
			Level: x.Level, Target: targetLabel(x.Target), File: x.File, On: x.On(), Editing: !f.New && x.ID == f.Old}
		var cls []string
		if !row.On {
			cls = append(cls, "off")
		}
		if row.Editing {
			cls = append(cls, "editing")
		}
		row.Class = strings.Join(cls, " ")
		v.Rows = append(v.Rows, row)
	}
	for _, pr := range set.Problems {
		v.Problems = append(v.Problems, pr.Message)
	}
	for _, l := range []struct{ key, label string }{{"", "All"}, {"error", "Errors"}, {"warning", "Warnings"}} {
		n := counts[l.key]
		if l.key == "" {
			n = len(set.Rules)
		}
		u := "/admin/rules"
		if l.key != "" {
			u += "?level=" + l.key
		}
		v.Filters = append(v.Filters, link{Label: l.label, URL: u, Active: l.key == level, Count: n, Keys: filterKey(len(v.Filters))})
	}
	v.RequireCheck = s.Store.RequireCheck()
	v.MaxRunning = s.conf().Checks.MaxRunning
	v.StarterLeft, v.PackMsg = starterLeft(set), packCounts(r)
	s.fill(&f)
	v.Form = f
	if !f.New {
		v.Edit = f.Old
	}
	// the bench: the rule being edited (else the first), the first engagement
	b := &v.Bench
	for i, x := range set.Rules {
		b.Rules = append(b.Rules, option{Value: x.ID, Label: x.ID, On: x.ID == f.Old || (f.New && i == 0)})
	}
	if p.engsErr != nil { // no bench rather than one over no engagements
		return p.engsErr
	}
	for i, e := range p.Engagements {
		b.Engs = append(b.Engs, option{Value: e.ID, Label: e.Name, On: i == 0})
	}
	if len(p.Engagements) > 0 {
		var err error
		if b.Findings, err = s.findingOptions(p.Engagements[0].ID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) findingOptions(eng string) ([]option, error) {
	rows, err := s.Index.Rows(index.Query{EngID: eng})
	if err != nil {
		return nil, err
	}
	var out []option
	for i, x := range rows {
		out = append(out, option{Value: x.Dir, Label: x.ID + " " + x.Title, On: i == 0})
	}
	return out, nil
}

func (s *Server) rulesPage(w http.ResponseWriter, r *http.Request) {
	f := newRuleForm()
	if id := r.URL.Query().Get("edit"); id != "" {
		x, ok := s.Rules.Rule(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		f = s.formOf(x)
		s.showLimit(r, &f, x.Engagements)
	}
	s.adminPage(w, r, "rules", http.StatusOK, func(p *page) error { return s.rulesView(r, p, f) })
}

var levels = []string{"error", "warning"}

// showLimit puts the engagements a rule is limited to into the editor, those
// the admin does not see as a number.
func (s *Server) showLimit(r *http.Request, f *ruleForm, engs []string) {
	var seen []string
	for _, id := range engs {
		if s.benchSees(r, id) {
			seen = append(seen, id)
		}
	}
	f.Engagements, f.Unseen = strings.Join(seen, ", "), len(engs)-len(seen)
}

// limitFromForm reads the engagements a rule is limited to: IDs with commas or
// spaces between them. Those of the saved rule, was, that the admin does not see
// stay, and so do all of them when the form has no such field: a rule must not
// run everywhere because a page did not know of its limit. no is why it is
// refused, in the same words for an engagement that the admin does not see and
// for one that is not there.
func (s *Server) limitFromForm(r *http.Request, f *ruleForm, was []string) (engs []string, no string) {
	s.showLimit(r, f, was)
	if _, sent := r.Form["engagements"]; !sent {
		return was, ""
	}
	f.Engagements = strings.TrimSpace(r.Form.Get("engagements"))
	typed := strings.FieldsFunc(f.Engagements, func(c rune) bool { return c == ',' || unicode.IsSpace(c) })
	for _, id := range was { // in their order, so a save with no change writes nothing
		if !s.benchSees(r, id) || slices.Contains(typed, id) {
			engs = append(engs, id)
		}
	}
	for _, id := range typed {
		known := slices.Contains(was, id) // also one that is gone since
		if !known {
			_, known = s.Index.Engagement(id)
		}
		if !known || !s.benchSees(r, id) {
			return nil, "no engagement " + id
		}
		if !slices.Contains(engs, id) {
			engs = append(engs, id)
		}
	}
	return engs, ""
}

// scriptUpload is the file of the editor's form: its name, without a folder
// ("" for none), and its bytes, nil when it is too large (big).
type scriptUpload struct {
	name string
	data []byte
	big  bool
}

// readRuleForm reads the editor's form into r.Form, part by part: a script
// that is too large leaves what was typed. All of it is read before the
// answer: a browser that is still sending shows a broken connection, not the
// page.
func (s *Server) readRuleForm(w http.ResponseWriter, r *http.Request) (up scriptUpload, err error) {
	if formBody(r) {
		r.Body = http.MaxBytesReader(w, r.Body, formMax)
		return up, r.ParseForm()
	}
	s.limitUpload(w, r, maxRuleForm)
	defer s.dropBody(w, r)
	mr, err := r.MultipartReader()
	if err != nil {
		return up, err
	}
	typed, room := url.Values{}, formMax
	for {
		part, err := mr.NextPart() // leaves out what is unread of the part before
		if err == io.EOF {         // not errors.Is: a form cut short wraps it
			break
		}
		var past *http.MaxBytesError
		if up.big && errors.As(err, &past) { // the fields after the file are not read
			break
		}
		if err != nil {
			return up, err
		}
		file := part.FormName() == "script" && part.FileName() != ""
		most := room
		if file {
			most = maxScript
		}
		b, err := io.ReadAll(io.LimitReader(part, int64(most)+1))
		switch {
		case err != nil:
			return up, err
		case file && len(b) > most:
			up = scriptUpload{name: filepath.Base(part.FileName()), big: true}
		case file:
			up = scriptUpload{name: filepath.Base(part.FileName()), data: b}
		case len(b) > most:
			return up, &http.MaxBytesError{Limit: formMax}
		default:
			typed.Add(part.FormName(), string(b))
			room -= len(b)
		}
	}
	r.Form, r.PostForm = typed, typed
	return up, nil
}

// ruleFromForm reads the editor's fields and its file, up. It returns the
// form as typed, the rule and the field errors.
func (s *Server) ruleFromForm(r *http.Request, up scriptUpload) (ruleForm, rules.Rule, map[string]string) {
	errs := map[string]string{}
	f := ruleForm{Old: r.FormValue("old"), Base: r.FormValue("base"), ID: strings.TrimSpace(r.FormValue("id")), Kind: r.FormValue("kind"), Level: r.FormValue("level"),
		Target: r.FormValue("target"), Message: strings.TrimSpace(r.FormValue("message")), Mode: r.FormValue("mode"),
		Pattern: r.FormValue("pattern"), ICase: r.FormValue("icase") == "1", Multiline: r.FormValue("multiline") == "1", NonEmpty: r.FormValue("nonempty") == "1",
		NoCode: r.FormValue("nocode") == "1",
		Check:  r.FormValue("check"), AI: strings.TrimSpace(r.FormValue("ai"))}
	f.New = f.Old == ""
	if f.Mode != "require" {
		f.Mode = "forbid"
	}
	var old rules.Rule
	if !f.New {
		var ok bool
		if old, ok = s.Rules.Rule(f.Old); !ok {
			errs["form"] = "rule " + f.Old + " not found"
		}
		f.File, f.Script = old.File, old.Script
	}
	// what the editor has no field for stays the saved rule's: on or off
	rule := rules.Rule{ID: f.ID, Level: f.Level, Message: f.Message, Target: f.Target, Enabled: old.Enabled}
	var no string
	if rule.Engagements, no = s.limitFromForm(r, &f, old.Engagements); no != "" {
		errs["engagements"] = no
	}
	if !store.ValidID(f.ID) {
		errs["id"] = "letters, digits, . _ -"
	}
	if !slices.Contains(levels, f.Level) {
		errs["form"] = "level must be error or warning"
	}
	switch f.Kind {
	case "pattern":
		p := withFlags(f.Pattern, f.ICase, f.Multiline)
		if f.Pattern == "" {
			errs["pattern"] = "required"
		} else if _, err := regexp.Compile(p); err != nil {
			errs["pattern"] = err.Error()
		}
		if f.Mode == "require" {
			// only a pattern the text must match has a rule for empty parts
			rule.RegexRequire, rule.RequireNonempty = p, f.NonEmpty
		} else {
			rule.RegexForbid = p
			f.NonEmpty = false
		}
		if f.NoCode {
			rule.Exclude = rules.ExcludeCode
		}
	case "builtin":
		if !slices.ContainsFunc(rules.Builtins, func(b rules.Builtin) bool { return b.ID == f.Check }) {
			errs["check"] = "choose a check"
		}
		rule.Check = f.Check
	case "script":
		switch {
		case up.name == "" && f.Script == "":
			errs["script"] = "upload a script"
		case up.name == "": // the script it has
		case !store.ValidID(up.name) || strings.HasSuffix(up.name, ".yaml") || strings.HasSuffix(up.name, ".yml"):
			errs["script"] = "invalid file name"
		case up.big:
			errs["script"] = "file too large"
		default:
			f.Script = up.name
		}
		rule.Script = f.Script
	case "ai":
		if f.AI == "" {
			errs["ai"] = "required"
		}
		rule.AI = f.AI
	default:
		errs["form"] = "choose a kind"
	}
	if len(errs) == 0 {
		if err := rule.Validate(); err != nil {
			errs["form"] = err.Error()
		}
	}
	return f, rule, errs
}

// back is where a table action returns: the editor that was open.
func back(r *http.Request) string {
	if id := r.FormValue("edit"); id != "" {
		return "/admin/rules?edit=" + id
	}
	return "/admin/rules"
}

func (s *Server) ruleSave(w http.ResponseWriter, r *http.Request) {
	up, err := s.readRuleForm(w, r)
	if badForm(w, r, err) {
		return
	}
	f, rule, errs := s.ruleFromForm(r, up)
	status := http.StatusBadRequest
	if len(errs) == 0 {
		var script []byte
		if f.Kind == "script" {
			script = up.data
		}
		err := s.Store.SaveRule(f.Old, f.Base, rule, script, auth.UserFrom(r.Context()))
		var re *store.RuleError
		var changed *store.RuleChanged
		switch {
		case err == nil:
			http.Redirect(w, r, "/admin/rules?edit="+rule.ID, http.StatusSeeOther)
			return
		case errors.As(err, &changed):
			// f is on top of the rule as it is now: the next save writes
			status, f.Base, errs["form"] = http.StatusConflict, changed.Base, err.Error()
		case errors.As(err, &re):
			errs[re.Field] = re.Msg
		default:
			s.fail(w, err)
			return
		}
	}
	f.Errs = errs
	s.adminPage(w, r, "rules", status, func(p *page) error { return s.rulesView(r, p, f) })
}

func (s *Server) ruleToggle(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.SwitchRule(r.FormValue("id"), r.FormValue("on") == "1", auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, back(r), http.StatusSeeOther)
}

func (s *Server) ruleDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.DeleteRule(r.FormValue("id"), auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/admin/rules", http.StatusSeeOther)
}

// requireCheckToggle turns Require Check (before Sign off and Approve) on
// or off; audited by the store.
func (s *Server) requireCheckToggle(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.SetRequireCheck(r.FormValue("on") == "1", auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, back(r), http.StatusSeeOther)
}

// maxRunningMax is the most check runs at once Admin › Rules sets; config.yaml
// itself takes any number from 1, and a larger one there shows as it is.
const maxRunningMax = 32

// maxRunningSave sets how many checks run at once (POST
// /admin/rules/max-running): 1 to maxRunningMax, or the page answers 400
// with the range in the row's slot and writes nothing.
func (s *Server) maxRunningSave(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(strings.TrimSpace(r.FormValue("max_running")))
	if err != nil || n < 1 || n > maxRunningMax {
		s.rulesRefused(w, r, "1 to "+strconv.Itoa(maxRunningMax))
		return
	}
	if err := s.Store.SetMaxRunning(n, auth.UserFrom(r.Context())); err != nil {
		s.rulesRefused(w, r, strings.TrimPrefix(err.Error(), "config: "))
		return
	}
	http.Redirect(w, r, "/admin/rules", http.StatusSeeOther)
}

// rulesRefused answers the Rules tab with 400 and msg in the slot of the
// row Check runs at once.
func (s *Server) rulesRefused(w http.ResponseWriter, r *http.Request, msg string) {
	s.adminPage(w, r, "rules", http.StatusBadRequest, func(p *page) error {
		p.Admin.Rules.MaxRunError = msg
		return s.rulesView(r, p, newRuleForm())
	})
}

// ruleBench runs one saved rule on one finding and answers the result; it
// stores no check run (script and AI results are kept as a check keeps
// them). Its values are the posted form's: none is read from the address.
func (s *Server) ruleBench(w http.ResponseWriter, r *http.Request) {
	x, ok := s.Rules.Rule(r.PostFormValue("rule"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.PostFormValue("all") == "1" {
		s.ruleBenchAll(w, r, x, r.PostFormValue("eng"))
		return
	}
	ref, err := s.benchRef(r, r.PostFormValue("eng"), r.PostFormValue("fid"))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.benchOne(w, r, ref, x)
}

// benchSees reports whether the admin may read eng's findings on the bench: as
// everywhere else, those of the engagements they see.
func (s *Server) benchSees(r *http.Request, eng string) bool {
	return store.ValidID(eng) && s.Store.CanSee(auth.UserFrom(r.Context()), eng)
}

// benchRef is the finding a bench run is for.
func (s *Server) benchRef(r *http.Request, eng, fid string) (store.FindingRef, error) {
	if !s.benchSees(r, eng) {
		return store.FindingRef{}, store.ErrNotFound
	}
	return s.Store.Finding(eng, fid)
}

// benchCaller is the request's context naming the admin and the finding a
// bench run is for (AI usage).
func benchCaller(r *http.Request, ref store.FindingRef) context.Context {
	return rules.WithCaller(r.Context(), rules.Caller{User: auth.UserFrom(r.Context()).Username, Eng: ref.EngID, Fid: ref.F.Meta.ID})
}

// ruleBenchAll runs one saved rule on every finding of an engagement; it
// stores no check run (as ruleBench).
func (s *Server) ruleBenchAll(w http.ResponseWriter, r *http.Request, x rules.Rule, eng string) {
	if !s.benchSees(r, eng) {
		http.NotFound(w, r)
		return
	}
	if _, ok := s.Index.Engagement(eng); !ok {
		http.NotFound(w, r)
		return
	}
	// an AI rule on an engagement that takes no AI: said once, nothing asked
	if e, err := s.Store.Engagement(eng); x.AI != "" && (err != nil || e.AIOff()) {
		tryRefused(w, r, rules.AIOffWords)
		return
	}
	rows, err := s.Index.Rows(index.Query{EngID: eng})
	if err != nil {
		s.fail(w, err)
		return
	}
	v := benchView{Ran: true, All: true, At: timeEl(time.Now(), shapeClock)}
	with := 0
	for _, row := range rows {
		ref, err := s.Store.Finding(eng, row.Dir)
		if err != nil {
			s.fail(w, err)
			return
		}
		f := benchFinding{ID: row.ID, Title: row.Title, URL: findingURL(eng, row.Dir)}
		s.lintDeadline(w) // each finding may take a whole run, as a bulk row
		var found []rules.Violation
		if found, f.Hits = benchResults(s.Rules.RunRule(benchCaller(r, ref), x, rules.DocOf(ref.F))); f.Hits > 0 {
			f.Quote = found[0].Quote
			with++
		}
		v.Hits += f.Hits
		v.FRows = append(v.FRows, f)
	}
	v.Summary = plural(v.Hits, "hit") + " in " + strconv.Itoa(with) + " of " + plural(len(rows), "finding")
	s.exec(w, "admin.html", "bench_out", v)
}

// benchFindings answers the bench's finding select for an engagement.
func (s *Server) benchFindings(w http.ResponseWriter, r *http.Request) {
	eng := r.URL.Query().Get("eng")
	if !s.benchSees(r, eng) {
		http.NotFound(w, r)
		return
	}
	opts, err := s.findingOptions(eng)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "admin.html", "bench_findings", benchView{Findings: opts})
}
