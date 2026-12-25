// Package rules loads user-written style rules from .yars/rules/*.yaml and
// checks findings against them. Fast kinds (regex, built-in checks) are pure
// and cheap; slow kinds (scripts, AI) go through a SlowRunner.
package rules

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/refs"
)

// MaxPerRule caps violations reported by one rule on one finding.
const MaxPerRule = 20

// MaxCounted is how many violations past MaxPerRule a rule counts: the row
// after the shown ones says "and N more" up to it, "and more than N more"
// past it (a pattern like "." on a long section is not counted to its end).
const MaxCounted = 1000

// moreTarget starts the target of the row that counts the violations a
// rule does not show: "more:<count>". The count is part of the target, so
// that the row's place (the dismissal's key) is that count's alone.
const moreTarget = "more:"

// More reports whether v is the row that counts the violations its rule
// does not show, and how many those are (MaxCounted+1 for more than
// MaxCounted).
func More(v Violation) (int, bool) {
	s, ok := strings.CutPrefix(v.Target, moreTarget)
	if !ok || v.Quote != "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n > 0
}

// more is the row that counts n violations of r that are not shown. It has
// the rule's level: what it counts are violations of that level.
func (r Rule) more(n int) Violation {
	msg := fmt.Sprintf("and %d more", n)
	if n > MaxCounted {
		n, msg = MaxCounted+1, fmt.Sprintf("and more than %d more", MaxCounted)
	}
	return Violation{Rule: r.ID, Level: r.Level, Message: msg, Target: moreTarget + strconv.Itoa(n)}
}

// cutRows keeps the first MaxPerRule of vs and counts the rows after them.
// A violation with the place and the quote of one before it is the same
// row (the checks table lists one for them), not one more.
func cutRows(vs []Violation) (shown []Violation, rest int) {
	if len(vs) <= MaxPerRule {
		return vs, 0
	}
	seen := map[[2]string]bool{}
	for _, v := range vs[:MaxPerRule] {
		seen[[2]string{v.Target, v.Quote}] = true
	}
	for _, v := range vs[MaxPerRule:] {
		if k := [2]string{v.Target, v.Quote}; !seen[k] {
			seen[k] = true
			rest++
		}
	}
	return vs[:MaxPerRule], rest
}

const maxQuote = 80

// maxMessage caps a violation's message (a script's or a model's can be any
// length): the message is kept whole up to it, and the page cuts it
// with … where it shows one line.
const maxMessage = 4000

// Rule is one rule of a rule file. The yaml tags are the keys a file may have,
// in the order they are written; one without a value is not written.
type Rule struct {
	ID              string `yaml:"id"`
	Level           string `yaml:"level,omitempty"`
	Message         string `yaml:"message,omitempty"`
	Target          string `yaml:"target,omitempty"`
	RegexForbid     string `yaml:"regex_forbid,omitempty"`
	RegexRequire    string `yaml:"regex_require,omitempty"`
	Check           string `yaml:"check,omitempty"`
	Script          string `yaml:"script,omitempty"`
	AI              string `yaml:"ai,omitempty"`
	RequireNonempty bool   `yaml:"require_nonempty,omitempty"`
	// Exclude is "code" on a pattern rule that does not read the code of a
	// section (fenced and indented blocks, code spans), else "". It is left
	// out of the rule's JSON when empty, so the key of a kept script result
	// is what it was.
	Exclude string `yaml:"exclude,omitempty" json:",omitempty"`
	// Engagements limits the rule to the engagements with these IDs; empty
	// means every engagement. Left out of the rule's JSON when empty, as
	// Exclude. In a file it is one line (flow), as the docs write it.
	Engagements []string `yaml:"engagements,omitempty,flow" json:",omitempty"`
	Enabled     *bool    `yaml:"enabled,omitempty"`
	File        string   `yaml:"-"`
	re          *regexp.Regexp
}

// ExcludeCode is the one value of a rule's exclude key.
const ExcludeCode = "code"

type Violation struct {
	Rule    string `json:"rule"`
	Level   string `json:"level"`
	Message string `json:"message"`
	Target  string `json:"target"`
	Quote   string `json:"quote,omitempty"`
	// Fail is set when the rule itself could not run (a script that
	// crashed, timed out or printed something that is not JSON): the reason,
	// "invalid output" for unparseable output.
	Fail string `json:"-"`
	// Count is how many matches the row stands for when a pattern found the
	// same wording more than once in the same place (those are one row); 0
	// for one match and for every other kind of rule (Matches).
	Count int `json:"-"`
}

// Matches is how many matches the row stands for: 1 or more.
func (v Violation) Matches() int { return max(v.Count, 1) }

// CountOf is the Count of a row that stands for n matches.
func CountOf(n int) int {
	if n > 1 {
		return n
	}
	return 0
}

// InvalidOutput is the Fail reason of a script whose output is not JSON.
const InvalidOutput = "invalid output"

type Section struct {
	Name string `json:"name"`
	Body string `json:"body"`
}

// Doc is the JSON view of a finding given to rules, scripts and the AI.
type Doc struct {
	ID string `json:"id"`
	// Engagement is the ID of the finding's engagement ("" when the Doc was
	// not read from one: no AI rule and no rule limited to engagements runs
	// then).
	Engagement  string            `json:"engagement"`
	Title       string            `json:"title"`
	Status      string            `json:"status"`
	Severity    string            `json:"severity"`
	CVSS        string            `json:"cvss"`
	CVSSReasons map[string]string `json:"cvss_reasons"`
	// SeverityReason is why Severity differs from the CVSS rating, as the
	// file has it. Without one the JSON has no such key: the script results
	// kept for the finding stay good.
	SeverityReason string            `json:"severity_reason,omitempty"`
	Details        map[string]string `json:"details"`
	Sections       []Section         `json:"sections"`
	Author         string            `json:"author"`
	// CoAuthors are usernames, without the author. Without one the JSON has no
	// such key, as with SeverityReason.
	CoAuthors []string `json:"co_authors,omitempty"`
	// FoundBy are usernames; without the key the author alone found it.
	FoundBy   []string `json:"found_by,omitempty"`
	Reviewers []string `json:"reviewers"`
	// RetestResult is one of workflow.RetestResults, or "" (not a retest, or
	// one without a result yet).
	RetestResult string `json:"retest_result"`
	// Attachments are the files of attachments/ the sections refer to, in
	// order of first use.
	Attachments []string `json:"attachments"`
	// References are the finding's CWE, OWASP and CVE IDs, and no other text
	// that stands among them. Without one the JSON has no such key, as with
	// SeverityReason.
	References []refs.Ref `json:"references,omitempty"`
	// noAI: the engagement takes no AI (engagement.yaml's ai: off). Not in
	// the JSON: a flip changes no script result's key.
	noAI bool
}

// AIOff is why no AI rule, and no Fix with AI, runs for d: "" when one may.
// AI runs only for a finding of a known engagement whose AI is not off.
func (d Doc) AIOff() string {
	if d.Engagement == "" || d.noAI {
		return AIOffWords
	}
	return ""
}

// AIOff is Doc.AIOff for a finding as the store read it.
func AIOff(f *finding.Finding) string {
	return Doc{Engagement: f.Meta.Engagement, noAI: f.Meta.NoAI}.AIOff()
}

// AIOffWords is the refusal of AI work on a finding whose engagement takes
// none.
const AIOffWords = "AI is off for this engagement"

// attachmentUse finds references to the finding's own attachments.
var attachmentUse = regexp.MustCompile(`attachments/([A-Za-z0-9][A-Za-z0-9._-]*)`)

func DocOf(f *finding.Finding) Doc {
	m := f.Meta
	d := Doc{ID: m.ID, Engagement: m.Engagement, noAI: m.NoAI, Title: m.Title, Status: m.Status, Severity: m.Severity, CVSS: m.CVSS,
		CVSSReasons: m.CVSSReasons, SeverityReason: strings.TrimSpace(m.SeverityReason), Details: m.Details, Author: m.Author, CoAuthors: m.CoAuthorNames(), FoundBy: m.FinderNames(), Reviewers: m.Reviewers,
		RetestResult: m.Result(), Attachments: []string{}}
	d.References, _ = refs.Split(m.References.Items())
	seen := map[string]bool{}
	for _, s := range f.Sections {
		d.Sections = append(d.Sections, Section{Name: s.Name, Body: strings.Trim(s.Body, "\n")})
		for _, sub := range attachmentUse.FindAllStringSubmatch(s.Body, -1) {
			if name := strings.TrimRight(sub[1], "."); !seen[name] {
				seen[name] = true
				d.Attachments = append(d.Attachments, name)
			}
		}
	}
	if d.CVSSReasons == nil {
		d.CVSSReasons = map[string]string{}
	}
	if d.Details == nil {
		d.Details = map[string]string{}
	}
	return d
}

type Kind int

const (
	Fast Kind = 1
	Slow Kind = 2
	All       = Fast | Slow
)

// SlowRunner evaluates script and AI rules.
type SlowRunner interface {
	Script(ctx context.Context, r Rule, d Doc) []Violation
	AI(ctx context.Context, r Rule, target, text string) []Violation
}

// Set is a loaded rule directory. Problems are load errors reported as
// error-level violations so a broken rule can't be silently ignored.
type Set struct {
	Dir      string
	Rules    []Rule
	Problems []Violation
}

var checks = map[string]bool{"table-cells-no-backticks": true, "cvss-explained": true, "not-empty": true}

// Load reads every *.yaml/*.yml file in dir. It never fails.
func Load(dir string) *Set {
	s := &Set{Dir: dir}
	names, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	more, _ := filepath.Glob(filepath.Join(dir, "*.yml"))
	names = append(names, more...)
	sort.Strings(names)
	seen := map[string]bool{}
	for _, path := range names {
		file := filepath.Base(path)
		b, err := os.ReadFile(path)
		if err != nil {
			s.Problems = append(s.Problems, fileProblem(file, "rules/"+file, err.Error()))
			continue
		}
		s.add(file, b, seen)
	}
	return s
}

// LoadFiles reads the rule files of a rules folder given by name and
// content (a git tree, say) as Load reads the folder; files other than
// *.yaml and *.yml are skipped.
func LoadFiles(dir string, files map[string][]byte) *Set {
	s := &Set{Dir: dir}
	var names []string
	for n := range files {
		if strings.HasSuffix(n, ".yaml") || strings.HasSuffix(n, ".yml") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	seen := map[string]bool{}
	for _, n := range names {
		s.add(n, files[n], seen)
	}
	return s
}

// NewProblems lists the load problems of after that before did not have
// (by message): what a change of the rule files broke. Admin › Rules and
// a git push refuse a change that has any.
func NewProblems(before, after *Set) []Violation {
	had := map[string]bool{}
	for _, p := range before.Problems {
		had[p.Message] = true
	}
	var out []Violation
	for _, p := range after.Problems {
		if !had[p.Message] {
			out = append(out, p)
		}
	}
	return out
}

// Parse reads one rule file's content as Load would, without the
// directory: its rules and its problems.
func Parse(file string, b []byte) ([]Rule, []Violation) {
	s := &Set{}
	s.add(file, b, map[string]bool{})
	return s.Rules, s.Problems
}

func fileProblem(file, rule, msg string) Violation {
	return Violation{Rule: rule, Level: "error", Target: "rules", Message: "rule invalid (" + file + "): " + msg}
}

// add loads the rules of one file; seen holds the ids loaded so far.
func (s *Set) add(file string, b []byte, seen map[string]bool) {
	problem := func(rule, msg string) { s.Problems = append(s.Problems, fileProblem(file, rule, msg)) }
	var rs []Rule
	var raw []map[string]any
	if err := yaml.Unmarshal(b, &rs); err != nil {
		problem("rules/"+file, err.Error())
		return
	}
	yaml.Unmarshal(b, &raw)
	for i, r := range rs {
		r.File = file
		name := r.ID // a rule without an id: by its file and place
		if name == "" {
			name = fmt.Sprintf("rules/%s#%d", file, i+1)
		}
		// a typo like "levle:" must not be silently ignored
		if i < len(raw) {
			if bad := unknownKeys(raw[i]); len(bad) > 0 {
				problem(name, fmt.Sprintf("%s: unknown field(s) %s", name, strings.Join(bad, ", ")))
				continue
			}
		}
		if err := r.prepare(); err != nil {
			problem(name, err.Error())
			continue
		}
		if seen[r.ID] {
			problem(r.ID, "duplicate rule id "+r.ID)
			continue
		}
		seen[r.ID] = true
		s.Rules = append(s.Rules, r)
	}
}

// ruleKeys are the keys a rule may have: those of Rule's yaml tags.
var ruleKeys = func() map[string]bool {
	keys := map[string]bool{}
	for _, f := range reflect.VisibleFields(reflect.TypeFor[Rule]()) {
		if k, _, _ := strings.Cut(f.Tag.Get("yaml"), ","); k != "" && k != "-" {
			keys[k] = true
		}
	}
	return keys
}()

// engagementID is the form of an engagement's ID (the store's ValidID).
var engagementID = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*$`)

func unknownKeys(m map[string]any) []string {
	var bad []string
	for k := range m {
		if !ruleKeys[k] {
			bad = append(bad, k)
		}
	}
	sort.Strings(bad)
	return bad
}

func (r *Rule) prepare() error {
	if strings.TrimSpace(r.ID) == "" {
		return fmt.Errorf("rule without id")
	}
	if r.Level == "" {
		r.Level = "error"
	}
	if r.Level != "error" && r.Level != "warning" {
		return fmt.Errorf("%s: level %q must be error or warning", r.ID, r.Level)
	}
	kinds := 0
	for _, k := range []string{r.RegexForbid, r.RegexRequire, r.Check, r.Script, r.AI} {
		if k != "" {
			kinds++
		}
	}
	if kinds != 1 {
		return fmt.Errorf("%s: needs exactly one of regex_forbid, regex_require, check, script, ai", r.ID)
	}
	if r.Check != "" && !checks[r.Check] {
		return fmt.Errorf("%s: unknown check %q", r.ID, r.Check)
	}
	if p := r.RegexForbid + r.RegexRequire; p != "" {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("%s: %v", r.ID, err)
		}
		r.re = re
	}
	// a key that is not read must not load: the rule would match code its
	// author believes left out
	switch {
	case r.Exclude == "":
	case r.Exclude != ExcludeCode:
		return fmt.Errorf("%s: unknown exclude %q (use code)", r.ID, r.Exclude)
	case r.re == nil:
		return fmt.Errorf("%s: exclude is for regex_forbid and regex_require only", r.ID)
	}
	// a name that can be no engagement's would limit the rule to nothing
	for _, e := range r.Engagements {
		if !engagementID.MatchString(e) {
			return fmt.Errorf("%s: engagements: %q is not an engagement ID", r.ID, e)
		}
	}
	if r.Target == "" && r.Script == "" {
		r.Target = "text"
	}
	switch t := r.Target; {
	case t == "", t == "title", t == "sections", t == "details", t == "text":
	case strings.HasPrefix(t, "section:") && len(t) > len("section:"):
	case strings.HasPrefix(t, "details:") && len(t) > len("details:"):
	default:
		return fmt.Errorf("%s: unknown target %q (use title, text, sections, details, section:<Name> or details:<Row>)", r.ID, t)
	}
	return nil
}

func (r Rule) message() string {
	if r.Message != "" {
		return r.Message
	}
	return r.ID
}

type part struct {
	Target, Text string
	Kind         string // title | section | details
}

// parts resolves a target to the texts it covers, in document order.
func parts(d Doc, target string) []part {
	var out []part
	addSections := func(only string) {
		for _, s := range d.Sections {
			if only == "" || s.Name == only {
				out = append(out, part{"section:" + s.Name, s.Body, "section"})
			}
		}
	}
	addDetails := func(only string) {
		keys := make([]string, 0, len(d.Details))
		for k := range d.Details {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if only == "" || k == only {
				out = append(out, part{"details:" + k, d.Details[k], "details"})
			}
		}
	}
	switch {
	case target == "title":
		out = append(out, part{"title", d.Title, "title"})
	case target == "sections":
		addSections("")
	case target == "details":
		addDetails("")
	case strings.HasPrefix(target, "section:"):
		name := strings.TrimPrefix(target, "section:")
		addSections(name)
		if len(out) == 0 {
			out = append(out, part{target, "", "section"})
		}
	case strings.HasPrefix(target, "details:"):
		name := strings.TrimPrefix(target, "details:")
		addDetails(name)
		if len(out) == 0 {
			out = append(out, part{target, "", "details"})
		}
	default: // text
		out = append(out, part{"title", d.Title, "title"})
		addSections("")
		addDetails("")
	}
	return out
}

func quote(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > maxQuote {
		return string([]rune(s)[:maxQuote]) + "…"
	}
	return s
}

// cutMessage cuts msg to maxMessage characters and an ….
func cutMessage(msg string) string {
	if utf8.RuneCountInString(msg) > maxMessage {
		return string([]rune(msg)[:maxMessage]) + "…"
	}
	return msg
}

func (r Rule) v(target, msg, q string) Violation {
	return Violation{Rule: r.ID, Level: r.Level, Message: cutMessage(msg), Target: target, Quote: quote(q)}
}

// Run evaluates the set on d. slow may be nil (script/AI rules skipped).
func (s *Set) Run(ctx context.Context, d Doc, cfg config.Config, kinds Kind, slow SlowRunner) []Violation {
	return s.RunProgress(ctx, d, cfg, kinds, slow, nil)
}

// counts reports whether rule r runs for kinds (with slow rules only when
// a runner is given).
func (r Rule) counts(kinds Kind, slow SlowRunner) bool {
	if r.Enabled != nil && !*r.Enabled {
		return false
	}
	if r.re != nil || r.Check != "" {
		return kinds&Fast != 0
	}
	return kinds&Slow != 0 && slow != nil
}

// RunProgress is Run that tells progress (may be nil) how many of the rules
// that run are done: once before the first and after each one.
func (s *Set) RunProgress(ctx context.Context, d Doc, cfg config.Config, kinds Kind, slow SlowRunner, progress func(done, total int)) []Violation {
	return s.RunWith(ctx, d, cfg, kinds, slow, Hooks{Progress: progress})
}

// Hooks follow a run rule by rule. Every field may be nil or empty.
type Hooks struct {
	// Only runs this rule alone (no load problems are reported then).
	Only string
	// Progress tells how many rules are done: once before the first and
	// after each one.
	Progress func(done, total int)
	// Start is called before a rule runs, Done after it with what it found.
	Start func(r Rule)
	Done  func(r Rule, vs []Violation)
	// PerRule, when set, is the time each script or AI rule has for itself
	// (all its questions together): a rule that uses it up fails alone and
	// the rules after it run. Pattern and built-in rules have no timer.
	PerRule time.Duration
}

// Runs returns the rules a run of kinds runs, in order, whatever the
// finding (RunsFor: the ones of one finding).
func (s *Set) Runs(kinds Kind, slow SlowRunner) []Rule {
	var out []Rule
	for _, r := range s.Rules {
		if r.counts(kinds, slow) {
			out = append(out, r)
		}
	}
	return out
}

// For reports whether the rule is one of d's: a rule limited to engagements
// is only theirs, and an AI rule is only for a finding whose engagement is
// known and takes AI (Doc.AIOff). A rule that is not d's does not run, is no
// step of a check and reports nothing.
func (r Rule) For(d Doc) bool {
	if len(r.Engagements) > 0 && !slices.Contains(r.Engagements, d.Engagement) {
		return false
	}
	return r.AI == "" || d.AIOff() == ""
}

// RunsFor returns the rules a run of kinds runs on d, in order.
func (s *Set) RunsFor(d Doc, kinds Kind, slow SlowRunner) []Rule {
	var out []Rule
	for _, r := range s.Rules {
		if r.counts(kinds, slow) && r.For(d) {
			out = append(out, r)
		}
	}
	return out
}

// RunWith evaluates the set on d, telling h about each rule.
func (s *Set) RunWith(ctx context.Context, d Doc, cfg config.Config, kinds Kind, slow SlowRunner, h Hooks) []Violation {
	var out []Violation
	if h.Only == "" {
		out = append(out, s.Problems...)
	}
	ctx = withRun(ctx) // a provider that is down is waited for once
	seen := map[Violation]bool{}
	memo := codeMemo{} // a section's code is found once for all the rules
	run := s.RunsFor(d, kinds, slow)
	if h.Only != "" {
		run = slices.DeleteFunc(run, func(r Rule) bool { return r.ID != h.Only })
	}
	total, done := len(run), 0
	progress := h.Progress
	if progress != nil {
		progress(0, total)
	}
	for _, r := range run {
		if h.Start != nil {
			h.Start(r)
		}
		start := len(out)
		var vs []Violation
		// a slow rule's own time, inside the run's context: what the run
		// carries (the rules' version, a provider that is down) stays
		rctx, end := ctx, context.CancelFunc(func() {})
		if h.PerRule > 0 && r.re == nil && r.Check == "" {
			rctx, end = context.WithTimeout(ctx, h.PerRule)
		}
		switch {
		case r.re != nil || r.Check != "":
			if kinds&Fast != 0 {
				vs = r.fast(d, cfg, memo)
			}
		case r.Script != "":
			if kinds&Slow != 0 && slow != nil {
				vs = slow.Script(rctx, r, d)
			}
		case r.AI != "":
			if kinds&Slow != 0 && slow != nil {
			parts:
				for _, p := range parts(d, r.Target) {
					if strings.TrimSpace(p.Text) == "" {
						continue
					}
					got := slow.AI(rctx, r, p.Target, p.Text)
					vs = append(vs, got...)
					// provider down or not configured: don't repeat for every part
					for _, v := range got {
						if v.Target == "ai" {
							break parts
						}
					}
				}
			}
		}
		end()
		// at most MaxPerRule rows, then one that counts the rest: what the
		// rule's source did not show (its own counting rows) and what is cut
		// here
		rest, shown := 0, vs[:0:0]
		for _, v := range vs {
			if n, ok := More(v); ok {
				rest += n
				continue
			}
			shown = append(shown, v)
		}
		vs, cut := cutRows(shown)
		if rest += cut; rest > 0 {
			vs = append(vs, r.more(rest))
		}
		for _, v := range vs {
			// AI rules run once per target part; collapse repeated notices
			// (e.g. "no AI provider configured") but keep regex repeats.
			if r.AI != "" {
				if seen[v] {
					continue
				}
				seen[v] = true
			}
			out = append(out, v)
		}
		if h.Done != nil {
			h.Done(r, out[start:])
		}
		if done++; progress != nil {
			progress(done, total)
		}
	}
	return out
}

func (r Rule) fast(d Doc, cfg config.Config, memo codeMemo) []Violation {
	var vs []Violation
	switch {
	case r.RegexForbid != "":
		// the matches of every part, up to what RunWith shows and counts
		// (not per part: the count would stop at the first part's rows)
		left := MaxPerRule + MaxCounted + 1
		for _, p := range parts(d, r.Target) {
			if left == 0 {
				break
			}
			if r.Exclude == ExcludeCode && p.Kind == "section" {
				// matched on a copy with the code blanked, so offsets and
				// lines stay; the quote is cut from the text itself
				b := memo.of(p.Text)
				for _, m := range r.re.FindAllStringIndex(b.text, -1) {
					if left == 0 {
						break
					}
					if b.inCode(m[0], m[1]) {
						continue
					}
					left--
					vs = append(vs, r.v(p.Target, r.message(), p.Text[m[0]:m[1]]))
				}
				continue
			}
			for _, m := range r.re.FindAllString(p.Text, left) {
				left--
				vs = append(vs, r.v(p.Target, r.message(), m))
			}
		}
		// the same wording in the same place is one row: each such row says
		// how many matches it stands for
		n := map[[2]string]int{}
		for _, v := range vs {
			n[[2]string{v.Target, v.Quote}]++
		}
		for i, v := range vs {
			if c := n[[2]string{v.Target, v.Quote}]; c > 1 {
				vs[i].Count = c
			}
		}
	case r.RegexRequire != "":
		for _, p := range parts(d, r.Target) {
			text := p.Text
			if r.Exclude == ExcludeCode && p.Kind == "section" {
				b := memo.of(p.Text)
				// a part that is only code is an empty part: what is left
				// of it are the marks around the code
				if text = b.text; strings.Trim(text, " \t\n`~") == "" {
					text = ""
				}
			}
			if strings.TrimSpace(text) == "" && !r.RequireNonempty {
				continue
			}
			if !r.re.MatchString(text) {
				vs = append(vs, r.v(p.Target, r.message(), ""))
			}
		}
	default:
		vs = r.builtin(d, cfg)
	}
	return vs
}

// RunSection evaluates fast rules on a section body being edited and returns
// only the violations for that section (live editor hints).
func (s *Set) RunSection(d Doc, cfg config.Config, section, body string) []Violation {
	// the body as it is saved and as DocOf gives it to the panel's checks
	body = strings.Trim(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	d.Sections = append([]Section(nil), d.Sections...)
	found := false
	for i := range d.Sections {
		if d.Sections[i].Name == section {
			d.Sections[i].Body, found = body, true
		}
	}
	if !found {
		d.Sections = append(d.Sections, Section{Name: section, Body: body})
	}
	var out []Violation
	for _, v := range s.Run(context.Background(), d, cfg, Fast, nil) {
		if v.Target == "section:"+section {
			out = append(out, v)
		}
	}
	return out
}

// Errors returns the messages of error-level violations.
func Errors(vs []Violation) []string {
	var out []string
	for _, v := range vs {
		if v.Level == "error" {
			out = append(out, v.Message)
		}
	}
	return out
}
