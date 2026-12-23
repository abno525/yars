package scan

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
)

// maxTool is the most characters of a tool's own name.
const maxTool = 60

// sarifYARS is the tool of a file YARS wrote: its rules are findings.
const sarifYARS = "YARS"

var (
	errNotSARIF21 = &Error{"not SARIF 2.1.0"}
	errManyTools  = &Error{"the file has results of more than one tool"}
)

// sarifKeys are the keys a SARIF file can begin with.
var sarifKeys = []string{"$schema", "version", "runs", "properties", "inlineExternalProperties"}

// sarifFile reads SARIF 2.1.0. A rule can stand behind its results, so those of
// a run are kept by rule until the run ends.
type sarifFile struct {
	issueList
	version, tool string
	anyRun        bool
	run           *sarifRun
	rule          *sarifRule   // being read
	res           *sarifResult // being read
	at            *sarifPlace  // being read
	name          sarifName    // being read
}

type sarifRun struct {
	tool   string
	rules  map[string]*sarifRule
	ids    map[ruleAt]string // the rules' IDs by where they stand
	last   ruleAt            // the rule of an extension read last
	own    int               // rules of the driver read
	n      int               // rules read
	groups []*sarifGroup
	byRule map[string]int // a group's place by its rule's ID, or its number
	assets int
	kept   int64
}

// ruleAt is a rule's place: the number n in the list of the driver, part 0, or
// of the extension part-1. A part under 0 is not known.
type ruleAt struct{ part, n int }

// sarifRule is a rule's texts and what says how bad its results are.
type sarifRule struct {
	id, name, short, full, help, link string
	level, score, severity            string
	refs                              issueRefs
}

// sarifResult is one result.
type sarifResult struct {
	id, index, message    string
	part                  int    // whose rule index is (ruleAt)
	print                 string // a fingerprint
	kind, level, baseline string
	sarifAssets
}

// sarifGroup is the results of one rule: the first's message with its place and
// its fingerprint, and the worst level.
type sarifGroup struct {
	id, message, place, print string
	at                        ruleAt // without an ID
	level                     string
	unset                     bool // a result has no level: the rule says it
	sarifAssets
}

// sarifAssets are assets, each once; the lines of a file are in its note.
type sarifAssets struct {
	list []finding.Asset
	by   map[string]int
}

// add adds a and returns how much more is in memory.
func (l *sarifAssets) add(a finding.Asset) int {
	if l.by == nil {
		l.by = map[string]int{}
	}
	i, ok := l.by[a.Key()]
	if !ok {
		l.by[a.Key()] = len(l.list)
		l.list = append(l.list, a)
		return len(a.Host) + len(a.URL) + len(a.Port) + len(a.Note)
	}
	had := l.list[i].Note
	l.list[i].Note = joinNotes(had, a.Note)
	return len(l.list[i].Note) - len(had)
}

// joinNotes is the note had with the parts of more it lacks, as many as a
// finding takes.
func joinNotes(had, more string) string {
	parts := strings.Split(had, "; ")
	for p := range strings.SplitSeq(more, "; ") {
		switch {
		case p == "" || slices.Contains(parts, p):
			continue
		case had == "":
			had = p
		case len(had)+len("; ")+len(p) > maxHost:
			return had
		default:
			had += "; " + p
		}
		parts = append(parts, p)
	}
	return had
}

// sarifPlace is a location: a file or an address, a line, and names.
type sarifPlace struct{ uri, line, host, link, other string }

type sarifName struct{ name, full, kind string }

const (
	sarifResults   = "runs/results"
	sarifLocations = sarifResults + "/locations"
	sarifLogical   = sarifLocations + "/logicalLocations"
	sarifComponent = sarifResults + "/rule/toolComponent"
	sarifExtension = "runs/tool/extensions"
)

// sarifRulePath is path from a rule on; own: the rule is the driver's.
func sarifRulePath(path string) (rest string, own, ok bool) {
	if rest, ok = strings.CutPrefix(path, "runs/tool/driver/rules"); ok {
		return rest, true, true
	}
	rest, ok = strings.CutPrefix(path, sarifExtension+"/rules")
	return rest, false, ok
}

func (f *sarifFile) object(path string) {
	switch path {
	case "runs":
		f.anyRun = true
		f.run = &sarifRun{rules: map[string]*sarifRule{}, ids: map[ruleAt]string{}, byRule: map[string]int{}}
	case sarifExtension:
		if f.run != nil {
			f.run.last = ruleAt{f.run.last.part + 1, -1}
		}
	case sarifResults:
		f.res = &sarifResult{}
	case sarifComponent:
		if f.res != nil {
			f.res.part = -1 // until its number is read
		}
	case sarifLocations:
		f.at = &sarifPlace{}
	case sarifLogical:
		f.name = sarifName{}
	default:
		if rest, _, ok := sarifRulePath(path); ok && rest == "" {
			f.rule = &sarifRule{}
		}
	}
}

func (f *sarifFile) value(path, v string) error {
	set := func(to *string) {
		if *to == "" {
			*to = hold(v)
		}
	}
	if path == "version" {
		set(&f.version)
	}
	if f.run == nil { // a list where an object belongs
		return nil
	}
	if rest, _, ok := sarifRulePath(path); ok && f.rule != nil {
		r := f.rule
		switch rest {
		case "/id":
			set(&r.id)
		case "/name":
			set(&r.name)
		case "/shortDescription/text":
			set(&r.short)
		case "/fullDescription/text":
			set(&r.full)
		case "/help/text":
			set(&r.help)
		case "/helpUri":
			set(&r.link)
		case "/defaultConfiguration/level":
			set(&r.level)
		case "/properties/security-severity":
			set(&r.score)
		case "/properties/severity":
			set(&r.severity)
		case "/properties/tags":
			r.refs.find(hold(v))
		}
		return nil
	}
	if path == "runs/tool/driver/name" {
		set(&f.run.tool)
	}
	if f.res == nil {
		return nil
	}
	switch path {
	case sarifResults + "/ruleId", sarifResults + "/rule/id":
		set(&f.res.id)
	case sarifResults + "/ruleIndex", sarifResults + "/rule/index":
		set(&f.res.index)
	case sarifComponent + "/index":
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			f.res.part = n + 1
		}
	case sarifResults + "/partialFingerprints/?": // yars/v1: a key with a slash has no name here
		set(&f.res.print)
	case sarifResults + "/message/text":
		set(&f.res.message)
	case sarifResults + "/kind":
		set(&f.res.kind)
	case sarifResults + "/level":
		set(&f.res.level)
	case sarifResults + "/baselineState":
		set(&f.res.baseline)
	}
	if f.at == nil {
		return nil
	}
	switch path {
	case sarifLocations + "/physicalLocation/artifactLocation/uri":
		set(&f.at.uri)
	case sarifLocations + "/physicalLocation/region/startLine":
		set(&f.at.line)
	case sarifLogical + "/name":
		set(&f.name.name)
	case sarifLogical + "/fullyQualifiedName":
		set(&f.name.full)
	case sarifLogical + "/kind":
		set(&f.name.kind)
	}
	return nil
}

func (f *sarifFile) end(path string) error {
	if f.run == nil {
		return nil
	}
	switch path {
	case "runs":
		run := f.run
		f.run, f.rule, f.res, f.at = nil, nil, nil, nil
		return f.addRun(run)
	case sarifResults:
		res := f.res
		f.res, f.at = nil, nil
		if res != nil {
			return f.addResult(res)
		}
	case sarifLocations:
		at := f.at
		f.at = nil
		if at != nil && f.res != nil {
			return f.addPlace(at.asset())
		}
	case sarifLogical:
		if f.at != nil {
			f.at.add(f.name)
		}
	default:
		if rest, own, ok := sarifRulePath(path); ok && rest == "" && f.rule != nil {
			r := f.rule
			f.rule = nil
			return f.addRule(r, own)
		}
	}
	return nil
}

// hold counts n bytes that stay in memory until the run ends.
func (f *sarifFile) hold(n int) error {
	if f.run.kept += int64(n); f.run.kept > f.lim.kept {
		return f.tooMuchText()
	}
	return nil
}

func (f *sarifFile) addRule(r *sarifRule, own bool) error {
	if f.run.n++; f.run.n > f.lim.assets {
		return &Error{"more than " + Thousands(f.lim.assets) + " rules"}
	}
	at := ruleAt{0, f.run.own}
	if own {
		f.run.own++
	} else {
		f.run.last.n++
		at = f.run.last
	}
	f.run.ids[at] = r.id
	n := len(r.id)
	if r.id != "" && f.run.rules[r.id] == nil {
		f.run.rules[r.id] = r
		for _, s := range slices.Concat([]string{r.name, r.short, r.full, r.help, r.link, r.level, r.score, r.severity}, r.refs.urls, r.refs.cves, r.refs.cwes, r.refs.owasps) {
			n += len(s)
		}
	}
	return f.hold(n)
}

// add takes a name of a place. The kinds host and url are those YARS writes.
func (p *sarifPlace) add(n sarifName) {
	to := &p.other
	switch n.kind {
	case "host":
		to = &p.host
	case "url":
		to = &p.link
	}
	if *to == "" {
		*to = cmp.Or(n.full, n.name)
	}
}

// linkPortRe is an address with a port set apart from it, as YARS writes it.
var linkPortRe = regexp.MustCompile(`^(.+) \(:([0-9]{1,5})\)$`)

// asset is a place as an asset: a file, or a name in the code, as its host. It
// is empty when no finding would take it.
func (p *sarifPlace) asset() finding.Asset {
	a := finding.Asset{URL: assetURL(p.uri)}
	if h := assetAt(p.host); p.host != "" && h.Host != "" {
		a.Host, a.Port = h.Host, h.Port
	}
	link := p.link
	if m := linkPortRe.FindStringSubmatch(link); m != nil {
		link = m[1]
		if a.Host == "" {
			a.Port = port(m[2])
		}
	}
	if a.URL == "" {
		a.URL = assetURL(link)
	}
	if a.Host == "" && a.URL == "" {
		a.Host = assetHost(cmp.Or(p.uri, link, p.other))
	}
	if a.Host == "" && a.URL == "" {
		return finding.Asset{}
	}
	if n, err := strconv.Atoi(p.line); err == nil && n > 0 {
		a.Note = "line " + strconv.Itoa(n)
	}
	return a
}

func (f *sarifFile) addPlace(a finding.Asset) error {
	if a == (finding.Asset{}) {
		return nil
	}
	n := f.res.add(a)
	if len(f.res.list) > f.lim.assets {
		return f.tooManyAssets()
	}
	return f.hold(n)
}

// addResult puts a result to those of its rule. One that passed, and one that
// is gone since the last run, is none.
func (f *sarifFile) addResult(res *sarifResult) error {
	run := f.run
	defer func(n int64) { run.kept -= n }(res.size()) // what the group has of it is counted below
	if res.kind == "pass" || res.kind == "notApplicable" || res.baseline == "absent" {
		return nil
	}
	if res.level == "" && res.kind != "" && res.kind != "fail" {
		res.level = "none" // only a failure has another
	}
	key, at := "id "+res.id, ruleAt{res.part, -1}
	if res.id == "" {
		if n, err := strconv.Atoi(res.index); err == nil && n >= 0 && n < f.lim.assets && res.part >= 0 {
			at.n = n
			key = "index " + strconv.Itoa(res.part) + " " + strconv.Itoa(n)
		} else { // none: its message tells it apart
			key = "text " + strings.ToLower(Line(res.message, maxTitle))
		}
	}
	i, ok := run.byRule[key]
	if !ok {
		if len(run.groups) >= f.lim.issues {
			return f.tooManyIssues()
		}
		i = len(run.groups)
		run.byRule[key] = i
		g := &sarifGroup{id: res.id, at: at, message: res.message, print: res.print}
		if len(res.list) > 0 {
			if g.place = place(res.list[0]); res.list[0].Note != "" {
				g.place += ", " + res.list[0].Note
			}
		}
		run.groups = append(run.groups, g)
		if err := f.hold(len(g.id) + len(g.message) + len(g.print)); err != nil {
			return err
		}
	}
	g := run.groups[i]
	if res.level == "" {
		g.unset = true
	} else {
		g.level = worse(g.level, sarifSeverity(res.level))
	}
	for _, a := range res.list {
		was := len(g.list)
		n := g.add(a)
		if run.assets += len(g.list) - was; run.assets > f.lim.assets {
			return f.tooManyAssets()
		}
		if err := f.hold(n); err != nil {
			return err
		}
	}
	return nil
}

func (l *sarifAssets) size() (n int64) {
	for _, a := range l.list {
		n += int64(len(a.Host) + len(a.URL) + len(a.Port) + len(a.Note))
	}
	return n
}

// sarifSeverity is the severity of a level.
func sarifSeverity(level string) string {
	switch level {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	}
	return "info"
}

// worse is the worse of two severities, "" for none.
func worse(a, b string) string {
	if a == "" || b != "" && slices.Index(config.RatingSeverities, b) < slices.Index(config.RatingSeverities, a) {
		return b
	}
	return a
}

// addRun makes issues of a run's results.
func (f *sarifFile) addRun(run *sarifRun) error {
	if len(run.groups) == 0 {
		return nil
	}
	tool := "sarif"
	if name := Line(run.tool, maxTool); name != "" {
		tool += ":" + name
	}
	if f.tool != "" && f.tool != tool {
		return errManyTools
	}
	f.tool = tool
	for _, g := range run.groups {
		if g.id == "" {
			g.id = run.ids[g.at]
		}
		e := run.entryOf(g)
		if e.key == "" {
			continue
		}
		i, err := f.put(e)
		if err != nil {
			return err
		}
		for _, a := range g.list {
			n, there := f.seen[i][a.Key()]
			if !there {
				if err := f.asset(i, a); err != nil {
					return err
				}
				continue
			}
			had := f.issues[i].Assets[n].Note // of another run, or of the rule by its number
			note := joinNotes(had, a.Note)
			f.issues[i].Assets[n].Note = note
			if err := f.keep(note[len(had):]); err != nil {
				return err
			}
		}
	}
	return nil
}

// ruleOf is the rule id. A result can name a part of a rule: "CA1000/1".
func (run *sarifRun) ruleOf(id string) *sarifRule {
	for {
		if r := run.rules[id]; r != nil {
			return r
		}
		i := strings.LastIndexByte(id, '/')
		if i < 0 {
			return &sarifRule{}
		}
		id = id[:i]
	}
}

// entryOf is what a rule and its results say of an issue.
func (run *sarifRun) entryOf(g *sarifGroup) entry {
	r := run.ruleOf(g.id)
	line := Line(g.message, maxTitle)
	e := entry{key: cmp.Or(g.id, strings.ToLower(line)), title: cmp.Or(Line(r.short, maxTitle), Line(r.name, maxTitle), g.id, line),
		severity: g.level, score: r.score, description: r.full, solution: r.help, refs: r.refs}
	if g.unset {
		e.severity = worse(e.severity, sarifSeverity(cmp.Or(r.level, "warning")))
	}
	if s := score(r.score); s != "" {
		n, _ := strconv.ParseFloat(s, 64)
		e.severity = cvss.Rating(n)
	}
	e.refs.find(r.link)
	if cveRe.MatchString(g.id) {
		e.refs.cves = addRef(e.refs.cves, g.id)
	}
	own, sections := "", false
	if run.tool == sarifYARS {
		// "acme/F-001": every engagement has an F-001
		if eng, ok := strings.CutSuffix(g.print, "/"+g.id); ok && eng != "" && g.id != "" {
			e.key = g.print
		}
		if s := namedSeverity(r.severity); s != "" {
			e.severity = s
		}
		own, sections = e.fromYARS(r.help)
	}
	if e.description == "" && !sections {
		e.description, e.solution = e.solution, ""
	}
	if e.solution == e.description {
		e.solution = ""
	}
	message := g.message
	if Line(message, maxTitle) == e.title {
		message = ""
	}
	if e.description == "" {
		e.description, message = message, ""
	}
	if message == e.description {
		message = ""
	}
	e.evidence = func() string {
		return evidence(g.place, Text(message), own)
	}
	return e
}

// fromYARS reads the sections of a finding out of the help YARS wrote, and
// returns the evidence. A section that is none of an issue's texts goes to the
// description. ok is false for a help without sections.
func (e *entry) fromYARS(help string) (evidence string, ok bool) {
	secs, err := finding.Sections([]byte("---\n---\n" + help)) // without front matter
	if err != nil || len(secs) == 0 {
		return "", false
	}
	var about, fix, proof []string
	for _, s := range secs {
		body := strings.TrimSpace(s.Body)
		switch strings.ToLower(s.Name) {
		case "description":
			about = append(about, body)
		case "remediation", "recommendation", "recommendations", "solution":
			fix = append(fix, body)
		case "steps to reproduce", "proof of concept", "evidence":
			proof = append(proof, Code(body))
		case "references":
			e.refs.find(body)
		default:
			about = append(about, s.Name+":\n\n"+body)
		}
	}
	e.description, e.solution = strings.Join(about, "\n\n"), strings.Join(fix, "\n\n")
	return strings.Join(proof, "\n\n"), true
}

func (f *sarifFile) result() (Result, error) {
	switch v := strings.HasPrefix(f.version, "2.1."); {
	case !f.anyRun && !v:
		return Result{}, errNoScan
	case f.anyRun && !v && f.version != "":
		return Result{}, errNotSARIF21
	}
	return f.list(f.tool)
}
