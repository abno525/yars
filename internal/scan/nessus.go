package scan

import (
	"cmp"
	"encoding/xml"
	"errors"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

const (
	nessusRoot = "NessusClientData_v2"

	maxTitle = 200
	maxRefs  = 50   // reference lines of one issue
	maxHost  = 2000 // bytes of a host, as a finding takes them
	maxKey   = 100
	// maxHeld is how much of one value is held in memory; Text and Code keep
	// less. The rest is counted only.
	maxHeld = 256 << 10
)

// nessusFields are the elements of a ReportItem that are read.
var nessusFields = []string{"description", "synopsis", "solution", "plugin_output", "cvss3_base_score", "cvss_base_score",
	"see_also", "cve", "cwe", "compliance-check-name"}

// nessusItem is the ReportItem being read: the first value of each element,
// the references of all of them.
type nessusItem struct {
	port, severity, id, name string
	text                     map[string]string
	refs                     issueRefs
	compliance               bool
}

type issueRefs struct{ urls, cves, cwes, owasps []string }

// issueList collects the issues of a file.
type issueList struct {
	lim    limits
	issues []Issue
	byKey  map[string]int   // an issue's place in issues
	seen   []map[string]int // per issue: an asset's place by its key
	refs   []issueRefs      // per issue
	assets int
	kept   int64
}

// nessusFile reads a .nessus file (NessusClientData_v2): Report, ReportHost,
// ReportItem. Every element is known by where it stands, so the policy, which
// can hold any text and the credentials' names, is passed over.
type nessusFile struct {
	issueList
	host, ip string
	item     *nessusItem
}

func (f *nessusFile) start(path []string, t xml.StartElement) string {
	name := t.Name.Local
	at := func(names ...string) bool { return slices.Equal(path, names) }
	switch {
	case name == "ReportHost" && at(nessusRoot, "Report"):
		f.host, f.ip = attr(t, "name"), ""
	case name == "ReportItem" && at(nessusRoot, "Report", "ReportHost"):
		f.item = &nessusItem{port: attr(t, "port"), severity: attr(t, "severity"), id: attr(t, "pluginID"), name: attr(t, "pluginName"), text: map[string]string{}}
	case name == "tag" && at(nessusRoot, "Report", "ReportHost", "HostProperties"):
		if attr(t, "name") == "host-ip" {
			return "host-ip"
		}
	case f.item != nil && len(path) == 4 && slices.Contains(nessusFields, name):
		return name
	}
	return ""
}

func (f *nessusFile) value(field string, v value) {
	if field == "host-ip" {
		f.ip = Line(v.text, maxHost)
		return
	}
	f.item.add(field, v.text)
}

func (f *nessusFile) end(path []string) error {
	if f.item == nil || len(path) != 3 {
		return nil
	}
	it := f.item
	f.item = nil
	return f.add(f.host, f.ip, it)
}

func (f *nessusFile) result() (Result, error) { return f.list("nessus") }

// list is the result of a file of tool.
func (f *issueList) list(tool string) (Result, error) {
	if len(f.issues) == 0 {
		return Result{}, errNoIssues
	}
	for i, r := range f.refs {
		f.issues[i].Refs = refLines(r.urls, r.cves, r.cwes, r.owasps)
	}
	return Result{Tool: tool, Issues: f.issues, Assets: f.assets}, nil
}

// tokenErr is the error of a token: what stopped the reading, else where the
// file is broken. The decoder's own words can quote the file.
func tokenErr(d *xml.Decoder, src *source, err error) error {
	if src.err != nil {
		return src.err
	}
	line, _ := d.InputPos()
	var se *xml.SyntaxError
	if errors.As(err, &se) {
		line = se.Line
	}
	return brokenAt(line)
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name && a.Name.Space == "" {
			return a.Value
		}
	}
	return ""
}

var (
	cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	cweRe = regexp.MustCompile(`^(?:CWE[-:])?([0-9]{1,6})$`)
)

// add takes one element's value.
func (it *nessusItem) add(field, v string) {
	switch field {
	case "compliance-check-name":
		it.compliance = true
	case "see_also":
		for w := range strings.FieldsSeq(v) {
			if len(it.refs.urls) >= maxRefs {
				return
			}
			if u := cleanURL(w); u != "" {
				it.refs.urls = addRef(it.refs.urls, u)
			}
		}
	case "cve":
		if v = strings.ToUpper(strings.TrimSpace(v)); cveRe.MatchString(v) {
			it.refs.cves = addRef(it.refs.cves, v)
		}
	case "cwe":
		if m := cweRe.FindStringSubmatch(strings.ToUpper(strings.TrimSpace(v))); m != nil {
			it.refs.cwes = addRef(it.refs.cwes, "CWE-"+m[1])
		}
	default:
		if strings.TrimSpace(it.text[field]) == "" {
			it.text[field] = v
		}
	}
}

func addRef(l []string, v string) []string {
	if len(l) >= maxRefs || slices.Contains(l, v) {
		return l
	}
	return append(l, v)
}

// urlMarks are the characters of an address that Markdown could read as its
// own, and what stands for them.
var urlMarks = strings.NewReplacer("<", "%3C", ">", "%3E", "[", "%5B", "]", "%5D", "`", "%60", "*", "%2A", `\`, "%5C", `"`, "%22", "|", "%7C", "~", "%7E")

// cleanURL is a web address as a line of Markdown holds it, "" for anything
// else.
func cleanURL(s string) string {
	return escape(webURL(s)) // Markdown makes no link of http://host/_x_
}

// webURL is cleanURL before the line is escaped.
func webURL(s string) string {
	if s = clean(s); len(s) > maxHost {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" || strings.ContainsAny(u.Host, "[<`*\\") {
		return ""
	}
	return urlMarks.Replace(s)
}

// refLines are the references as a Markdown list, at most maxRefs.
func refLines(lists ...[]string) string {
	var b strings.Builder
	n := 0
	for _, l := range lists {
		for _, r := range l {
			if n++; n > maxRefs {
				return b.String()
			}
			if n > 1 {
				b.WriteByte('\n')
			}
			b.WriteString("- " + r)
		}
	}
	return b.String()
}

// keep counts what stays in memory.
func (f *issueList) keep(vs ...string) error {
	for _, v := range vs {
		f.kept += int64(len(v))
	}
	if f.kept > f.lim.kept {
		return f.tooMuchText()
	}
	return nil
}

func (f *issueList) tooMuchText() error {
	return &Error{"more than " + size(f.lim.kept) + " of text"}
}

func (f *issueList) tooManyIssues() error {
	return &Error{"more than " + Thousands(f.lim.issues) + " issues"}
}

func (f *issueList) tooManyAssets() error {
	return &Error{"more than " + Thousands(f.lim.assets) + " assets"}
}

// add puts one item of a host to its issue. An open port (plugin 0), a
// compliance check (one plugin stands for hundreds of them) and an item whose
// host no finding would take are passed over.
func (f *nessusFile) add(host, ip string, it *nessusItem) error {
	id := strings.TrimSpace(it.id)
	if strings.Trim(id, "0") == "" || len(id) > maxKey || it.compliance {
		return nil
	}
	if broken := strings.TrimSpace(host); len(broken) > maxHost || strings.ContainsAny(broken, "\r\n\u0085\u2028\u2029") {
		return nil
	}
	if host = Line(host, maxHost); host == "" {
		return nil
	}
	id = Line(id, maxKey)
	i, err := f.issue(id, cmp.Or(Line(it.name, maxTitle), Line("Plugin "+id, maxTitle)), nessusSeverity(it.severity))
	if err != nil {
		return err
	}
	a := finding.Asset{Host: host, Port: port(it.port)}
	if ip != host {
		a.Note = ip
	}
	if err := f.texts(i, a, it); err != nil {
		return err
	}
	return f.asset(i, a)
}

// issue is the place of the issue key, made with title when it is not there
// yet. It has the highest severity it was found with.
func (f *issueList) issue(key, title, sev string) (int, error) {
	i, ok := f.byKey[key]
	if !ok {
		if len(f.issues) >= f.lim.issues {
			return 0, f.tooManyIssues()
		}
		if err := f.keep(key, title); err != nil {
			return 0, err
		}
		i = len(f.issues)
		f.byKey[key] = i
		f.issues = append(f.issues, Issue{Key: key, Title: title, Severity: sev})
		f.seen = append(f.seen, map[string]int{})
		f.refs = append(f.refs, issueRefs{})
	}
	if is := &f.issues[i]; slices.Index(config.RatingSeverities, sev) < slices.Index(config.RatingSeverities, is.Severity) {
		is.Severity = sev
	}
	return i, nil
}

// asset adds a to issue i, once.
func (f *issueList) asset(i int, a finding.Asset) error {
	k := a.Key()
	if _, there := f.seen[i][k]; there {
		return nil
	}
	if f.assets >= f.lim.assets {
		return f.tooManyAssets()
	}
	f.seen[i][k] = len(f.issues[i].Assets)
	f.assets++
	f.issues[i].Assets = append(f.issues[i].Assets, a)
	return f.keep(a.Host, a.URL, a.Port, a.Note)
}

// set fills to, a text of an issue, with v.
func (f *issueList) set(to *string, v string) error {
	*to = v
	return f.keep(v)
}

// texts fills what issue i has no text for yet from the item it on asset a.
func (f *nessusFile) texts(i int, a finding.Asset, it *nessusItem) error {
	is := &f.issues[i]
	if is.Description == "" {
		d := Text(it.text["description"])
		if d == "" {
			d = Text(it.text["synopsis"])
		}
		if err := f.set(&is.Description, d); err != nil {
			return err
		}
	}
	if is.Solution == "" && !strings.EqualFold(strings.TrimSpace(it.text["solution"]), "n/a") {
		if err := f.set(&is.Solution, Text(it.text["solution"])); err != nil {
			return err
		}
	}
	if is.Score == "" {
		s := score(it.text["cvss3_base_score"])
		if s == "" {
			s = score(it.text["cvss_base_score"])
		}
		if err := f.set(&is.Score, s); err != nil {
			return err
		}
	}
	if is.Evidence == "" {
		if out := Code(it.text["plugin_output"]); out != "" {
			where := a.Host
			if a.Port != "" {
				where = net.JoinHostPort(a.Host, a.Port)
			}
			if err := f.set(&is.Evidence, Text(where)+"\n\n"+out); err != nil {
				return err
			}
		}
	}
	return f.addRefs(i, it.refs)
}

// addRefs adds the references more to issue i, each once.
func (f *issueList) addRefs(i int, more issueRefs) error {
	r := &f.refs[i]
	for _, l := range []struct {
		to   *[]string
		from []string
	}{{&r.urls, more.urls}, {&r.cves, more.cves}, {&r.cwes, more.cwes}, {&r.owasps, more.owasps}} {
		for _, v := range l.from {
			was := len(*l.to)
			if *l.to = addRef(*l.to, v); len(*l.to) > was {
				if err := f.keep(v); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// nessusSeverity is the name of severity 4 to 0.
func nessusSeverity(s string) string {
	switch strings.TrimSpace(s) {
	case "4":
		return "critical"
	case "3":
		return "high"
	case "2":
		return "medium"
	case "1":
		return "low"
	}
	return "info"
}

// score is a CVSS score as the file has it, "" for anything else.
func score(s string) string {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseFloat(s, 64); err != nil || len(s) > 4 || !(n >= 0 && n <= 10) {
		return ""
	}
	return s
}

// port is a port as a finding takes it, "" for 0 and what is none.
func port(s string) string {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return ""
	}
	return strconv.Itoa(n)
}
