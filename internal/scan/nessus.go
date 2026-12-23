package scan

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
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
	refs                     nessusRefs
	compliance               bool
}

type nessusRefs struct{ urls, cves, cwes []string }

// nessusFile collects the issues of a file.
type nessusFile struct {
	lim    limits
	issues []Issue
	byKey  map[string]int    // an issue's place in issues
	seen   []map[string]bool // per issue: the keys of its assets
	refs   []nessusRefs      // per issue
	assets int
	kept   int64
}

// readNessus reads a .nessus file (NessusClientData_v2): Report, ReportHost,
// ReportItem. Every element is known by where it stands, so the policy, which
// can hold any text and the credentials' names, is passed over.
func readNessus(ctx context.Context, src *source) (Result, error) {
	d := xml.NewDecoder(src)
	f := nessusFile{lim: src.lim, byKey: map[string]int{}}
	var (
		path  []string // the open elements
		host  string
		ip    string
		item  *nessusItem
		field string // the element being collected ("" = none)
		text  []byte // what is held of it
		total int64  // its bytes in all
		root  bool
	)
	at := func(names ...string) bool { return slices.Equal(path, names) }
	for n := 0; ; n++ {
		if n%1000 == 0 {
			if err := ctx.Err(); err != nil {
				return Result{}, err
			}
		}
		src.next()
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Result{}, nessusErr(d, src, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			if len(path) == 0 {
				if root {
					line, _ := d.InputPos()
					return Result{}, brokenAt(line)
				}
				if name != nessusRoot {
					return Result{}, errNotNessus
				}
				root = true
			}
			if len(path) >= src.lim.depth {
				return Result{}, &Error{"more than " + Thousands(src.lim.depth) + " levels deep"}
			}
			switch {
			case name == "ReportHost" && at(nessusRoot, "Report"):
				host, ip = attr(t, "name"), ""
			case name == "ReportItem" && at(nessusRoot, "Report", "ReportHost"):
				item = &nessusItem{port: attr(t, "port"), severity: attr(t, "severity"), id: attr(t, "pluginID"), name: attr(t, "pluginName"), text: map[string]string{}}
			case name == "tag" && at(nessusRoot, "Report", "ReportHost", "HostProperties"):
				if attr(t, "name") == "host-ip" {
					field = "host-ip"
				}
			case item != nil && len(path) == 4 && slices.Contains(nessusFields, name):
				field = name
			}
			path = append(path, name)
		case xml.CharData:
			if field == "" || len(path) != 5 {
				continue
			}
			// a value can come in pieces (CDATA, a comment between)
			if total += int64(len(t)); total > src.lim.token {
				return Result{}, &Error{"one value is larger than " + size(src.lim.token)}
			}
			text = append(text, t[:min(len(t), maxHeld-len(text))]...)
		case xml.EndElement:
			path = path[:len(path)-1]
			switch {
			case field != "" && len(path) == 4:
				if field == "host-ip" {
					ip = Line(string(text), maxHost)
				} else {
					item.add(field, string(text))
				}
				field, text, total = "", text[:0], 0
			case item != nil && len(path) == 3:
				if err := f.add(host, ip, item); err != nil {
					return Result{}, err
				}
				item = nil
			}
		}
	}
	if !root {
		return Result{}, errNotNessus
	}
	if len(f.issues) == 0 {
		return Result{}, errNoIssues
	}
	for i, r := range f.refs {
		f.issues[i].Refs = refLines(r.urls, r.cves, r.cwes)
	}
	return Result{Tool: "nessus", Issues: f.issues, Assets: f.assets}, nil
}

// nessusErr is the error of a token: what stopped the reading, else where the
// file is broken. The decoder's own words can quote the file.
func nessusErr(d *xml.Decoder, src *source, err error) error {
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
	if s = clean(s); len(s) > maxHost {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" || strings.ContainsAny(u.Host, "[<`*\\") {
		return ""
	}
	return escape(urlMarks.Replace(s)) // Markdown makes no link of http://host/_x_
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
func (f *nessusFile) keep(vs ...string) error {
	for _, v := range vs {
		f.kept += int64(len(v))
	}
	if f.kept > f.lim.kept {
		return &Error{"more than " + size(f.lim.kept) + " of text"}
	}
	return nil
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
	sev := nessusSeverity(it.severity)
	i, ok := f.byKey[id]
	if !ok {
		if len(f.issues) >= f.lim.issues {
			return &Error{"more than " + Thousands(f.lim.issues) + " issues"}
		}
		title := Line(it.name, maxTitle)
		if title == "" {
			title = Line("Plugin "+id, maxTitle)
		}
		if err := f.keep(id, title); err != nil {
			return err
		}
		i = len(f.issues)
		f.byKey[id] = i
		f.issues = append(f.issues, Issue{Key: id, Title: title, Severity: sev})
		f.seen = append(f.seen, map[string]bool{})
		f.refs = append(f.refs, nessusRefs{})
	}
	is := &f.issues[i]
	if slices.Index(config.RatingSeverities, sev) < slices.Index(config.RatingSeverities, is.Severity) {
		is.Severity = sev
	}
	a := finding.Asset{Host: host, Port: port(it.port)}
	if ip != host {
		a.Note = ip
	}
	if err := f.texts(i, a, it); err != nil {
		return err
	}
	if k := a.Key(); !f.seen[i][k] {
		if f.assets >= f.lim.assets {
			return &Error{"more than " + Thousands(f.lim.assets) + " assets"}
		}
		f.seen[i][k] = true
		f.assets++
		is.Assets = append(is.Assets, a)
		return f.keep(a.Host, a.Port, a.Note)
	}
	return nil
}

// texts fills what issue i has no text for yet from the item it on asset a.
func (f *nessusFile) texts(i int, a finding.Asset, it *nessusItem) error {
	is := &f.issues[i]
	set := func(to *string, v string) error {
		*to = v
		return f.keep(v)
	}
	if is.Description == "" {
		d := Text(it.text["description"])
		if d == "" {
			d = Text(it.text["synopsis"])
		}
		if err := set(&is.Description, d); err != nil {
			return err
		}
	}
	if is.Solution == "" && !strings.EqualFold(strings.TrimSpace(it.text["solution"]), "n/a") {
		if err := set(&is.Solution, Text(it.text["solution"])); err != nil {
			return err
		}
	}
	if is.Score == "" {
		s := score(it.text["cvss3_base_score"])
		if s == "" {
			s = score(it.text["cvss_base_score"])
		}
		if err := set(&is.Score, s); err != nil {
			return err
		}
	}
	if is.Evidence == "" {
		if out := Code(it.text["plugin_output"]); out != "" {
			where := a.Host
			if a.Port != "" {
				where = net.JoinHostPort(a.Host, a.Port)
			}
			if err := set(&is.Evidence, Text(where)+"\n\n"+out); err != nil {
				return err
			}
		}
	}
	r := &f.refs[i]
	for _, l := range []struct {
		to   *[]string
		from []string
	}{{&r.urls, it.refs.urls}, {&r.cves, it.refs.cves}, {&r.cwes, it.refs.cwes}} {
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
