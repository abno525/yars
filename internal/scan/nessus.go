package scan

import (
	"cmp"
	"encoding/xml"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/finding"
)

const nessusRoot = "NessusClientData_v2"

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

var cweRe = regexp.MustCompile(`^(?:CWE[-:])?([0-9]{1,6})$`)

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
