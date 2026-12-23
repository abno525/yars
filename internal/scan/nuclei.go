package scan

import (
	"cmp"
	"net/url"
	"strings"
)

// nucleiFile reads the events Nuclei writes as JSON Lines, one object for each
// match.
type nucleiFile struct {
	issueList
	ev   *nucleiEvent
	seen bool // the first event had a template
}

// nucleiEvent is the event being read: the first value of each member that is
// read, the references of all.
type nucleiEvent struct {
	text    map[string]string
	refs    issueRefs
	results strings.Builder // extracted-results, one a line
}

func (f *nucleiFile) object(path string) {
	if path == "" {
		f.ev = &nucleiEvent{text: map[string]string{}}
	}
}

func (f *nucleiFile) value(path, v string) error {
	switch path {
	case "template-id", "matcher-name", "matcher-status", "matched-at", "host", "port", "ip", "request", "response",
		"info/name", "info/severity", "info/description", "info/remediation", "info/classification/cvss-score":
		if f.ev.text[path] == "" {
			f.ev.text[path] = hold(v)
		}
	case "info/reference", "info/classification/cve-id", "info/classification/cwe-id":
		f.ev.refs.find(hold(v))
	case "extracted-results":
		if f.ev.results.Len() < maxHeld {
			f.ev.results.WriteString(hold(v) + "\n")
		}
	}
	return nil
}

func (f *nucleiFile) end(path string) error {
	if path != "" {
		return nil
	}
	ev := f.ev.text
	id := strings.TrimSpace(ev["template-id"])
	if id == "" {
		if !f.seen {
			return errNoScan
		}
		return nil
	}
	f.seen = true
	if ev["matcher-status"] == "false" { // it did not match: Nuclei writes that when it is asked to
		return nil
	}
	return f.add(id, f.ev)
}

func (f *nucleiFile) result() (Result, error) { return f.list("nuclei") }

// add puts an event to its issue. The matchers of one template find different
// things, so each is an issue.
func (f *nucleiFile) add(id string, ev *nucleiEvent) error {
	key, title := id, cmp.Or(Line(ev.text["info/name"], maxTitle), id)
	if m := Line(ev.text["matcher-name"], maxTitle); m != "" {
		key += ":" + m
		title += " (" + m + ")"
	}
	a := assetAt(cmp.Or(ev.text["matched-at"], ev.text["host"]))
	if a.Host != "" && a.Port == "" && !strings.Contains(a.Host, ":") {
		a.Port = port(ev.text["port"])
	}
	host := a.Host
	if u, err := url.Parse(a.URL); err == nil && a.URL != "" {
		host = u.Hostname()
	}
	if ip := assetHost(ev.text["ip"]); ip != host {
		a.Note = ip
	}
	i, err := f.put(entry{key: key, title: title, severity: cmp.Or(namedSeverity(ev.text["info/severity"]), "info"), score: ev.text["info/classification/cvss-score"],
		description: ev.text["info/description"], solution: ev.text["info/remediation"], refs: ev.refs,
		evidence: func() string {
			return evidence(place(a), Code(ev.results.String()), Code(maskHeaders(ev.text["request"])), Code(maskHeaders(ev.text["response"])))
		}})
	if err != nil || a.Host == "" && a.URL == "" {
		return err
	}
	return f.asset(i, a)
}
