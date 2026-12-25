package scan

import (
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

const (
	maxTitle = 200
	maxRefs  = 50   // reference lines of one issue
	maxHost  = 2000 // bytes of a host, as a finding takes them
	maxKey   = 100
	// maxHeld is how much of one value is held in memory; Text and Code keep
	// less. The rest is counted only.
	maxHeld = 256 << 10
)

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

func addRef(l []string, v string) []string {
	if len(l) >= maxRefs || slices.Contains(l, v) {
		return l
	}
	return append(l, v)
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

// cveRe is a value that is a CVE number and nothing else.
var cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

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
