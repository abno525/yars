package scan

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/abno525/yars/internal/finding"
)

// entry is what one line or result of a file says of an issue. The texts are
// the scanner's, evidence is Markdown.
type entry struct {
	key, title, severity, score string
	description, solution       string
	evidence                    func() string // called for the first of an issue only
	refs                        issueRefs
}

// put adds e to its issue, which keeps the first text of each kind, and returns
// the issue's place.
func (f *issueList) put(e entry) (int, error) {
	key := shortKey(e.key)
	i, err := f.issue(key, cmp.Or(Line(e.title, maxTitle), Line(key, maxTitle), "Issue"), e.severity)
	if err != nil {
		return 0, err
	}
	is := &f.issues[i]
	for _, t := range []struct {
		to   *string
		text func() string
	}{
		{&is.Score, func() string { return score(e.score) }},
		{&is.Description, func() string { return Text(e.description) }},
		{&is.Solution, func() string { return Text(e.solution) }},
		{&is.Evidence, e.evidence},
	} {
		if *t.to == "" {
			if err := f.set(t.to, t.text()); err != nil {
				return 0, err
			}
		}
	}
	return i, f.addRefs(i, e.refs)
}

// shortKey is an ID of at most maxKey characters. A longer one is cut and ends
// in a sum of the whole: it stays an ID of its own.
func shortKey(s string) string {
	s = strings.Join(strings.Fields(clean(s)), " ")
	if _, more := cut(s, maxKey); !more {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	short, _ := cut(s, maxKey-17)
	return short + "…" + hex.EncodeToString(sum[:8])
}

// assetURL is s as the address of an asset, "" when it has no scheme or host or
// is longer than a finding takes.
func assetURL(s string) string {
	s = Line(s, 2*maxHost)
	if u, err := url.Parse(s); err != nil || len(s) > maxHost || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return s
}

// assetHost is s as the host of an asset, "" when it is longer than a finding
// takes: one that is cut is another host.
func assetHost(s string) string {
	if s = Line(s, 2*maxHost); len(s) > maxHost {
		return ""
	}
	return s
}

// assetAt is the asset at s: an address with a scheme, else a host with or
// without a port. It is empty when no finding would take it.
func assetAt(s string) finding.Asset {
	if u := assetURL(s); u != "" {
		return finding.Asset{URL: u}
	}
	s = assetHost(s)
	if h, p, err := net.SplitHostPort(s); err == nil && h != "" && port(p) != "" {
		return finding.Asset{Host: h, Port: port(p)}
	}
	return finding.Asset{Host: s}
}

// place names an asset above its evidence.
func place(a finding.Asset) string {
	if a.Host != "" && a.Port != "" {
		return net.JoinHostPort(a.Host, a.Port)
	}
	return cmp.Or(a.Host, a.URL)
}

// evidence is the blocks that hold something under the place at, "" without
// one.
func evidence(at string, blocks ...string) string {
	var out []string
	if at != "" {
		out = append(out, Text(at))
	}
	n := len(out)
	for _, b := range blocks {
		if b != "" {
			out = append(out, b)
		}
	}
	if len(out) == n {
		return ""
	}
	return strings.Join(out, "\n\n")
}

var (
	cveTextRe   = regexp.MustCompile(`(?i)\bCVE-[0-9]{4}-[0-9]{4,19}\b`)
	cweTextRe   = regexp.MustCompile(`(?i)\bCWE-([0-9]{1,6})\b`)
	owaspTextRe = regexp.MustCompile(`\bA(?:0[1-9]|10):20[0-9]{2}\b`)
)

// find adds the web addresses, CVE and CWE numbers and OWASP Top 10 entries
// that s names.
func (r *issueRefs) find(s string) {
	for w := range strings.FieldsSeq(s) {
		if len(r.urls) >= maxRefs {
			break
		}
		if u := cleanURL(strings.TrimRight(w, ",;")); u != "" {
			r.urls = addRef(r.urls, u)
		}
	}
	for _, v := range cveTextRe.FindAllString(s, maxRefs) {
		r.cves = addRef(r.cves, strings.ToUpper(v))
	}
	for _, m := range cweTextRe.FindAllStringSubmatch(s, maxRefs) {
		if n := strings.TrimLeft(m[1], "0"); n != "" {
			r.cwes = addRef(r.cwes, "CWE-"+n)
		}
	}
	for _, v := range owaspTextRe.FindAllString(s, maxRefs) {
		r.owasps = addRef(r.owasps, v)
	}
}
