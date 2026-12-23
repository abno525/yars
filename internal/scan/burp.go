package scan

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/xml"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/abno525/yars/internal/finding"
)

const (
	burpRoot = "issues"
	// burpExtension is the type of every issue an extension made
	burpExtension = "134217728"
	redacted      = "[REDACTED]"
)

// burpFields are the elements of an issue that are read.
var burpFields = []string{"type", "name", "host", "path", "severity", "issueBackground", "remediationBackground", "references",
	"vulnerabilityClassifications", "issueDetail", "remediationDetail"}

// burpItem is the issue being read.
type burpItem struct {
	ip       string
	text     map[string]string
	messages int             // the pairs of request and response seen
	coded    map[string]bool // "request" and "response" in base64
}

// burpFile reads the issues Burp Suite exports as XML.
type burpFile struct {
	issueList
	item *burpItem
}

func (f *burpFile) start(path []string, t xml.StartElement) string {
	name := t.Name.Local
	switch {
	case len(path) == 1 && name == "issue":
		f.item = &burpItem{text: map[string]string{}, coded: map[string]bool{}}
	case f.item == nil:
	case len(path) == 2:
		switch {
		case name == "host":
			f.item.ip = Line(attr(t, "ip"), maxHost)
		case name == "requestresponse":
			f.item.messages++
		}
		if slices.Contains(burpFields, name) {
			return name
		}
	case len(path) == 3 && path[2] == "requestresponse" && f.item.messages == 1 && (name == "request" || name == "response"):
		f.item.coded[name] = attr(t, "base64") == "true"
		return name
	}
	return ""
}

// value keeps the first value of each element.
func (f *burpFile) value(field string, v value) {
	if strings.TrimSpace(f.item.text[field]) != "" {
		return
	}
	if f.item.coded[field] {
		f.item.text[field] = decodeMessage(v)
		return
	}
	f.item.text[field] = v.text
}

func (f *burpFile) end(path []string) error {
	if f.item == nil || len(path) != 1 {
		return nil
	}
	it := f.item
	f.item = nil
	return f.add(it)
}

func (f *burpFile) result() (Result, error) { return f.list("burp") }

// add puts one item to its issue. One marked as a false positive, one with
// neither type nor name and one without a web address are passed over.
func (f *burpFile) add(it *burpItem) error {
	sev := burpSeverity(it.text["severity"])
	key, name := strings.TrimSpace(it.text["type"]), Line(it.text["name"], maxTitle)
	address := burpURL(it.text["host"], it.text["path"])
	if sev == "" || key == "" && name == "" || len(key) > maxKey || address == "" {
		return nil
	}
	key = Line(key, maxKey)
	title := cmp.Or(name, Line("Issue "+key, maxTitle))
	if key == "" || key == burpExtension {
		key += ":" + name
	}
	i, err := f.issue(key, title, sev)
	if err != nil {
		return err
	}
	if err := f.texts(i, address, it); err != nil {
		return err
	}
	return f.asset(i, finding.Asset{URL: address, Note: it.ip})
}

// texts fills what issue i has no text for yet from the item it at address.
func (f *burpFile) texts(i int, address string, it *burpItem) error {
	is := &f.issues[i]
	detail := it.text["issueDetail"]
	if is.Description == "" {
		d := HTML(it.text["issueBackground"])
		if d == "" {
			d, detail = HTML(detail), ""
		}
		if err := f.set(&is.Description, d); err != nil {
			return err
		}
	}
	if is.Solution == "" {
		s := HTML(it.text["remediationBackground"])
		if s == "" {
			s = HTML(it.text["remediationDetail"])
		}
		if err := f.set(&is.Solution, s); err != nil {
			return err
		}
	}
	if is.Evidence == "" {
		blocks := []string{Text(address)}
		for _, b := range []string{HTML(detail), Code(maskHeaders(it.text["request"])), Code(maskHeaders(it.text["response"]))} {
			if b != "" {
				blocks = append(blocks, b)
			}
		}
		if len(blocks) > 1 {
			if err := f.set(&is.Evidence, strings.Join(blocks, "\n\n")); err != nil {
				return err
			}
		}
	}
	return f.addRefs(i, burpRefs(it))
}

var cweTextRe = regexp.MustCompile(`(?i)\bCWE-([0-9]{1,6})\b`)

// burpRefs are the addresses of the references, linked or written out, and the
// CWE numbers of the classifications.
func burpRefs(it *burpItem) issueRefs {
	var r issueRefs
	add := func(address string) bool {
		if address != "" {
			r.urls = addRef(r.urls, escape(address))
		}
		return len(r.urls) < maxRefs
	}
	s := it.text["references"]
	walkHTML(s[:min(len(s), maxHTML)], func(text string) bool {
		for w := range strings.FieldsSeq(text) {
			if !add(webURL(w)) {
				return false
			}
		}
		return true
	}, func(name, attrs string) bool {
		return name != "a" || add(href(attrs))
	})
	s = it.text["vulnerabilityClassifications"]
	for _, m := range cweTextRe.FindAllStringSubmatch(s[:min(len(s), maxHTML)], maxRefs) {
		r.cwes = addRef(r.cwes, "CWE-"+m[1])
	}
	return r
}

// burpSeverity is the name of a severity, "" for an issue that is none.
func burpSeverity(s string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "high", "medium", "low":
		return s
	case "false positive":
		return ""
	}
	return "info"
}

// burpURL is the address of an issue as a finding takes it: that of the host
// alone when it is none with the path, "" when the host is no web address.
func burpURL(host, path string) string {
	for _, s := range []string{host + path, host} {
		if len(s) > 2*maxHost {
			continue
		}
		s = Line(s, 2*maxHost)
		if u, err := url.Parse(s); err == nil && len(s) <= maxHost && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
			return s
		}
	}
	return ""
}

// decodeMessage is an HTTP message out of its base64. A body that is no UTF-8
// is given by its size.
func decodeMessage(v value) string {
	s := strings.Map(func(r rune) rune {
		if r <= ' ' {
			return -1
		}
		return r
	}, v.text)
	b, _ := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "=")) // up to what is broken
	b = bytes.TrimLeft(b, "\r\n")
	head := 0 // where the body begins
	for {
		n := headEnd(b[head:])
		if n < 0 {
			return string(b)
		}
		if head += n; !bytes.HasPrefix(b[head:], []byte("HTTP/")) {
			break
		}
	}
	body := b[head:]
	if v.cut { // it can end in the middle of a character
		for range utf8.UTFMax - 1 {
			if r, n := utf8.DecodeLastRune(body); r != utf8.RuneError || n != 1 {
				break
			}
			body = body[:len(body)-1]
		}
	}
	if utf8.Valid(body) {
		return string(b[:head+len(body)])
	}
	size := len(b) - head
	if v.cut {
		size = int(v.code*3/4) - head
	}
	return string(b[:head]) + "[" + Thousands(size) + " bytes]"
}

// headEnd is where the body of an HTTP message begins, -1 for one that is all
// head.
func headEnd(b []byte) int {
	for i := 0; ; {
		n := bytes.IndexByte(b[i:], '\n')
		if n < 0 {
			return -1
		}
		i += n + 1
		switch {
		case bytes.HasPrefix(b[i:], []byte("\n")):
			return i + 1
		case bytes.HasPrefix(b[i:], []byte("\r\n")):
			return i + 2
		}
	}
}

var (
	headerRe = regexp.MustCompile("^([-!#$%&'*+.^_`|~0-9A-Za-z]+)[ \t]*:(.*)$")
	schemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
	// moreCookieRe is where a second cookie begins in a Set-Cookie that a proxy
	// joined of two
	moreCookieRe = regexp.MustCompile(`,[^,;=]*=`)
	// breaks are the line breaks that end no line of an HTTP message
	breaks = strings.NewReplacer("\r\n", "\n", "\r", " ", "\u0085", " ", "\u2028", " ", "\u2029", " ")
)

// maskHeaders replaces the secret values in the head of an HTTP message: the
// cookies and what stands behind the scheme of an authorization. Names and
// attributes stay, since a missing one can be the finding.
func maskHeaders(msg string) string {
	lines := strings.Split(strings.TrimLeft(clean(breaks.Replace(msg)), "\n"), "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if line == "" {
			if i+1 == len(lines) || !strings.HasPrefix(lines[i+1], "HTTP/") {
				out = append(out, lines[i:]...) // the body
				break
			}
			out = append(out, line)
			continue
		}
		var mask func(string) string
		m := headerRe.FindStringSubmatch(line)
		if m != nil {
			switch strings.ToLower(m[1]) {
			case "cookie":
				mask = maskCookie
			case "set-cookie":
				mask = maskSetCookie
			case "authorization", "proxy-authorization":
				mask = maskAuthorization
			}
		}
		if mask == nil {
			out = append(out, line)
			continue
		}
		// a folded line, and one that is no header, go with their header
		from := i + 1
		for i+1 < len(lines) && lines[i+1] != "" && (strings.ContainsAny(lines[i+1][:1], " \t") || !headerRe.MatchString(lines[i+1])) {
			i++
		}
		v := m[2] + " " + strings.Join(lines[from:i+1], " ")
		out = append(out, m[1]+": "+mask(strings.TrimSpace(v)))
	}
	return strings.Join(out, "\n")
}

// maskPair masks the value of one cookie: "name=[REDACTED]".
func maskPair(s string) string {
	name, v, ok := strings.Cut(strings.TrimSpace(s), "=")
	switch {
	case name == "" && v == "":
		return ""
	case !ok:
		return redacted
	case v == "":
		return name + "="
	}
	return name + "=" + redacted
}

func maskCookie(s string) string {
	parts := strings.Split(s, ";")
	for i, p := range parts {
		parts[i] = maskPair(p)
	}
	return strings.Join(parts, "; ")
}

func maskSetCookie(s string) string {
	parts := strings.Split(s, ";")
	for i, p := range parts {
		if i == 0 {
			parts[i] = maskPair(p)
			continue
		}
		p, next := strings.TrimSpace(p), ""
		if at := moreCookieRe.FindStringIndex(p); at != nil {
			p, next = p[:at[0]], ", "+maskPair(p[at[0]+1:])
		}
		name, _, _ := strings.Cut(p, "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "expires", "max-age", "domain", "path", "secure", "httponly", "samesite", "partitioned", "priority":
		default:
			p = maskPair(p)
		}
		parts[i] = p + next
	}
	return strings.Join(parts, "; ")
}

func maskAuthorization(s string) string {
	switch f := strings.Fields(s); {
	case len(f) == 0:
		return ""
	case len(f) > 1 && schemeRe.MatchString(f[0]):
		return f[0] + " " + redacted
	}
	return redacted
}
