package scan

import (
	"regexp"
	"strings"
)

const redacted = "[REDACTED]"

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
