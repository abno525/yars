// Package scan reads the files of security scanners into issues. A file is
// untrusted: it is read as a stream, under limits, and no text of it can
// change the structure of a finding.
package scan

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The most characters Text and Code keep of one text.
const (
	maxText = 20000
	maxCode = 4000
)

// cutMark ends a text that was cut.
const cutMark = "[cut]"

// clean is s with LF line ends, without broken UTF-8, control characters
// (tab stays) and the controls that change the direction of text: with those a
// host or a title could show as another one.
func clean(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\r', r == '\u0085', r == '\u2028', r == '\u2029':
			return '\n'
		case r == '\n', r == '\t':
			return r
		case unicode.IsControl(r),
			r >= '\u202a' && r <= '\u202e', r >= '\u2066' && r <= '\u2069', r == '\u200e', r == '\u200f', r == '\u061c':
			return -1
		}
		return r
	}, s)
}

// cut is the first max characters of s, and whether there were more.
func cut(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	n := 0
	for i := range s {
		if n == max {
			return s[:i], true
		}
		n++
	}
	return s, false
}

// itemRe is a list line: its marker and its text.
var itemRe = regexp.MustCompile(`^([-*+]|[0-9]{1,9}[.)])[ \t]+(.+)$`)

// Text is a scanner's plain text as Markdown: its hard-wrapped lines joined
// into paragraphs, its lists kept, nothing of it read as markup.
func Text(s string) string {
	s, more := cut(strings.TrimSpace(clean(s)), maxText)
	var out, block strings.Builder // block: the paragraph or list line being joined
	marker := ""                   // of block, when it is a list line
	sep := ""                      // what stands before block
	flush := func(next string) {
		if block.Len() > 0 {
			out.WriteString(sep + marker + escape(block.String()))
			block.Reset()
			sep = next
		}
	}
	for line := range strings.SplitSeq(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			flush("\n\n")
			if sep != "" {
				sep = "\n\n"
			}
			continue
		}
		if m := itemRe.FindStringSubmatch(line); m != nil {
			if marker == "" { // a list starts after a blank line
				flush("\n\n")
			} else {
				flush("\n")
			}
			marker = m[1] + " "
			if len(m[1]) == 1 {
				marker = "- "
			}
			line = m[2]
		} else if block.Len() == 0 {
			marker = ""
		}
		if block.Len() > 0 {
			block.WriteByte(' ')
		}
		block.WriteString(line)
	}
	flush("")
	if more {
		out.WriteString("\n\n" + cutMark)
	}
	return out.String()
}

var (
	entityRe = regexp.MustCompile(`^&(#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]*);`)
	// startRe is the start of a line that would open a block: a heading, a
	// quote, an underline, a table, a rule, a list
	startRe = regexp.MustCompile(`^([#>=|]|[-+]([ \t]|$)|-[- \t]*$)`)
	// numberRe is the start of a numbered list
	numberRe = regexp.MustCompile(`^([0-9]{1,9})([.)])([ \t]|$)`)
	// addressRe is an address that Markdown makes a link of by itself, up to
	// the first "&" or character that escape puts a backslash before;
	// addressRestRe goes on after the "&"
	addressRe     = regexp.MustCompile(`^(?:https?|ftp)://[-a-zA-Z0-9@:%._+~#=]{1,256}\.[a-z]+(?::\d+)?([/#?][-a-zA-Z0-9@:%_+.~#$!?/=();,'">^{}\]]*)?`)
	addressRestRe = regexp.MustCompile(`^[-a-zA-Z0-9@:%_+.~#$!?/=();,'">^{}\]]*`)
	// addressEndRe is the end of an address that Markdown can leave out of its
	// link
	addressEndRe = regexp.MustCompile(`(?:[?!.,:*_~)]|&[a-zA-Z0-9]+;)+$`)
)

// address is the length of the link that s starts with (0 = none): in it
// nothing is markup, and a backslash would end it. It may be too short, never
// too long. It reads no further than the link: a text can hold thousands.
func address(s string) int {
	m := addressRe.FindStringSubmatchIndex(s)
	if m == nil {
		return 0
	}
	end := m[1]
	for m[2] >= 0 && end < len(s) && s[end] == '&' && !entityAt(s[end:]) {
		end++
		end += len(addressRestRe.FindString(s[end:]))
	}
	return len(addressEndRe.ReplaceAllString(s[:end], ""))
}

// entityAt says whether s starts with what Markdown could read as an entity.
func entityAt(s string) bool { return entityRe.MatchString(s[:min(len(s), 64)]) }

// escape is one line of plain text as Markdown that shows it as it is.
func escape(s string) string {
	var b strings.Builder
	if startRe.MatchString(s) {
		b.WriteByte('\\')
	} else if m := numberRe.FindStringSubmatch(s); m != nil {
		b.WriteString(m[1] + `\`)
		s = s[len(m[1]):]
	}
	tildes := strings.Count(s, "~") > 1
	last := byte(' ')
	for i := 0; i < len(s); i++ {
		if last == ' ' || last == '(' { // where Markdown looks for an address; not after a tab
			if n := address(s[i:]); n > 0 {
				b.WriteString(s[i : i+n])
				last = s[i+n-1]
				i += n - 1
				continue
			}
		}
		c := s[i]
		next := byte(' ')
		if i+1 < len(s) {
			next = s[i+1]
		}
		switch c {
		case '<', '[', '`', '*':
			b.WriteByte('\\')
		case '\\':
			// before a space too: goldmark carries a single one over an address
			// that follows, to the character after it; and before a code span,
			// which starts with a backtick
			if punct(next) || next == ' ' || next == spanMark[0] {
				b.WriteByte('\\')
			}
		case '&':
			if entityAt(s[i:]) {
				b.WriteByte('\\')
			}
		case '~':
			if tildes { // one alone strikes nothing through
				b.WriteByte('\\')
			}
		case '_': // the whole run: between letters or digits Markdown reads it as text
			rest := strings.TrimLeft(s[i:], "_")
			n := len(s) - i - len(rest)
			before, _ := utf8.DecodeLastRuneInString(s[:i])
			after, _ := utf8.DecodeRuneInString(rest)
			if alnum(before) && alnum(after) {
				b.WriteString(s[i : i+n])
			} else {
				b.WriteString(strings.Repeat(`\_`, n))
			}
			i += n - 1
			last = c
			continue
		}
		b.WriteByte(c)
		last = c
	}
	return b.String()
}

func punct(c byte) bool {
	return c > ' ' && c < 0x7f && !alnum(rune(c))
}

func alnum(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r)) }

// Code is s in a fenced block, at most maxCode characters of it.
func Code(s string) string {
	s = strings.TrimRightFunc(clean(s), unicode.IsSpace)
	for { // blank lines before the text go, the first line's indent stays
		line, rest, ok := strings.Cut(s, "\n")
		if !ok || strings.TrimSpace(line) != "" {
			break
		}
		s = rest
	}
	if s == "" {
		return ""
	}
	s, more := cut(s, maxCode)
	if more {
		s += "\n" + cutMark
	}
	run, longest := 0, 2
	for i := range len(s) {
		if s[i] != '`' {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	fence := strings.Repeat("`", longest+1)
	return fence + "\n" + s + "\n" + fence
}

// Cut is Markdown of this package as at most max characters of Markdown, with
// a last paragraph "[cut]" when there was more. A fence or a code span that is
// open at the cut is closed: what a span holds is not escaped.
func Cut(md string, max int) string {
	if _, more := cut(md, max); !more {
		return md
	}
	for keep := max; keep > 0; {
		s, _ := cut(md, keep)
		fence := ""
		for line := range strings.SplitSeq(s, "\n") {
			switch {
			case fence == "" && strings.HasPrefix(line, "```"):
				fence = line[:len(line)-len(strings.TrimLeft(line, "`"))]
			case line == fence:
				fence = ""
			}
		}
		if fence != "" {
			s = strings.TrimSuffix(s, "\n") + "\n" + fence
		} else {
			s = strings.TrimRight(s, "\\ \n")
			if last := s[strings.LastIndexByte(s, '\n')+1:]; !strings.HasPrefix(last, "```") && spanOpen(last) {
				if short, ok := strings.CutSuffix(s, "`"); ok { // nothing in it
					s = strings.TrimRight(short, " \n")
				} else {
					s += "`"
				}
			}
		}
		s += "\n\n" + cutMark
		over := utf8.RuneCountInString(s) - max
		if over <= 0 {
			return s
		}
		keep -= over
	}
	return cutMark
}

// spanOpen says whether a line of this package's Markdown ends in a code span:
// every other backtick has a backslash before it.
func spanOpen(line string) bool {
	open := false
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '`':
			open = !open
		case line[i] == '\\' && !open:
			i++
		}
	}
	return open
}

// Line is s on one line, at most max characters ("…" at the cut).
func Line(s string, max int) string {
	s = strings.Join(strings.Fields(clean(s)), " ")
	if short, more := cut(s, max); more {
		_, n := utf8.DecodeLastRuneInString(short)
		return short[:len(short)-n] + "…"
	}
	return s
}
