package scan

import (
	"html"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxHTML is how many bytes of markup HTML reads.
const maxHTML = 200 << 10

// spanMark stands for a code span in a line that is not escaped yet: clean
// drops it from every text.
const spanMark = "\x01"

// HTML is a fragment of a scanner's HTML as Markdown, under Text's rules:
// paragraphs, lists and code stay, every other tag is dropped.
func HTML(s string) string {
	short := s[:min(len(s), maxHTML)]
	if len(short) < len(s) {
		// not in the middle of a character or a tag
		for len(short) > 0 && !utf8.RuneStart(s[len(short)]) {
			short = short[:len(short)-1]
		}
		if i := strings.LastIndexByte(short, '<'); i > strings.LastIndexByte(short, '>') {
			short = short[:i]
		}
	}
	w := htmlText{left: maxText, more: len(short) < len(s)}
	tags := false
	walkHTML(short, func(text string) bool {
		w.text(text)
		return w.left > 0
	}, func(name, attrs string) bool {
		tags = true
		w.tag(name, attrs)
		return true
	})
	if !tags && !strings.Contains(short, "<!--") {
		return Text(html.UnescapeString(short))
	}
	w.flush()
	if w.more {
		if w.out.Len() > 0 {
			w.out.WriteString("\n\n")
		}
		w.out.WriteString(cutMark)
	}
	return w.out.String()
}

// walkHTML calls text for each text of s, its entities read, and tag for each
// tag by its name in small letters ("p", "/p"), until one returns false.
// Scripts, styles and comments are passed over with what they hold. It reads
// every byte once: the markup is not trusted.
func walkHTML(s string, text func(string) bool, tag func(name, attrs string) bool) {
	lower := asciiLower(s)
	from := 0 // where the text begins
	show := func(to int) bool { return from == to || text(clean(html.UnescapeString(s[from:to]))) }
	for i := 0; i < len(s); {
		n := strings.IndexByte(s[i:], '<')
		if n < 0 || i+n+1 == len(s) {
			break
		}
		i += n
		c := lower[i+1]
		if !(c >= 'a' && c <= 'z') && c != '/' && c != '!' && c != '?' {
			i++
			continue
		}
		if strings.HasPrefix(s[i:], "<!--") {
			end := strings.Index(s[i+4:], "-->")
			if !show(i) || end < 0 {
				return
			}
			i += 4 + end + 3
			from = i
			continue
		}
		end := strings.IndexByte(s[i:], '>')
		if end < 0 {
			break // no tag from here on
		}
		if !show(i) {
			return
		}
		inner := s[i+1 : i+end]
		name := lower[i+1 : i+end]
		if k := strings.IndexFunc(name[1:], func(r rune) bool { return r == '/' || r <= ' ' }); k >= 0 {
			name = name[:k+1]
		}
		if !tag(name, inner[len(name):]) {
			return
		}
		i += end + 1
		if name == "script" || name == "style" {
			end = strings.Index(lower[i:], "</"+name)
			if end < 0 {
				return
			}
			i += end // the end tag is read as any other
		}
		from = i
	}
	show(len(s))
}

// asciiLower is s with small letters, of the same length.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

var hrefRe = regexp.MustCompile(`(?i)(?:^|[\s"'/])href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"']+))`)

// href is the address of an a tag, "" for one that is no web address.
func href(attrs string) string {
	m := hrefRe.FindStringSubmatch(attrs)
	if m == nil {
		return ""
	}
	return webURL(html.UnescapeString(m[1] + m[2] + m[3]))
}

// htmlText writes the texts and tags of walkHTML as Markdown.
type htmlText struct {
	out  strings.Builder
	left int  // how many characters may still come
	more bool // something was cut

	line   strings.Builder // the paragraph or list line being read
	spans  []string        // the code in it, where a spanMark stands
	marker string          // of line, when it is a list line
	item   bool            // the block before was a list line
	lists  []int           // the open lists: the next number, 0 = none

	code, pre bool
	block     strings.Builder // what code or pre holds

	link   string // the address of the open a
	linked strings.Builder
}

// text takes a text between two tags.
func (w *htmlText) text(s string) {
	if !w.pre {
		short := strings.Join(strings.Fields(s), " ")
		if first, _ := utf8.DecodeRuneInString(s); short != "" && unicode.IsSpace(first) {
			short = " " + short
		}
		if last, _ := utf8.DecodeLastRuneInString(s); short == "" || unicode.IsSpace(last) {
			short += " "
		}
		s = short
	}
	s, more := cut(s, w.left)
	w.more = w.more || more
	w.left -= utf8.RuneCountInString(s)
	if w.link != "" {
		w.linked.WriteString(s)
	}
	if w.pre || w.code {
		w.block.WriteString(s)
	} else {
		w.line.WriteString(s)
	}
}

func (w *htmlText) tag(name, attrs string) {
	if w.pre {
		switch name {
		case "br":
			w.block.WriteByte('\n')
		case "/pre":
			w.endPre()
		}
		return
	}
	switch name {
	case "br":
		if w.marker == "" {
			w.flush()
		} else {
			w.text(" ")
		}
	case "td", "th", "/td", "/th":
		w.text(" ")
	case "code", "tt":
		w.code = true
	case "/code", "/tt":
		w.endCode()
		w.code = false
	case "a", "/a":
		w.endLink()
		if name == "a" {
			w.link = href(attrs)
		}
	case "ul", "ol":
		w.flush()
		w.marker = ""
		w.lists = append(w.lists, 0)
		if name == "ol" {
			w.lists[len(w.lists)-1] = 1
		}
	case "/ul", "/ol":
		w.flush()
		w.marker = ""
		w.lists = w.lists[:max(len(w.lists)-1, 0)]
	case "li":
		w.flush()
		w.marker = "- "
		if n := len(w.lists); n > 0 && w.lists[n-1] > 0 {
			w.marker = strconv.Itoa(w.lists[n-1]) + ". "
			w.lists[n-1]++
		}
	case "/li":
		w.flush()
		w.marker = ""
	case "pre":
		w.flush()
		w.marker, w.code, w.pre = "", false, true
	case "p", "/p", "div", "/div", "table", "/table", "tr", "/tr", "hr", "blockquote", "/blockquote", "dl", "/dl", "dt", "/dt", "dd", "/dd",
		"h1", "/h1", "h2", "/h2", "h3", "/h3", "h4", "/h4", "h5", "/h5", "h6", "/h6":
		w.flush()
	}
}

// endCode puts what the code holds into the line. Code with a backtick in it
// is text.
func (w *htmlText) endCode() {
	s := w.block.String()
	w.block.Reset()
	c := strings.Join(strings.Fields(s), " ")
	switch {
	case c == "" || strings.Contains(c, "`"):
		w.line.WriteString(s)
	case strings.HasSuffix(w.line.String(), spanMark): // two spans side by side would be read as one mark
		w.spans[len(w.spans)-1] += c
	default:
		w.spans = append(w.spans, c)
		w.line.WriteString(spanMark)
	}
}

// endLink writes the address of the open a behind its text.
func (w *htmlText) endLink() {
	if t := strings.TrimSpace(w.linked.String()); w.link != "" && t != "" && t != w.link {
		if w.code {
			w.endCode()
		}
		w.line.WriteString(" (" + w.link + ")")
	}
	w.link = ""
	w.linked.Reset()
}

func (w *htmlText) endPre() {
	w.pre = false
	c := Code(w.block.String())
	w.block.Reset()
	w.write(c, false)
}

// flush ends the paragraph or list line being read.
func (w *htmlText) flush() {
	if w.pre {
		w.endPre()
		return
	}
	w.endLink()
	if w.code {
		w.endCode()
	}
	s := escape(w.addressCode(strings.Join(strings.Fields(w.line.String()), " ")))
	w.line.Reset()
	if s == "" {
		return
	}
	var b strings.Builder
	for i, part := range strings.Split(s, spanMark) {
		if i > 0 {
			b.WriteString("`" + w.spans[i-1] + "`")
		}
		b.WriteString(part)
	}
	w.spans = nil
	item := w.marker != ""
	w.write(w.marker+b.String(), item)
	w.marker = ""
}

// addressCode is the line with the code that goes on an address as text:
// Markdown reads a backtick there as part of the link, so it would open no span
// and what the code holds would be markup.
func (w *htmlText) addressCode(line string) string {
	if len(w.spans) == 0 {
		return line
	}
	var b strings.Builder
	var spans []string
	word := 0        // where the last word of b begins
	address := false // it has an address in it
	add := func(s string) {
		at := b.Len()
		b.WriteString(s)
		if i := strings.LastIndexByte(s, ' '); i >= 0 {
			word, address = at+i+1, false
		}
		tail := b.String()[max(word, at-3):] // an address can begin before s
		address = address || strings.Contains(tail, "://") || strings.Contains(tail, "www.")
	}
	for i, part := range strings.Split(line, spanMark) {
		switch {
		case i == 0:
		case address:
			add(w.spans[i-1])
		default:
			spans = append(spans, w.spans[i-1])
			b.WriteString(spanMark)
		}
		add(part)
	}
	w.spans = spans
	return b.String()
}

// write puts a block behind the others.
func (w *htmlText) write(s string, item bool) {
	if s == "" {
		return
	}
	switch {
	case w.out.Len() == 0:
	case item && w.item:
		w.out.WriteByte('\n')
	default:
		w.out.WriteString("\n\n")
	}
	w.item = item
	w.out.WriteString(s)
}
