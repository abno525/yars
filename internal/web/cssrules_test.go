package web

import (
	"bytes"
	"errors"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// cssRule is one rule of a stylesheet as it is written. at is "" at the top
// level, else the prelude of the at-rule it stands in ("@container (width <
// 722px)"). Whitespace is collapsed in at and in values (outside strings), and
// each selector is in one spelling (selectorOf).
type cssRule struct {
	at    string
	sels  []string // the selectors of its list
	decls []cssDecl
}

type cssDecl struct{ prop, value string }

// cssSheet is a stylesheet's rules in the order of the file: of two rules as
// specific the later one counts.
type cssSheet struct{ rules []cssRule }

// styleSheet is the embedded static/style.css, parsed once per test binary.
func styleSheet(t *testing.T) *cssSheet {
	t.Helper()
	c, err := embeddedSheet()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var embeddedSheet = sync.OnceValues(func() (*cssSheet, error) {
	b, err := staticFS.ReadFile("static/style.css")
	if err != nil {
		return nil, err
	}
	c, err := parseCSS(string(b))
	if err != nil {
		return nil, fmt.Errorf("style.css: %w", err)
	}
	return c, nil
})

// parseCSS reads a stylesheet. A shape it does not know is an error, never a
// guess: another at-rule (@layer changes the order of the cascade, @import
// may name a remote sheet), a rule inside a rule, an at-rule inside another,
// !important (a later rule no longer counts).
func parseCSS(css string) (*cssSheet, error) {
	var (
		sheet        = &cssSheet{}
		rule         cssRule
		at           string // the open at-rule
		inAt, inRule bool
		text         strings.Builder // since the last "{", ";" or "}", without comments
		open         []byte          // what closes each open bracket
		commentAt    int             // where the last run of comments starts
		commentEnd   = -1            // and ends
	)
	take := func() string {
		s := collapseCSS(text.String())
		text.Reset()
		return s
	}
	declare := func() error {
		s := take()
		if s == "" {
			return nil
		}
		d, ok := declOf(s)
		if !ok {
			return fmt.Errorf("%s is not a declaration", s)
		}
		if important.MatchString(d.value) {
			return fmt.Errorf("the reader does not know !important: %s", s)
		}
		rule.decls = append(rule.decls, d)
		return nil
	}
	step := func(i int) (next int, err error) {
		if strings.HasPrefix(css[i:], "/*") {
			n := strings.Index(css[i+2:], "*/")
			if n < 0 {
				return 0, errors.New("a comment that is not closed")
			}
			next = i + 2 + n + 2
			// what stands before the first and after the last of several
			if i != commentEnd {
				commentAt = i
			}
			commentEnd = next
			if strings.HasPrefix(css[next:], "/*") {
				return next, nil
			}
			if commentAt > 0 && next < len(css) && !cssBreak(css[commentAt-1]) && !cssBreak(css[next]) {
				return 0, errors.New("a comment inside a word")
			}
			return next, nil
		}
		if n, err := wholeCSS(css[i:]); err != nil {
			return 0, err
		} else if n > 0 {
			text.WriteString(css[i : i+n])
			return i + n, nil
		}
		ch := css[i]
		switch {
		case ch == '(':
			open = append(open, ')')
		case ch == '[':
			open = append(open, ']')
		case ch == ')' || ch == ']':
			if len(open) == 0 || open[len(open)-1] != ch {
				return 0, fmt.Errorf("a %c without its opening", ch)
			}
			open = open[:len(open)-1]
		case len(open) > 0:
		case ch == '{':
			s := take()
			if inRule {
				return 0, fmt.Errorf("%s: a rule inside a rule", s)
			}
			if name := atName.FindString(s); name != "" && s != "@font-face" {
				if name != "@media" && name != "@container" && name != "@keyframes" {
					return 0, fmt.Errorf("the reader does not know %s", name)
				}
				if inAt {
					return 0, fmt.Errorf("%s inside another at-rule", name)
				}
				at, inAt = s, true
				return i + 1, nil
			}
			rule, inRule = cssRule{at: at, sels: selectorList(s)}, true
			if slices.Contains(rule.sels, "") {
				return 0, errors.New("an empty selector")
			}
			return i + 1, nil
		case ch == ';':
			if inRule {
				return i + 1, declare()
			}
			s := take()
			if name := atName.FindString(s); name != "" {
				return 0, fmt.Errorf("the reader does not know %s", name)
			}
			return 0, fmt.Errorf("%s; stands outside a rule", s)
		case ch == '}':
			switch {
			case inRule:
				if err := declare(); err != nil {
					return 0, err
				}
				sheet.rules = append(sheet.rules, rule)
				inRule = false
			case inAt:
				if s := take(); s != "" {
					return 0, fmt.Errorf("%s stands outside a rule", s)
				}
				at, inAt = "", false
			default:
				return 0, errors.New("a } without a {")
			}
			return i + 1, nil
		}
		text.WriteByte(ch)
		return i + 1, nil
	}
	for i := 0; i < len(css); {
		next, err := step(i)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineOf(css, i), err)
		}
		i = next
	}
	if inRule || inAt || len(open) > 0 {
		return nil, errors.New("a block or bracket is not closed at the end")
	}
	if s := take(); s != "" {
		return nil, fmt.Errorf("%s stands outside a rule, at the end", s)
	}
	return sheet, nil
}

var (
	atName    = regexp.MustCompile(`^@[\w-]*`)
	important = regexp.MustCompile(`(?i)!\s*important$`)
)

// cssBreak reports whether a word ends at ch, or a combinator stands there.
func cssBreak(ch byte) bool { return strings.IndexByte(" \t\r\n{}()[];:,>+~", ch) >= 0 }

// wholeCSS is the length of the string, the url(…) or the escape css starts
// with, which is kept as it is written; 0 if it starts with none.
func wholeCSS(css string) (int, error) {
	// quoted is the length of the string css[i:] starts with, or -1
	quoted := func(i int) int {
		for j := i + 1; j < len(css) && css[j] != '\n'; j++ {
			if css[j] == '\\' {
				j++
			} else if css[j] == css[i] {
				return j + 1 - i
			}
		}
		return -1
	}
	switch {
	case css == "":
		return 0, nil
	case css[0] == '"' || css[0] == '\'':
		if n := quoted(0); n > 0 {
			return n, nil
		}
		return 0, errors.New("a string that is not closed")
	case css[0] == '\\':
		return min(2, len(css)), nil
	case len(css) >= 4 && strings.EqualFold(css[:4], "url("):
		for i := 4; i < len(css); i++ {
			switch css[i] {
			case ')':
				return i + 1, nil
			case '\\':
				i++
			case '"', '\'':
				n := quoted(i)
				if n < 0 {
					return 0, errors.New("a string that is not closed")
				}
				i += n - 1
			}
		}
		return 0, errors.New("a url( that is not closed")
	}
	return 0, nil
}

// collapseCSS makes each run of whitespace one space, but in a string or a
// url(…), and takes it off both ends.
func collapseCSS(s string) string {
	var b strings.Builder
	space := false
	for i := 0; i < len(s); {
		if strings.IndexByte(" \t\r\n", s[i]) >= 0 {
			space = b.Len() > 0
			i++
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		n, err := wholeCSS(s[i:])
		if n == 0 || err != nil {
			n = 1
		}
		b.WriteString(s[i : i+n])
		i += n
	}
	return b.String()
}

// selectorList splits a rule's selectors at the commas outside brackets and
// strings.
func selectorList(s string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(s); {
		if n, err := wholeCSS(s[i:]); err == nil && n > 0 {
			i += n
			continue
		}
		switch s[i] {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, selectorOf(s[start:i]))
				start = i + 1
			}
		}
		i++
	}
	return append(out, selectorOf(s[start:]))
}

// selectorOf is a selector in one spelling: a space around >, + and ~ and
// after a comma, none inside a bracket's edges, and an attribute's value
// without quotes where it needs none.
func selectorOf(s string) string {
	s = collapseCSS(s)
	var out []byte
	for i := 0; i < len(s); {
		if n, err := wholeCSS(s[i:]); err == nil && n > 0 {
			out = append(out, s[i:i+n]...)
			i += n
			continue
		}
		ch := s[i]
		i++
		switch ch {
		case '[':
			end := i
			for end < len(s) && s[end] != ']' {
				n, err := wholeCSS(s[end:])
				if n == 0 || err != nil {
					n = 1
				}
				end += n
			}
			out = append(append(out, '['), attributeOf(s[i:end])...)
			i = end
			continue
		case '>', '+', '~', ',', ')':
			out = bytes.TrimRight(out, " ")
			if n := len(out); ch != ',' && ch != ')' && n > 0 && out[n-1] != '(' {
				out = append(out, ' ')
			}
		}
		out = append(out, ch)
		if ch == '(' || ch == '>' || ch == '+' || ch == '~' || ch == ',' {
			for i < len(s) && s[i] == ' ' {
				i++
			}
			if ch != '(' {
				out = append(out, ' ')
			}
		}
	}
	return string(bytes.TrimSpace(out))
}

var (
	attrForm  = regexp.MustCompile(`^ ?([\w-]+) ?([~|^$*]?=) ?(?:"([^"'\\]*)"|'([^"'\\]*)'|([\w-]+))( [iIsS])? ?$`)
	plainWord = regexp.MustCompile(`^-?[A-Za-z_][\w-]*$`)
)

// attributeOf is what stands between [ and ] in one spelling; a form it does
// not know stays as it is written.
func attributeOf(s string) string {
	m := attrForm.FindStringSubmatch(s)
	if m == nil {
		return strings.TrimSpace(s)
	}
	v := m[5]
	if v == "" {
		if v = m[3] + m[4]; !plainWord.MatchString(v) {
			v = `"` + v + `"`
		}
	}
	return m[1] + m[2] + v + m[6]
}

// declOf reads "prop: value". A property's name is lower case; a custom one
// keeps its case.
func declOf(s string) (cssDecl, bool) {
	prop, value, ok := strings.Cut(s, ":")
	d := cssDecl{propName(prop), collapseCSS(value)}
	return d, ok && d.prop != ""
}

func propName(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "--") {
		return s
	}
	return strings.ToLower(s)
}

// declsIn is every declaration of the selector sel in at, in their order.
func (c *cssSheet) declsIn(at, sel string) []cssDecl {
	sel = selectorOf(sel)
	var out []cssDecl
	for _, r := range c.rules {
		if r.at == at && slices.Contains(r.sels, sel) {
			out = append(out, r.decls...)
		}
	}
	return out
}

// declIn is the value prop has for the selector sel in at: the last one
// written, as the cascade takes it. A shorthand is not taken apart: ask
// resetsIn whether the value counts alone.
func (c *cssSheet) declIn(at, sel, prop string) (value string, ok bool) {
	prop = propName(prop)
	for _, d := range slices.Backward(c.declsIn(at, sel)) {
		if d.prop == prop {
			return d.value, true
		}
	}
	return "", false
}

// resetsIn is what sel sets in at after its last prop that changes prop or a
// part of it: padding-top after padding, border after border-color.
func (c *cssSheet) resetsIn(at, sel, prop string) []cssDecl {
	prop = propName(prop)
	var out []cssDecl
	for _, d := range slices.Backward(c.declsIn(at, sel)) {
		if d.prop == prop {
			return out
		}
		if cssMeet(d.prop, prop) {
			out = append(out, d)
		}
	}
	return nil
}

// decl is declIn at the top level.
func (c *cssSheet) decl(sel, prop string) (string, bool) { return c.declIn("", sel, prop) }

// hasIn reports whether sel has a rule in at.
func (c *cssSheet) hasIn(at, sel string) bool {
	sel = selectorOf(sel)
	return slices.ContainsFunc(c.rules, func(r cssRule) bool { return r.at == at && slices.Contains(r.sels, sel) })
}

// missingIn lists what sel lacks of decls ("prop: value" each) in at: no
// rule, no such property, another value (wanted and found named), or a later
// declaration that changes it and is not a part wanted too (border-right
// after border).
func (c *cssSheet) missingIn(at, sel string, decls ...string) []string {
	where := strings.TrimSpace(at + " " + sel)
	if !c.hasIn(at, sel) {
		return []string{fmt.Sprintf("%s has no rule; want %s", where, strings.Join(decls, "; "))}
	}
	wanted := func(prop string) bool {
		return slices.ContainsFunc(decls, func(s string) bool { d, _ := declOf(s); return d.prop == prop })
	}
	var out []string
	for _, s := range decls {
		want, ok := declOf(s)
		if !ok {
			out = append(out, fmt.Sprintf("%q is not a declaration", s))
			continue
		}
		if got, ok := c.declIn(at, sel, want.prop); !ok {
			out = append(out, fmt.Sprintf("%s has no %s; want %s", where, want.prop, want.value))
		} else if got != want.value {
			out = append(out, fmt.Sprintf("%s has %s: %s; want %s", where, want.prop, got, want.value))
		} else {
			for _, d := range c.resetsIn(at, sel, want.prop) {
				if !wanted(d.prop) || !cssWithin(d.prop, want.prop) {
					out = append(out, fmt.Sprintf("%s has %s: %s after the wanted %s: %s", where, d.prop, d.value, want.prop, want.value))
				}
			}
		}
	}
	return out
}

// want checks that sel has decls ("prop: value" each) at the top level.
func (c *cssSheet) want(t testing.TB, sel string, decls ...string) {
	t.Helper()
	c.wantIn(t, "", sel, decls...)
}

// wantIn is want in the at-rule at.
func (c *cssSheet) wantIn(t testing.TB, at, sel string, decls ...string) {
	t.Helper()
	for _, m := range c.missingIn(at, sel, decls...) {
		t.Error("style.css: " + m)
	}
}

// exactly is want, and sel sets no other property at the top level.
func (c *cssSheet) exactly(t testing.TB, sel string, decls ...string) {
	t.Helper()
	c.wantIn(t, "", sel, decls...)
	sel = selectorOf(sel)
	var props []string
	for _, s := range decls {
		d, _ := declOf(s)
		props = append(props, d.prop)
	}
	for _, r := range c.rules {
		if r.at != "" || !slices.Contains(r.sels, sel) {
			continue
		}
		for _, d := range r.decls {
			if !slices.Contains(props, d.prop) {
				t.Errorf("style.css: %s has %s: %s too", sel, d.prop, d.value)
			}
		}
	}
}

// The checks that something is not there know a selector in any spelling
// (selectorOf), but one with a typing mistake has no rule, and none, noneIn
// and never pass.

// none checks that no selector ends in sel, in no at-rule either: a longer one
// (.table.x tr for .x tr) is about the same elements.
func (c *cssSheet) none(t testing.TB, sel string) {
	t.Helper()
	for _, r := range c.rules {
		r.endsIn(t, sel)
	}
}

// noneIn is none for the rules in at, an at-rule of the sheet.
func (c *cssSheet) noneIn(t testing.TB, at, sel string) {
	t.Helper()
	var found bool
	for _, r := range c.rules {
		if r.at == at {
			found = true
			r.endsIn(t, sel)
		}
	}
	if !found {
		t.Errorf("style.css: no rule stands in %q", at)
	}
}

// endsIn reports each selector of r that ends in sel.
func (r cssRule) endsIn(t testing.TB, sel string) {
	t.Helper()
	for _, s := range r.sels {
		if strings.HasSuffix(s, selectorOf(sel)) {
			t.Errorf("style.css: %s has a rule", strings.TrimSpace(r.at+" "+s))
		}
	}
}

// fixedHeight is what gives a box a height of its own, or lets it scroll.
var fixedHeight = []string{"height", "max-height", "overflow"}

// never checks that no rule of sel, in any at-rule, sets one of props or a part
// of it, under any name (overflow-y, max-block-size); sel may have no rule.
func (c *cssSheet) never(t testing.TB, sel string, props ...string) {
	t.Helper()
	sel = selectorOf(sel)
	for _, r := range c.rules {
		if !slices.Contains(r.sels, sel) {
			continue
		}
		for _, d := range r.decls {
			if slices.ContainsFunc(props, func(p string) bool { return cssMeet(p, d.prop) }) {
				t.Errorf("style.css: %s has %s: %s", strings.TrimSpace(r.at+" "+sel), d.prop, d.value)
			}
		}
	}
}

// lacks is never for a sel that has a rule at the top level.
func (c *cssSheet) lacks(t testing.TB, sel string, props ...string) {
	t.Helper()
	if !c.hasIn("", sel) {
		t.Errorf("style.css: %s has no rule", sel)
		return
	}
	c.never(t, sel, props...)
}

// selectorsWith is the selectors that contain part, in at-rules too, as often
// as they are written.
func (c *cssSheet) selectorsWith(part string) []string {
	part = selectorOf(part)
	var out []string
	for _, r := range c.rules {
		for _, sel := range r.sels {
			if strings.Contains(sel, part) {
				out = append(out, sel)
			}
		}
	}
	return out
}

// uses is each declaration, in at-rules too, whose value contains part, as
// "sel { prop: value }" with its rule's at-rule and selectors before it.
func (c *cssSheet) uses(part string) []string {
	var out []string
	for _, r := range c.rules {
		for _, d := range r.decls {
			if strings.Contains(d.value, part) {
				out = append(out, fmt.Sprintf("%s { %s: %s }", strings.TrimSpace(r.at+" "+strings.Join(r.sels, ", ")), d.prop, d.value))
			}
		}
	}
	return out
}

// sets is the selectors, in at-rules too, that set prop to value.
func (c *cssSheet) sets(prop, value string) []string {
	want := cssDecl{propName(prop), collapseCSS(value)}
	var out []string
	for _, r := range c.rules {
		if slices.Contains(r.decls, want) {
			out = append(out, r.sels...)
		}
	}
	return out
}

// places is where in the sheet the rules of sel in at stand; none ends the test.
func (c *cssSheet) places(t testing.TB, at, sel string) []int {
	t.Helper()
	sel = selectorOf(sel)
	var out []int
	for i, r := range c.rules {
		if r.at == at && slices.Contains(r.sels, sel) {
			out = append(out, i)
		}
	}
	if len(out) == 0 {
		t.Fatalf("style.css: %s has no rule", strings.TrimSpace(at+" "+sel))
	}
	return out
}

// first is the place of sel's first rule in at, last that of its last.
func (c *cssSheet) first(t testing.TB, at, sel string) int {
	t.Helper()
	return c.places(t, at, sel)[0]
}

func (c *cssSheet) last(t testing.TB, at, sel string) int {
	t.Helper()
	p := c.places(t, at, sel)
	return p[len(p)-1]
}

// after checks that sel's rules in at stand after the top-level rules of each
// of wide that set the same, so that of two as specific they are the ones that
// count. A wide that sets nothing sel's rules set ends the test.
func (c *cssSheet) after(t testing.TB, at, sel string, wide ...string) {
	t.Helper()
	for _, w := range wide {
		if !c.standsAfter(t, at, sel, w) {
			t.Fatalf("style.css: %s and %s have nothing in common", strings.TrimSpace(at+" "+sel), w)
		}
	}
}

// standsAfter reports a top-level rule of wide that stands after a rule of sel
// in at and sets the same, and returns whether any rule of wide does.
func (c *cssSheet) standsAfter(t testing.TB, at, sel, wide string) (meet bool) {
	t.Helper()
	own, others := c.places(t, at, sel), c.places(t, "", wide)
	for _, i := range own {
		for _, j := range others {
			for _, d := range c.rules[j].decls {
				if !slices.ContainsFunc(c.rules[i].decls, func(o cssDecl) bool { return cssMeet(o.prop, d.prop) }) {
					continue
				}
				if meet = true; j >= i {
					t.Errorf("style.css: %s does not stand after %s { %s: %s }", strings.TrimSpace(at+" "+sel), wide, d.prop, d.value)
					return true
				}
			}
		}
	}
	return meet
}

// afterWide checks that no top-level rule of each of sels sets anew what the
// selector's own rules in at set: of two as specific the later one counts.
func afterWide(t testing.TB, css *cssSheet, at string, sels ...string) {
	t.Helper()
	for _, sel := range sels {
		css.standsAfter(t, at, sel, sel)
	}
}

var (
	belowQuery = regexp.MustCompile(`^(@container|@media) \(width < (\d+(?:\.\d+)?)px\)$`)
	rangeQuery = regexp.MustCompile(`^(@container|@media) \((\d+(?:\.\d+)?)px <= width < (\d+(?:\.\d+)?)px\)$`)
)

// under is the one @container or @media that has a rule of sel, and the width
// it stands below. It must be kind (width < Npx) and nothing else: none, more
// than one or another query ends the test.
func (c *cssSheet) under(t testing.TB, sel, kind string) (at string, px float64) {
	t.Helper()
	at = c.query(t, sel)
	m := belowQuery.FindStringSubmatch(at)
	if m == nil || m[1] != kind {
		t.Fatalf("style.css: %s stands in %s, want %s (width < Npx)", sel, at, kind)
	}
	px, _ = strconv.ParseFloat(m[2], 64)
	return at, px
}

// within is under for a range: kind (LOWpx <= width < HIGHpx).
func (c *cssSheet) within(t testing.TB, sel, kind string) (at string, low, high float64) {
	t.Helper()
	at = c.query(t, sel)
	m := rangeQuery.FindStringSubmatch(at)
	if m == nil || m[1] != kind {
		t.Fatalf("style.css: %s stands in %s, want %s (Npx <= width < Npx)", sel, at, kind)
	}
	low, _ = strconv.ParseFloat(m[2], 64)
	high, _ = strconv.ParseFloat(m[3], 64)
	return at, low, high
}

// query is the one @container or @media that has a rule of sel.
func (c *cssSheet) query(t testing.TB, sel string) string {
	t.Helper()
	sel = selectorOf(sel)
	var ats []string
	for _, r := range c.rules {
		if slices.Contains(r.sels, sel) && !slices.Contains(ats, r.at) && (strings.HasPrefix(r.at, "@container") || strings.HasPrefix(r.at, "@media")) {
			ats = append(ats, r.at)
		}
	}
	if len(ats) != 1 {
		t.Fatalf("style.css: %s has rules in %d at-rules, want one: %s", sel, len(ats), strings.Join(ats, ", "))
	}
	return ats[0]
}

// below is under's at-rule, which must have px as its limit.
func (c *cssSheet) below(t testing.TB, sel, kind string, px float64) string {
	t.Helper()
	at, limit := c.under(t, sel, kind)
	if limit != px {
		t.Errorf("style.css: %s stands in %s, want %s (width < %gpx)", sel, at, kind, px)
	}
	return at
}

// readCSS is sel's value in at as read takes it; a value that is not there, is
// none for read, or is changed by a later declaration (resetsIn) ends the test.
func readCSS[T any](t testing.TB, c *cssSheet, at, sel, prop, kind string, read func(string) (T, bool)) T {
	t.Helper()
	where := strings.TrimSpace(at + " " + sel)
	v, ok := c.declIn(at, sel, prop)
	if !ok {
		t.Fatalf("style.css: %s has no %s", where, prop)
	}
	out, ok := read(v)
	if !ok {
		t.Fatalf("style.css: %s has %s: %s, which is no %s", where, prop, v, kind)
	}
	if d := c.resetsIn(at, sel, prop); len(d) > 0 {
		t.Fatalf("style.css: %s has %s: %s after %s: %s", where, d[0].prop, d[0].value, prop, v)
	}
	return out
}

// value is sel's prop as it is written.
func (c *cssSheet) value(t testing.TB, sel, prop string) string {
	t.Helper()
	return readCSS(t, c, "", sel, prop, "value", func(v string) (string, bool) { return v, v != "" })
}

// px is sel's prop, which must be one length and nothing else.
func (c *cssSheet) px(t testing.TB, sel, prop string) float64 {
	t.Helper()
	return c.pxIn(t, "", sel, prop)
}

// pxIn is px in the at-rule at.
func (c *cssSheet) pxIn(t testing.TB, at, sel, prop string) float64 {
	t.Helper()
	return readCSS(t, c, at, sel, prop, "length in px alone", pxOf)
}

// firstPx is the length sel's prop starts with: a border's, a first column's.
func (c *cssSheet) firstPx(t testing.TB, sel, prop string) float64 {
	t.Helper()
	return readCSS(t, c, "", sel, prop, "value that starts with a length in px", firstPxOf)
}

// pctIn is sel's prop in at as a share: 36 for "36%".
func (c *cssSheet) pctIn(t testing.TB, at, sel, prop string) float64 {
	t.Helper()
	return readCSS(t, c, at, sel, prop, "share alone", pctOf)
}

// num is sel's prop as a number without a unit (line-height: 1.2).
func (c *cssSheet) num(t testing.TB, sel, prop string) float64 {
	t.Helper()
	return readCSS(t, c, "", sel, prop, "plain number", func(v string) (float64, bool) {
		n, err := strconv.ParseFloat(v, 64)
		return n, err == nil
	})
}

// box is sel's prop as a padding or margin: top, right, bottom, left.
func (c *cssSheet) box(t testing.TB, sel, prop string) [4]float64 {
	t.Helper()
	return readCSS(t, c, "", sel, prop, "set of one to four lengths in px", boxOf)
}

// calcLess is the N of sel's prop calc(100vh - Npx).
func (c *cssSheet) calcLess(t testing.TB, sel, prop string) float64 {
	t.Helper()
	return readCSS(t, c, "", sel, prop, "calc(100vh - Npx)", calcLessOf)
}

var (
	pxNumber = regexp.MustCompile(`(?:^|[\s(,/])([+-]?(?:\d+(?:\.\d+)?|\.\d+))px\b`)
	pxWhole  = regexp.MustCompile(`^([+-]?(?:\d+(?:\.\d+)?|\.\d+))px$`)
	calcRest = regexp.MustCompile(`^calc\(100vh - (\d+(?:\.\d+)?)px\)$`)
	pctWhole = regexp.MustCompile(`^(\d+(?:\.\d+)?)%$`)
)

// firstNumber is what re's group finds in v.
func firstNumber(re *regexp.Regexp, v string) (float64, bool) {
	m := re.FindStringSubmatch(v)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseFloat(m[1], 64)
	return n, err == nil
}

// pxOf is v as one length: 64 for "64px", 0 for "0". A sum, the larger of two
// or two lengths are none.
func pxOf(v string) (float64, bool) {
	if v == "0" {
		return 0, true
	}
	return firstNumber(pxWhole, v)
}

// firstPxOf is the length v starts with ("1px solid var(--line)" is 1).
func firstPxOf(v string) (float64, bool) {
	first, _, _ := strings.Cut(v, " ")
	return pxOf(first)
}

// pxsOf is every number of px in v, in order.
func pxsOf(v string) []float64 {
	var out []float64
	for _, m := range pxNumber.FindAllStringSubmatch(v, -1) {
		if n, err := strconv.ParseFloat(m[1], 64); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// pctOf is 36 for "36%".
func pctOf(v string) (float64, bool) { return firstNumber(pctWhole, v) }

// calcLessOf is 322 for "calc(100vh - 322px)".
func calcLessOf(v string) (float64, bool) { return firstNumber(calcRest, v) }

// boxOf reads one to four lengths as a padding or margin has them: top,
// right, bottom, left. "0" is 0px.
func boxOf(v string) (box [4]float64, ok bool) {
	f := strings.Fields(v)
	if len(f) == 0 || len(f) > 4 {
		return box, false
	}
	n := make([]float64, len(f))
	for i, s := range f {
		if n[i], ok = pxOf(s); !ok {
			return box, false
		}
	}
	// the side each takes its length from, by how many there are
	for side, from := range [][4]int{{0, 0, 0, 0}, {0, 1, 0, 1}, {0, 1, 2, 1}, {0, 1, 2, 3}}[len(n)-1] {
		box[side] = n[from]
	}
	return box, true
}

var classAttr = regexp.MustCompile(`\sclass="([^"]*)"`)

// tagsWithClass is the opening tags of element name whose class attribute
// holds every class given, in any order, others allowed.
func tagsWithClass(html, name string, classes ...string) []string {
	var out []string
	for _, tag := range regexp.MustCompile(`<`+name+`(?:\s(?:[^>"]|"[^"]*")*)?>`).FindAllString(html, -1) {
		m := classAttr.FindStringSubmatch(tag)
		if m == nil {
			continue
		}
		has := strings.Fields(m[1])
		if !slices.ContainsFunc(classes, func(c string) bool { return !slices.Contains(has, c) }) {
			out = append(out, tag)
		}
	}
	return out
}

// wantClass checks that html has an element name with all of classes.
func wantClass(t *testing.T, html, name string, classes ...string) {
	t.Helper()
	if len(tagsWithClass(html, name, classes...)) == 0 {
		t.Errorf("no <%s> with the classes %s", name, strings.Join(classes, " "))
	}
}

const smallSheet = `
@font-face { font-family: "A"; src: url("a.woff2"); }
@font-face { font-family: "B"; src: url("b.woff2"); }
/* a comment with { braces } and ; */
.a, .b:not(.c, .d) { color: var(--x); }
.e {
  padding: 0 12px;
  font: 600 13px var(--sans);
}
.f::before { content: "a;b}"; background: url(img/a;b.png) no-repeat; }
.m { width: 200px; } .n { width: 96px; }
@container (width < 722px) {
  .m { width: 36%; }
}
.a { color: var(--y); margin: 0; }
@container (width < 722px) { .n { width: 80px; } }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) { --Ink: #EDEFF2; }
}
@keyframes spin { to { transform: rotate(360deg); } }
`

// mustParse is parseCSS of a sheet that is right.
func mustParse(t *testing.T, css string) *cssSheet {
	t.Helper()
	c, err := parseCSS(css)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// wantDecls compares declarations, each as at, selector, property and value.
func wantDecls(t *testing.T, c *cssSheet, want [][4]string) {
	t.Helper()
	for _, w := range want {
		if v, ok := c.declIn(w[0], w[1], w[2]); !ok || v != w[3] {
			t.Errorf("%s %s { %s } is %q (%v), want %q", w[0], w[1], w[2], v, ok, w[3])
		}
	}
}

// The reader keeps the rules in their order, those of an at-rule apart from
// the top level, and of two values for one selector the later one counts.
func TestCSSRulesRead(t *testing.T) {
	c := mustParse(t, smallSheet)
	const narrow, dark = "@container (width < 722px)", "@media (prefers-color-scheme: dark)"
	wantDecls(t, c, [][4]string{
		{"", ".a", "color", "var(--y)"},
		{"", ".b:not(.c, .d)", "color", "var(--x)"},
		{"", ".e", "padding", "0 12px"},
		{"", ".e", "font", "600 13px var(--sans)"},
		{"", ".f::before", "content", `"a;b}"`},
		{"", ".f::before", "background", "url(img/a;b.png) no-repeat"},
		{"", ".a", "margin", "0"},
		{"", ".m", "width", "200px"},
		{narrow, ".m", "width", "36%"},
		{narrow, ".n", "width", "80px"},
		{dark, `:root:not([data-theme="light"])`, "--Ink", "#EDEFF2"},
		{"@keyframes spin", "to", "transform", "rotate(360deg)"},
	})
	if c.hasIn("", ".c") {
		t.Error("the list was split inside :not()")
	}
	if _, ok := c.decl(`:root:not([data-theme="light"])`, "--Ink"); ok {
		t.Error("a rule of the media query is at the top level")
	}
	if _, ok := c.declIn(dark, `:root:not([data-theme="light"])`, "--ink"); ok {
		t.Error("a custom property lost its case")
	}
	var got []string
	for _, r := range c.rules {
		got = append(got, strings.TrimSpace(r.at+" "+strings.Join(r.sels, " | ")))
	}
	want := []string{"@font-face", "@font-face", ".a | .b:not(.c, .d)", ".e", ".f::before", ".m", ".n", narrow + " .m", ".a",
		narrow + " .n", dark + ` :root:not([data-theme=light])`, "@keyframes spin to"}
	if !slices.Equal(got, want) {
		t.Errorf("rules\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The forms of style.css that are easy to misread: quotes in comments, ranges
// and brackets with commas, escapes and two spaces in a string, a selector
// with a colon in quotes, the same at-rule several times.
func TestCSSRulesReadForms(t *testing.T) {
	c := mustParse(t, `
/* the browser's is "grey */
:root, .doc[data-theme="light"] { --sans: "IBM Plex Sans", serif; /* it's } */ --pad: 4px; /* a "quote */ }
.r :is(h3, h4), .r li:has(> input, > p > input) { margin: 0; } /* don't */
:is(.f, .s) th.pick { WIDTH: 56px }
.r #one::before { content: "1\2002·\2002"; }
.r ul { list-style-type: "–  "; }
.q::before { content: "\"};/*"; }
.sadd .btn[value="add:report"] { color: red; }
.u { background: url(a/*b.png)
    no-repeat; mask: url("x)};"); }
@container (560px <= width < 648px) {
  /* the head's */
  .x { width: 96px; /* the tag's */ }
}
@container (width < 560px) { .x { width: 80px; } }
@container (width < 560px) { .y { margin-right: -336px; } }
.i { margin: 0; content: "!important"; } .i { margin: 4px; }
/* the head *//* its slot */.k { height: 24px; }
.l/* the box */> .m,/* and */.n { width: 152px; }
`)
	wantDecls(t, c, [][4]string{
		{"", ":root", "--sans", `"IBM Plex Sans", serif`},
		{"", ":root", "--pad", "4px"},
		{"", `.doc[data-theme="light"]`, "--pad", "4px"},
		{"", ".r :is(h3, h4)", "margin", "0"},
		{"", ".r li:has(> input, > p > input)", "margin", "0"},
		{"", ":is(.f, .s) th.pick", "width", "56px"},
		{"", ".r #one::before", "content", `"1\2002·\2002"`},
		{"", ".r ul", "list-style-type", `"–  "`},
		{"", ".q::before", "content", `"\"};/*"`},
		{"", `.sadd .btn[value="add:report"]`, "color", "red"},
		{"", ".u", "background", "url(a/*b.png) no-repeat"},
		{"", ".u", "mask", `url("x)};")`},
		{"@container (560px <= width < 648px)", ".x", "width", "96px"},
		{"@container (width < 560px)", ".x", "width", "80px"},
		{"@container (width < 560px)", ".y", "margin-right", "-336px"},
		{"", ".i", "margin", "4px"},
		{"", ".i", "content", `"!important"`},
		{"", ".k", "height", "24px"},
		{"", ".l > .m", "width", "152px"},
		{"", ".n", "width", "152px"},
	})
}

// A selector is the same one however it is written.
func TestCSSRulesSelectors(t *testing.T) {
	for want, spelled := range map[string][]string{
		".a > .b":                       {".a>.b", ".a >.b", " .a\n> .b "},
		".a + .b ~ .c":                  {".a+.b~.c", ".a +.b~ .c"},
		".a .b":                         {".a  .b"},
		".a:has(> .b, > p > .c)":        {".a:has(>.b,>p>.c)", ".a:has( > .b , > p > .c )"},
		".a:is(.b, .c)":                 {".a:is(.b,.c)"},
		"[a=b] .c":                      {`[a="b"] .c`, `[a='b'] .c`, `[ a = "b" ] .c`},
		"[a~=b-c]>[d^=e]":               {`[a~="b-c"] > [d^='e']`},
		`[a="x:y"]`:                     {`[a='x:y']`},
		`[a="b > c"] > .d`:              {`[a="b > c"]>.d`},
		`[a="1"]`:                       {`[a='1']`},
		".a:not(:has(> .b[open])) > .c": {".a:not(:has(>.b[open]))>.c"},
	} {
		for _, s := range spelled {
			if got := selectorOf(s); got != selectorOf(want) {
				t.Errorf("%q is %q, %q is %q", s, got, want, selectorOf(want))
			}
		}
	}
	for _, s := range []string{".a > .b", ".a:has(> .b, > p > .c)", ":root:not([a=b])", `.a[b="add:c"]`, "::file-selector-button", ".a :nth-child(2) + .b"} {
		if got := selectorOf(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
	for a, b := range map[string]string{".a .b": ".a.b", ".a > .b": ".a .b", `[a="b c"]`: `[a="b  c"]`, "[a=b]": "[a=c]", ".a :is(.b)": ".a:is(.b)"} {
		if selectorOf(a) == selectorOf(b) {
			t.Errorf("%q and %q are one selector", a, b)
		}
	}
	c := mustParse(t, `.p>.h { order: -1; } .e[data-view="preview"] .v { height: 9px; }`)
	c.want(t, ".p > .h", "order: -1")
	for name, check := range map[string]func(t testing.TB){
		"none":          func(t testing.TB) { c.none(t, ".e[data-view=preview] .v") },
		"never":         func(t testing.TB) { c.never(t, ".p > .h", "order") },
		"selectorsWith": func(t testing.TB) { t.Errorf("%q", c.selectorsWith("[data-view='preview'] .v")[0]) },
	} {
		if got := failsOf(check); len(got) != 1 {
			t.Errorf("%s: %q, want one report", name, got)
		}
	}
}

// What the reader does not know is an error, never a guess.
func TestCSSRulesRefuse(t *testing.T) {
	for css, want := range map[string]string{
		".a { color: red; } }":                          "a } without a {",
		".a { color: red;":                              "not closed",
		"@media print { .a { color: red; }":             "not closed",
		".a { .b { margin: 0; } }":                      "a rule inside a rule",
		"@import url(x.css);":                           "@import",
		"@layer a { .b { margin: 0; } }":                "@layer",
		"@media print { @media (width < 9px) { .a {} }": "inside another at-rule",
		"@media print { color: red; }":                  "outside a rule",
		"color: red;":                                   "outside a rule",
		".a { color red; }":                             "not a declaration",
		".a, { color: red; }":                           "an empty selector",
		"{ color: red; }":                               "an empty selector",
		".a":                                            "outside a rule",
		".a:not(.b { color: red; }":                     "not closed",
		".a { color: red); }":                           "without its opening",
		".a { content: \"x; }":                          "a string that is not closed",
		".a { content: \"x\ny\"; }":                     "a string that is not closed",
		".a { background: url(x; }":                     "a url( that is not closed",
		".a { color: red; } /* x":                       "a comment that is not closed",
		".a { margin: 1px/**/2px; }":                    "a comment inside a word",
		".a { margin: 1px/**//**/2px; }":                "a comment inside a word",
		".a { margin: 0 !important; }":                  "!important",
		".a { margin: 0! IMPORTANT }":                   "!important",
		"@media print { .a { --x: 1px ! important; } }": "!important",
	} {
		if _, err := parseCSS(css); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want one with %q", css, err, want)
		}
	}
}

// What a selector lacks is named with what was wanted and what is there.
func TestCSSRulesMissing(t *testing.T) {
	c := mustParse(t, ".a { color: blue; padding: 0  4px; } @media print { .a { color: red; } }")
	for _, tc := range []struct {
		at, sel, decl string
		want          []string // in the one entry; nil: nothing is missing
	}{
		{"", ".a", "color: red", []string{".a", "color", "red", "blue"}},
		{"", ".a", "padding: 0 4px", nil},
		{"", ".a", "padding:0   4px", nil},
		{"", ".a", "margin: 0", []string{".a", "margin"}},
		{"", ".z", "color: red", []string{".z", "no rule"}},
		{"", ".a", "color", []string{"not a declaration"}},
		{"@media print", ".a", "color: red", nil},
		{"@media print", ".a", "padding: 0 4px", []string{"@media print", "padding"}},
	} {
		got := c.missingIn(tc.at, tc.sel, tc.decl)
		if tc.want == nil {
			if len(got) != 0 {
				t.Errorf("%s %s { %s }: %v", tc.at, tc.sel, tc.decl, got)
			}
			continue
		}
		if len(got) != 1 {
			t.Errorf("%s %s { %s }: %v, want one entry", tc.at, tc.sel, tc.decl, got)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(got[0], w) {
				t.Errorf("%s %s { %s }: %q does not name %q", tc.at, tc.sel, tc.decl, got[0], w)
			}
		}
	}
	if got := c.missingIn("", ".a", "color: red", "margin: 0", "padding: 0 4px"); len(got) != 2 {
		t.Errorf("two of three are missing: %v", got)
	}
	c.want(t, ".a", "color: blue", "padding: 0 4px")
}

// Lengths are read out of a value, also beside a bracket or a comma.
func TestCSSRulesLengths(t *testing.T) {
	for v, want := range map[string]float64{"64px": 64, "33.6px": 33.6, "-336px": -336, "0": 0} {
		if n, ok := pxOf(v); !ok || n != want {
			t.Errorf("pxOf(%q) = %g, %v, want %g", v, n, ok, want)
		}
		if n, ok := firstPxOf(v + " solid"); !ok || n != want {
			t.Errorf("firstPxOf(%q) = %g, %v, want %g", v+" solid", n, ok, want)
		}
	}
	// a sum, the larger of two, two lengths, a declaration that lost its ";"
	for _, v := range []string{"", "auto", "36%", "var(--w-12px)", "12pxx", "calc(24px + 8px)", "calc(100% - 8px)", "max(96px, 30%)", "8px 16px", "0 24px",
		"24px min-width: 0", "1px solid var(--line)"} {
		if n, ok := pxOf(v); ok {
			t.Errorf("pxOf(%q) = %g", v, n)
		}
	}
	for v, want := range map[string]float64{"1px solid var(--line)": 1, "128px 64px 80px minmax(0, 1fr)": 128, "64px": 64} {
		if n, ok := firstPxOf(v); !ok || n != want {
			t.Errorf("firstPxOf(%q) = %g, %v, want %g", v, n, ok, want)
		}
	}
	for _, v := range []string{"", "none", "solid 1px", "calc(1px + 2px) solid", "minmax(168px, 200px) 88px"} {
		if n, ok := firstPxOf(v); ok {
			t.Errorf("firstPxOf(%q) = %g", v, n)
		}
	}
	for v, want := range map[string][4]float64{
		"24px 32px 48px": {24, 32, 48, 32}, "8px": {8, 8, 8, 8}, "8px 16px": {8, 16, 8, 16}, "0": {}, "0 -4px 1.5px 2px": {0, -4, 1.5, 2},
	} {
		if b, ok := boxOf(v); !ok || b != want {
			t.Errorf("boxOf(%q) = %v, %v, want %v", v, b, ok, want)
		}
	}
	for _, v := range []string{"", "auto", "0 auto", "1px 2px 3px 4px 5px", "calc(1px + 2px)"} {
		if b, ok := boxOf(v); ok {
			t.Errorf("boxOf(%q) = %v", v, b)
		}
	}
	if n, ok := calcLessOf("calc(100vh - 322px)"); !ok || n != 322 {
		t.Errorf("calcLessOf = %g, %v", n, ok)
	}
	for _, v := range []string{"100vh", "calc(100vw - 64px)", "calc(100vh - 1em)", "min(calc(100vh - 64px), 9px)"} {
		if n, ok := calcLessOf(v); ok {
			t.Errorf("calcLessOf(%q) = %g", v, n)
		}
	}
	c := mustParse(t, ".a { height: 20px; line-height: 1.2; padding: 1px 2px; max-height: calc(100vh - 40px); }")
	if h, n, b, l := c.px(t, ".a", "height"), c.num(t, ".a", "line-height"), c.box(t, ".a", "padding"), c.calcLess(t, ".a", "max-height"); h != 20 ||
		n != 1.2 || b != [4]float64{1, 2, 1, 2} || l != 40 {
		t.Errorf("read %g, %g, %v, %g", h, n, b, l)
	}
}

// A shorthand after its longhand, or the other way round, changes what the
// page shows: a value that no longer counts alone is not read, and not taken
// for the wanted one.
func TestCSSRulesResets(t *testing.T) {
	for _, tc := range []struct {
		css   string
		check func(t testing.TB, c *cssSheet)
		want  string // in the one report; "": none
	}{
		{".a { padding: 1px 2px; padding-bottom: 90px; }", func(t testing.TB, c *cssSheet) { c.box(t, ".a", "padding") }, "padding-bottom: 90px"},
		{".a { padding-bottom: 90px; padding: 1px 2px; }", func(t testing.TB, c *cssSheet) { c.box(t, ".a", "padding") }, ""},
		{".a { padding: 1px; padding-top: 2px; padding: 3px; }", func(t testing.TB, c *cssSheet) { c.box(t, ".a", "padding") }, ""},
		{".a { padding: 1px; } .a { padding-block: 9px; }", func(t testing.TB, c *cssSheet) { c.box(t, ".a", "padding") }, "padding-block: 9px"},
		{".a { padding: 1px; } .b { padding-top: 9px; }", func(t testing.TB, c *cssSheet) { c.box(t, ".a", "padding") }, ""},
		{".a { padding: 1px; } @media print { .a { padding-top: 9px; } }", func(t testing.TB, c *cssSheet) { c.box(t, ".a", "padding") }, ""},
		{".a { gap: 24px; row-gap: 40px; }", func(t testing.TB, c *cssSheet) { c.px(t, ".a", "gap") }, "row-gap: 40px"},
		{".a { line-height: 1.2; font: 700 40px/1.4 var(--sans); }", func(t testing.TB, c *cssSheet) { c.num(t, ".a", "line-height") }, "font: 700"},
		{".a { border: 1px solid; border-width: 3px; }", func(t testing.TB, c *cssSheet) { c.firstPx(t, ".a", "border") }, "border-width: 3px"},
		{".a { max-height: calc(100vh - 9px); max-block-size: 1px; }", func(t testing.TB, c *cssSheet) { c.calcLess(t, ".a", "max-height") }, "max-block-size: 1px"},
		{".a { width: 20%; inline-size: 1px; }", func(t testing.TB, c *cssSheet) { c.pctIn(t, "", ".a", "width") }, "inline-size: 1px"},
		{".a { background: var(--x); background-color: red; }", func(t testing.TB, c *cssSheet) { c.value(t, ".a", "background") }, "background-color: red"},

		{".a { border-color: blue; border: 1px solid red; }", func(t testing.TB, c *cssSheet) { c.want(t, ".a", "border-color: blue") }, "border: 1px solid red"},
		{".a { margin: 0; margin-bottom: 16px; }", func(t testing.TB, c *cssSheet) { c.want(t, ".a", "margin: 0") }, "margin-bottom: 16px"},
		{".a { border: 0; border-right: 1px solid; }", func(t testing.TB, c *cssSheet) { c.want(t, ".a", "border: 0", "border-right: 1px solid") }, ""},
		{".a { border-right: 1px solid; border: 0; }", func(t testing.TB, c *cssSheet) { c.want(t, ".a", "border: 0", "border-right: 1px solid") }, "border: 0"},
		{".a { overflow: hidden; overflow-wrap: anywhere; flex: none; flex-direction: column; }", func(t testing.TB, c *cssSheet) { c.want(t, ".a", "overflow: hidden", "flex: none") }, ""},
	} {
		c := mustParse(t, tc.css)
		got := failsOf(func(t testing.TB) { tc.check(t, c) })
		if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || !strings.Contains(got[0], tc.want)) {
			t.Errorf("%s: %q, want one report with %q", tc.css, got, tc.want)
		}
	}
}

// failLog takes what a check reports, so that a test can see it fail.
type failLog struct {
	testing.TB
	got []string
}

func (l *failLog) Helper()                   {}
func (l *failLog) Error(args ...any)         { l.got = append(l.got, fmt.Sprint(args...)) }
func (l *failLog) Errorf(f string, a ...any) { l.got = append(l.got, fmt.Sprintf(f, a...)) }
func (l *failLog) Fatalf(f string, a ...any) { l.Errorf(f, a...); panic(l) }

// failsOf is what check reports, up to the failure that ends it.
func failsOf(check func(t testing.TB)) (got []string) {
	l := &failLog{}
	defer func() {
		if p := recover(); p != nil && p != any(l) {
			panic(p)
		}
		got = l.got
	}()
	check(l)
	return l.got
}

const checkSheet = `
.a, .a .x { color: red; width: 10px; }
.b { width: 20%; }
.c:has(.x) { background: url(x.png) var(--k); width: 10px; }
@container (width < 720px) {
  .a { width: 8px; }
  .n { overflow: auto; width: 30%; }
  .m { height: 4px; }
}
@container (560px <= width < 648px) { .m { height: 5px; } .r { color: blue; } }
@media (prefers-color-scheme: dark) { .k { color: blue; } }
@keyframes spin { to { color: blue; } }
.b { width: 24%; height: 2px; }
.late { margin: 0; }
@container (width < 720px) { .late, .n { margin: 4px; padding: 0; } }
@media (width >= 900px) { .w { color: blue; } }
@container (width < 720px) { .table.l tr { color: blue; } .g { margin: 1px; } }
@container not (width < 720px) { .u1 { color: blue; } }
@container side (width < 720px) { .u2 { color: blue; } }
@media print and (width < 720px) { .u3 { color: blue; } }
@container (width < 720px) and (height < 400px) { .u4 { color: blue; } }
.late { height: 3px; }
.g { margin-top: 9px; overflow-x: clip; }
`

// Each check reports what it is there for, and nothing on a sheet that is right.
func TestCSSRulesChecks(t *testing.T) {
	c := mustParse(t, checkSheet)
	const narrow = "@container (width < 720px)"
	for _, tc := range []struct {
		name  string
		check func(t testing.TB)
		want  []string // in the one report; nil: none
	}{
		{"no rule", func(t testing.TB) { c.none(t, ".z") }, nil},
		{"a rule at the top", func(t testing.TB) { c.none(t, ".c:has(.x)") }, []string{".c:has(.x)"}},
		{"a rule in an at-rule only", func(t testing.TB) { c.none(t, ".k") }, []string{"dark) .k"}},

		{"lacks", func(t testing.TB) { c.lacks(t, ".a", "height", "margin") }, nil},
		{"lacks, set at the top", func(t testing.TB) { c.lacks(t, ".a", "height", "color") }, []string{".a", "color", "red"}},
		{"lacks, set in an at-rule only", func(t testing.TB) { c.lacks(t, ".late", "color", "padding") }, []string{narrow, ".late", "padding: 0"}},
		{"lacks without a rule", func(t testing.TB) { c.lacks(t, ".z", "color") }, []string{".z", "no rule"}},
		{"lacks with a rule in an at-rule only", func(t testing.TB) { c.lacks(t, ".n", "color") }, []string{".n", "no rule"}},

		{"never without a rule", func(t testing.TB) { c.never(t, ".z", "color") }, nil},
		{"never", func(t testing.TB) { c.never(t, ".n", "height") }, nil},
		{"never, set in an at-rule", func(t testing.TB) { c.never(t, ".n", "height", "overflow") }, []string{narrow, ".n", "overflow: auto"}},
		{"never, a part of it", func(t testing.TB) { c.never(t, ".g", fixedHeight...) }, []string{".g", "overflow-x: clip"}},
		{"never, the whole of it", func(t testing.TB) { c.never(t, ".late", "padding-inline-start") }, []string{narrow, ".late", "padding: 0"}},

		{"exactly", func(t testing.TB) { c.exactly(t, ".b", "height: 2px", "width: 24%") }, nil},
		{"exactly, one more", func(t testing.TB) { c.exactly(t, ".c:has(.x)", "width: 10px") }, []string{".c:has(.x)", "background: url(x.png)"}},
		{"exactly, another value", func(t testing.TB) { c.exactly(t, ".b", "height: 3px", "width: 24%") }, []string{".b", "3px", "2px"}},

		{"wantIn", func(t testing.TB) { c.wantIn(t, narrow, ".n", "width: 30%", "margin: 4px") }, nil},
		{"wantIn, the top level's value", func(t testing.TB) { c.wantIn(t, narrow, ".a", "width: 10px") }, []string{narrow, "10px", "8px"}},
		{"noneIn", func(t testing.TB) { c.noneIn(t, narrow, ".b") }, nil},
		{"noneIn, a rule", func(t testing.TB) { c.noneIn(t, narrow, ".m") }, []string{narrow, ".m"}},
		{"noneIn, no such at-rule", func(t testing.TB) { c.noneIn(t, "@container (width < 72px)", ".n") }, []string{"72px"}},

		{"none, the end of a longer selector", func(t testing.TB) { c.none(t, ".l tr") }, []string{narrow, ".table.l tr"}},
		{"noneIn, the end of a longer selector", func(t testing.TB) { c.noneIn(t, narrow, ".l tr") }, []string{narrow, ".table.l tr"}},
		{"noneIn, the start of a longer selector", func(t testing.TB) { c.noneIn(t, narrow, ".table.l") }, nil},

		{"after", func(t testing.TB) { c.after(t, narrow, ".a", ".a", ".a .x") }, nil},
		{"after, at the top", func(t testing.TB) { c.after(t, "", ".g", ".late") }, nil},
		{"after, but before the last one", func(t testing.TB) { c.after(t, narrow, ".a", ".a", ".b") }, []string{narrow + " .a", ".b", "width: 24%"}},
		{"after, a later rule with another property", func(t testing.TB) { c.after(t, narrow, ".n", ".late") }, nil},
		{"after, but its first one is before", func(t testing.TB) { c.after(t, narrow, ".n", ".g") }, []string{narrow + " .n", ".g", "overflow-x: clip"}},
		{"after, no property of both", func(t testing.TB) { c.after(t, "", ".late", ".c:has(.x)") }, []string{".late", ".c:has(.x)", "nothing in common"}},
		{"after without a rule", func(t testing.TB) { c.after(t, narrow, ".b", ".a") }, []string{narrow + " .b", "no rule"}},
		{"after a rule that is not there", func(t testing.TB) { c.after(t, narrow, ".a", ".n") }, []string{".n", "no rule"}},
		{"afterWide", func(t testing.TB) { afterWide(t, c, narrow, ".a", ".late") }, nil},
		{"afterWide, a property set again", func(t testing.TB) { afterWide(t, c, narrow, ".a", ".g") }, []string{narrow + " .g", "margin-top: 9px"}},
		{"afterWide without a rule", func(t testing.TB) { afterWide(t, c, narrow, ".n") }, []string{".n", "no rule"}},

		{"under, two at-rules", func(t testing.TB) { c.under(t, ".m", "@container") }, []string{".m", "720px", "648px"}},
		{"under, none", func(t testing.TB) { c.under(t, ".b", "@container") }, []string{".b"}},
		{"under, no px", func(t testing.TB) { c.under(t, ".k", "@media") }, []string{".k", "dark"}},
		{"under, from a width on", func(t testing.TB) { c.under(t, ".w", "@media") }, []string{".w", "(width >= 900px)"}},
		{"under, keyframes", func(t testing.TB) { c.under(t, "to", "@container") }, []string{"to"}},
		{"under, a range", func(t testing.TB) { c.under(t, ".r", "@container") }, []string{".r", "560px"}},
		{"under, another query", func(t testing.TB) { c.under(t, ".n", "@media") }, []string{narrow, ".n", "@media (width <"}},
		{"under, not", func(t testing.TB) { c.under(t, ".u1", "@container") }, []string{".u1", "not"}},
		{"under, a container's name", func(t testing.TB) { c.under(t, ".u2", "@container") }, []string{".u2", "side"}},
		{"under, print", func(t testing.TB) { c.under(t, ".u3", "@media") }, []string{".u3", "print"}},
		{"under, a second condition", func(t testing.TB) { c.under(t, ".u4", "@container") }, []string{".u4", "height"}},
		{"within, no lower limit", func(t testing.TB) { c.within(t, ".n", "@container") }, []string{narrow, ".n"}},
		{"within, another query", func(t testing.TB) { c.within(t, ".r", "@media") }, []string{".r", "560px", "@media"}},
		{"below", func(t testing.TB) { c.below(t, ".n", "@container", 720) }, nil},
		{"below, another limit", func(t testing.TB) { c.below(t, ".n", "@container", 700) }, []string{narrow, ".n", "700px"}},
		{"below, another query", func(t testing.TB) { c.below(t, ".n", "@media", 720) }, []string{narrow, ".n", "@media"}},

		{"pxIn, a share", func(t testing.TB) { c.pxIn(t, narrow, ".n", "width") }, []string{narrow, ".n", "30%"}},
		{"pxIn, nothing", func(t testing.TB) { c.pxIn(t, narrow, ".n", "height") }, []string{narrow, ".n", "height"}},
		{"pctIn, a length", func(t testing.TB) { c.pctIn(t, "", ".a", "width") }, []string{".a", "10px"}},
	} {
		got := failsOf(tc.check)
		if tc.want == nil {
			if len(got) != 0 {
				t.Errorf("%s: %q", tc.name, got)
			}
			continue
		}
		if len(got) != 1 {
			t.Errorf("%s: %d reports, want one: %q", tc.name, len(got), got)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(got[0], w) {
				t.Errorf("%s: %q does not name %q", tc.name, got[0], w)
			}
		}
	}

	for name, got := range map[string][2][]string{
		"selectorsWith": {c.selectorsWith(".x"), {".a .x", ".c:has(.x)"}},
		"twice":         {c.selectorsWith(".b"), {".b", ".b"}},
		"in at-rules":   {c.selectorsWith(".r"), {".r"}},
		"no selector":   {c.selectorsWith("red"), nil},
		"uses":          {c.uses("var(--k)"), {".c:has(.x) { background: url(x.png) var(--k) }"}},
		"uses, narrow":  {c.uses("8px"), {narrow + " .a { width: 8px }"}},
		"uses none":     {c.uses("color"), nil},
		"sets":          {c.sets("width", "10px"), {".a", ".a .x", ".c:has(.x)"}},
		"sets in one":   {c.sets("Margin", " 4px "), {".late", ".n"}},
		"sets none":     {c.sets("width", "0px"), nil},
	} {
		if !slices.Equal(got[0], got[1]) {
			t.Errorf("%s: %q, want %q", name, got[0], got[1])
		}
	}
	if at, px := c.under(t, ".n", "@container"); px != 720 || at != narrow {
		t.Errorf(".n is under %s, %g px", at, px)
	}
	if at, low, high := c.within(t, ".r", "@container"); low != 560 || high != 648 || !c.hasIn(at, ".r") {
		t.Errorf(".r is within %s, %g to %g px", at, low, high)
	}
	if px, pct, top := c.pxIn(t, narrow, ".a", "width"), c.pctIn(t, narrow, ".n", "width"), c.pctIn(t, "", ".b", "width"); px != 8 || pct != 30 || top != 24 {
		t.Errorf("read %g px, %g %% and %g %%", px, pct, top)
	}
	if first, last := c.first(t, "", ".b"), c.last(t, "", ".b"); first != 1 || last <= first {
		t.Errorf(".b is first at %d, last at %d", first, last)
	}
}

// All lengths of a value, and a share.
func TestCSSRulesPxsAndShares(t *testing.T) {
	for v, want := range map[string][]float64{
		"minmax(168px, 200px) minmax(450px, 1fr) 88px": {168, 200, 450, 88},
		"@container (560px <= width < 648px)":          {560, 648},
		"repeat(2, 1fr)":                               nil,
	} {
		if got := pxsOf(v); !slices.Equal(got, want) {
			t.Errorf("pxsOf(%q) = %v, want %v", v, got, want)
		}
	}
	for v, want := range map[string]float64{"36%": 36, "33.3%": 33.3} {
		if n, ok := pctOf(v); !ok || n != want {
			t.Errorf("pctOf(%q) = %g, %v", v, n, ok)
		}
	}
	for _, v := range []string{"36px", "36", "calc(36% - 8px)", "10% 20%", ""} {
		if n, ok := pctOf(v); ok {
			t.Errorf("pctOf(%q) = %g", v, n)
		}
	}
}

// A tag is found by its classes, in any order and beside others.
func TestCSSRulesClasses(t *testing.T) {
	const html = `<sectionx class="panel"><section class="panel compact hevents"><div title="a > b" class="evlist flush"><div data-class="x">`
	for _, tc := range []struct {
		name    string
		classes []string
		want    int
	}{
		{"section", []string{"hevents", "panel"}, 1},
		{"section", []string{"panel"}, 1},
		{"section", []string{"pan"}, 0},
		{"div", []string{"evlist", "x"}, 0},
		{"div", []string{"flush"}, 1},
		{"div", []string{"x"}, 0},
	} {
		if got := tagsWithClass(html, tc.name, tc.classes...); len(got) != tc.want {
			t.Errorf("<%s> with %v: %q, want %d", tc.name, tc.classes, got, tc.want)
		}
	}
	wantClass(t, html, "div", "flush", "evlist")
}

// cssTextReads is the lines of a test file that name style.css as a file (a
// string that ends in its name) or use stylesheet, its text. Comments and
// messages about it do not count.
func cssTextReads(src []byte) (lines []int) {
	var s scanner.Scanner
	file := token.NewFileSet().AddFile("", -1, len(src))
	s.Init(file, src, nil, 0)
	for {
		pos, tok, lit := s.Scan()
		switch tok {
		case token.EOF:
			return lines
		case token.STRING:
			if v, err := strconv.Unquote(lit); err != nil || !strings.HasSuffix(v, "style.css") {
				continue
			}
		case token.IDENT:
			if lit != "stylesheet" {
				continue
			}
		default:
			continue
		}
		lines = append(lines, file.Line(pos))
	}
}

// No test reads style.css as text: a rule split over two lines or a new order
// of its declarations changes nothing on the page, so no test should fail.
func TestCSSRulesNotText(t *testing.T) {
	const src = "package web\n// stylesheet, \"style.css\"\nvar a = \"static/\" + \"style.css\"\nvar b = `/style.css`\n" +
		"var c = stylesheet\nvar d = `rel=\"stylesheet\"`\nvar e = \"style.css has no rule\"\nvar f = styleSheet(t)\n"
	if got := cssTextReads([]byte(src)); !slices.Equal(got, []int{3, 4, 5}) {
		t.Errorf("reads found on the lines %v", got)
	}
	allowed := map[string]int{
		"cssrules_test.go":    4, // the reader, the served file, and the name here
		"theme_test.go":       5, // the token blocks and the colours, read as text
		"live_test.go":        2, // how the file is served, not its rules
		"login_setup_test.go": 1, // the same
	}
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if lines := cssTextReads(b); len(lines) != allowed[name] {
			t.Errorf("%s reads style.css as text on the lines %v, %d allowed; use styleSheet(t)", name, lines, allowed[name])
		}
	}
}

// The rules the tests read are those of the stylesheet that is served.
func TestCSSRulesServedSheet(t *testing.T) {
	b, err := staticFS.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	if got := setup(t).do(t, "alice", "GET", staticPrefix()+"/style.css", nil, nil).Body.String(); got != string(b) {
		t.Error("the served style.css is not the embedded one")
	}
	if h := styleSheet(t).px(t, ".topbar", "height"); h != 64 {
		t.Errorf("the top bar is %g px high", h)
	}
}
