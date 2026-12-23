package scan

import (
	"html"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"

	"github.com/abno525/yars/internal/finding"
)

const wrapped = `The remote service accepts connections encrypted using SSL 2.0 and/or
SSL 3.0. These versions of SSL are affected by several cryptographic
flaws, including :

  - An insecure padding scheme with CBC ciphers.

  - Insecure session renegotiation and
    resumption schemes.

NIST has determined that SSL 3.0 is no longer acceptable.`

var textCases = []struct{ name, in, want string }{
	{"wrapped lines and a list", wrapped, "The remote service accepts connections encrypted using SSL 2.0 and/or SSL 3.0. These versions of SSL are affected by several cryptographic flaws, including :\n\n" +
		"- An insecure padding scheme with CBC ciphers.\n\n- Insecure session renegotiation and resumption schemes.\n\nNIST has determined that SSL 3.0 is no longer acceptable."},
	{"a list right after its text", "Fix :\n* one\n+ two\n1. three\n2) four", "Fix :\n\n- one\n- two\n1. three\n2) four"},
	{"line endings", "a\r\nb\rc\r\n\r\nd", "a b c\n\nd"},
	{"other line breaks", "a\u2028b\u0085c", "a b c"},
	{"control characters", "a\x00b\x1b[0m\tc\x7f", "ab\\[0m\tc"},
	{"bidi controls", "x\u202egnp.exe\u2066y\u200f", "xgnp.exey"},
	{"broken UTF-8", "a\xffb", "a\uFFFDb"},
	{"a path", `C:\Windows\x`, `C:\Windows\x`},
	{"a share", `\\srv\share`, `\\\srv\share`},
	{"a picture", "![a](http://h/x.png)", `!\[a](http://h/x.png)`},
	{"a link", "[here](http://h)", `\[here](http://h)`},
	{"an escaped link", `\[here](http://h)`, `\\\[here](http://h)`},
	{"a tag", "<img src=x>", `\<img src=x>`},
	{"emphasis", "*a* and `b`", "\\*a\\* and \\`b\\`"},
	{"underscores in a name", "TLS_RSA_WITH a__b", "TLS_RSA_WITH a__b"},
	{"underscores around a name", "__init__ _x_", `\_\_init\_\_ \_x\_`},
	{"underscores of an address", "http://h/_x_", "http://h/_x_"},
	{"an entity", "&lt;b&gt; &#60; a&b=c", `\&lt;b\&gt; \&#60; a&b=c`},
	{"struck through", "~~a~~ ~b~", `\~\~a\~\~ \~b\~`},
	{"a home folder", "~user/x", "~user/x"},
	{"a section", "## Impact", `\## Impact`},
	{"a section after text", "a\n\n## Impact\nb", "a\n\n\\## Impact b"},
	{"a section in a list", "- # x\n- - y\n- > z\n- 1. w", "- \\# x\n- \\- y\n- \\> z\n- 1\\. w"},
	{"a quote", "> a", `\> a`},
	{"an underline", "a\n\n===", "a\n\n\\==="},
	{"a rule", "a\n\n---\n\n- - -\n\n___", "a\n\n\\---\n\n- \\- -\n\n\\_\\_\\_"},
	{"a table", "|a|\n|-|", `\|a| |-|`},
	{"an open fence", "```\nx", "\\`\\`\\` x"},
	{"an open tilde fence", "~~~\nx", `\~\~\~ x`},
	{"an open tilde fence like an address", "~~~a://h\nx", `\~\~\~a://h x`},
	{"tildes of an address", "http://h/~a/~b", "http://h/~a/~b"},
	{"a lone dash", "-", `\-`},
	{"empty", "", ""},
	{"spaces", " \n\t\n ", ""},
	{"nothing but controls", "\x00\u202e", ""},
}

func TestText(t *testing.T) {
	for _, c := range textCases {
		if got := Text(c.in); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
	got := Text(strings.Repeat("é", maxText+1))
	if want := strings.Repeat("é", maxText) + "\n\n[cut]"; got != want {
		t.Errorf("a long text: %d characters, ends %q", utf8.RuneCountInString(got), got[len(got)-12:])
	}
	if got := Text(strings.Repeat("é", maxText)); strings.Contains(got, "cut") {
		t.Error("a text of the full length is cut")
	}
}

// Whatever a file holds, its text is one section body: it opens no section and
// leaves no fence open.
func TestTextIsASectionBody(t *testing.T) {
	check := func(in string) {
		t.Helper()
		for what, got := range map[string]string{"Text": Text(in), "Code": Code(in), "both": Text(in) + "\n\n" + Code(in)} {
			if err := finding.ValidateBody(got); err != nil {
				t.Fatalf("%s(%q) = %q: %v", what, in, got, err)
			}
		}
	}
	for _, c := range textCases {
		check(c.in)
	}
	const alphabet = "#`~-*[]()!<>\\ \n\r\t|=+_&;1.abc"
	rnd := rand.New(rand.NewSource(1))
	for range 2000 {
		b := make([]byte, rnd.Intn(60))
		for i := range b {
			b[i] = alphabet[rnd.Intn(len(alphabet))]
		}
		check(string(b))
		check(strings.ReplaceAll(string(b), "a", "://")) // words that look like addresses
	}
}

// A page and a report show paragraphs and lists, and every character as the
// scanner wrote it.
func TestTextShowsNoMarkup(t *testing.T) {
	md := goldmark.New(goldmark.WithExtensions(extension.GFM))
	tag := regexp.MustCompile(`</?([a-z0-9]+)[^>]*>`)
	const alphabet = "##``~~--**[]()!<>\\ \n\n\t||==++__&;:1.)abc"
	rnd := rand.New(rand.NewSource(2))
	letters := func(s string) string { return strings.Join(strings.Fields(s), "") }
	for range 3000 {
		b := make([]byte, 1+rnd.Intn(40))
		for i := range b {
			b[i] = alphabet[rnd.Intn(len(alphabet))]
		}
		var out strings.Builder
		if err := md.Convert([]byte(Text(string(b))), &out); err != nil {
			t.Fatal(err)
		}
		for _, m := range tag.FindAllStringSubmatch(out.String(), -1) {
			if !slices.Contains([]string{"p", "ul", "ol", "li"}, m[1]) {
				t.Fatalf("%q became %q: %s", b, Text(string(b)), out.String())
			}
		}
		if got, want := letters(html.UnescapeString(tag.ReplaceAllString(out.String(), ""))), letters(string(b)); !regexp.MustCompile(`[-*+0-9]`).Match(b) && got != want {
			t.Fatalf("%q shows as %q", want, got)
		}
	}
}

func TestCode(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"plain", "\n  a\n  <b>\n\n", "```\n  a\n  <b>\n```"},
		{"a fence inside", "a\n`````\nb ``` c", "``````\na\n`````\nb ``` c\n``````"},
		{"control characters", "a\x00\x1b\r\nb\u202e", "```\na\nb\n```"},
		{"empty", "", ""},
		{"spaces", " \n ", ""},
	} {
		if got := Code(c.in); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	got := Code(strings.Repeat("x", maxCode+1))
	if want := "```\n" + strings.Repeat("x", maxCode) + "\n[cut]\n```"; got != want {
		t.Errorf("a long output ends %q", got[len(got)-20:])
	}
	if got := Code(strings.Repeat("x", maxCode)); strings.Contains(got, "cut") {
		t.Error("an output of the full length is cut")
	}
}

func TestLine(t *testing.T) {
	for in, want := range map[string]string{
		" a\n b\t\tc\r\nd ":      "a b c d",
		"a\u2028b":               "a b",
		"x\x00\u202ey":           "xy",
		"<b> ## [a]":             "<b> ## [a]",
		"\n\t":                   "",
		strings.Repeat("é", 200): strings.Repeat("é", 200),
		strings.Repeat("é", 201): strings.Repeat("é", 199) + "…",
	} {
		if got := Line(in, 200); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
}
