package scan

import (
	"html"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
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
	{"underscores of an address", "http://h.test/_x_y (https://h.test/_x_y)", "http://h.test/_x_y (https://h.test/_x_y)"},
	{"an address that is no link", "http://_x_/ file://__init__ ldap://_x_ smb://~~a~~", `http://\_x\_/ file://\_\_init\_\_ ldap://\_x\_ smb://\~\~a\~\~`},
	{"an address inside a word", "a,http://h.test/_x_", `a,http://h.test/\_x\_`},
	{"an address with a query", "http://h.test/?a=1&_b_=2&c=_d_e", "http://h.test/?a=1&_b_=2&c=_d_e"},
	{"an address after a backslash", "C:\\ http://h.test/`a`", "C:\\\\ http://h.test/\\`a\\`"},
	{"an address after a tab", "a\thttp://h.test/_x_", "a\thttp://h.test/\\_x\\_"},
	{"after the link of an address", "http://h.test/_) http://h.test/_)_ http://h.test/a|_x_ http://h.test/[_x_ http://h.test/_)_&lt;", `http://h.test/\_) http://h.test/\_)\_ http://h.test/a|\_x\_ http://h.test/\[\_x\_ http://h.test/\_)\_\&lt;`},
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
	{"tildes of an address", "http://h.test/~a/~b", "http://h.test/~a/~b"},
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
	// what "a" stands for in every second text: addresses, some of them links
	addresses := []string{"http://h.b/", "https://_.b", "ftp://h.b/~", "http://h", "smb://", "(http://h.b/c", " http://h.b?_", "/&c;"}
	for n := range 20000 {
		b := make([]byte, 1+rnd.Intn(40))
		for i := range b {
			b[i] = alphabet[rnd.Intn(len(alphabet))]
		}
		if n%2 == 1 {
			b = regexp.MustCompile("a").ReplaceAllFunc(b, func([]byte) []byte { return []byte(addresses[rnd.Intn(len(addresses))]) })
		}
		var out strings.Builder
		if err := md.Convert([]byte(Text(string(b))), &out); err != nil {
			t.Fatal(err)
		}
		for _, m := range tag.FindAllStringSubmatch(out.String(), -1) {
			if !slices.Contains([]string{"p", "ul", "ol", "li", "a"}, m[1]) {
				t.Fatalf("%q became %q: %s", b, Text(string(b)), out.String())
			}
		}
		if got, want := letters(html.UnescapeString(tag.ReplaceAllString(out.String(), ""))), letters(string(b)); !regexp.MustCompile(`[-*+0-9]`).Match(b) && got != want {
			t.Fatalf("%q shows as %q", want, got)
		}
	}
}

// A file can hold thousands of texts of nothing but addresses: none is read
// again from each address on.
func TestTextOfManyAddresses(t *testing.T) {
	const one = "(http://h.b/&lt;"
	s := strings.Repeat(one, maxText/len(one))
	start := time.Now()
	for range 20 {
		Text(s)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("20 texts took %v", d)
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

func TestCut(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"abcdefghij", 10, "abcdefghij"},
		{"ééééééééééé", 10, "ééé\n\n[cut]"},
		{"abc\\*efghijk", 11, "abc\n\n[cut]"},
		{"a\n\n```\nbcdefghijkl\n```", 20, "a\n\n```\nbc\n```\n\n[cut]"},
		{"```\na\n```\n\nbcdefghijkl", 20, "```\na\n```\n\nbc\n\n[cut]"},
		{"a `![x](y) bcdefghijkl` m", 20, "a `![x](y) b`\n\n[cut]"},
		{"abcdefghijk `![x](y)` l", 21, "abcdefghijk\n\n[cut]"},
		{"a `b` c\\`d\\` efghijklmno", 20, "a `b` c\\`d\\`\n\n[cut]"},
		{"a \\\\`bcdefghijklmnopq`", 20, "a \\\\`bcdefgh`\n\n[cut]"},
		{"a\n\n```\n`b\n```\n\n`c` defghijkl", 27, "a\n\n```\n`b\n```\n\n`c` d\n\n[cut]"},
		{strings.Repeat("`", 40) + "\nx\n" + strings.Repeat("`", 40), 50, "``\n\n[cut]"},
	} {
		if got := Cut(c.in, c.max); got != c.want {
			t.Errorf("Cut(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
	// wherever the cut falls, it is a section's body of that length
	md := Text(wrapped) + "\n\n" + Code("a\n`````\nb") + "\n\n" + Text("## x\n\n~~~ http://h.b/_x_") + "\n\n" + Code("c")
	for max := range len(md) + 1 {
		if got := Cut(md, max); finding.ValidateBody(got) != nil || utf8.RuneCountInString(got) > max && got != "[cut]" {
			t.Fatalf("cut at %d: %q", max, got)
		}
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
