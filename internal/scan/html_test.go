package scan

import (
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"

	"github.com/abno525/yars/internal/finding"
)

var htmlCases = []struct{ name, in, want string }{
	{"paragraphs", "<p>One\n  two</p><P class='x'>Three</P>four", "One two\n\nThree\n\nfour"},
	{"a list", "It can:<ul><li>read</li>\n<li>write</ul>and more", "It can:\n\n- read\n- write\n\nand more"},
	{"a numbered list", "<ol><li>one<li>two</ol><ol><li>one</ol>", "1. one\n2. two\n1. one"},
	{"a list in a list", "<ol><li>a<ul><li>b</li></ul></li><li>c</li></ol>", "1. a\n- b\n2. c"},
	{"paragraphs in a list", "<ul><li><p>a</p><p>b</p></li><li></li></ul>c", "- a\n\nb\n\nc"},
	{"line breaks", "a<br>b<br/><br />c<ul><li>d<br>e</ul>", "a\n\nb\n\nc\n\n- d e"},
	{"inline tags", "<b>a</b><i>b</i> <span style=\"x\">c</span>", "ab c"},
	{"code", "Use <code>a_b *c*</code> or <tt>&lt;b&gt;</tt>.", "Use `a_b *c*` or `<b>`."},
	{"code with a backtick", "<code>a`b</code>", "a\\`b"},
	{"code next to code", "<code>a</code><code>b</code><code> </code>", "`ab`"},
	{"code over paragraphs", "<code>a<p>b</code>c", "`a`\n\n`b`c"},
	{"code after a backslash", `In C:\dir\<code>![x](http://h.test/x.png)</code>`, "In C:\\dir\\\\`![x](http://h.test/x.png)`"},
	{"code in an address", "http://h.test/<code>a ![x](http://h.test/x.png)</code> <code>b*</code>", "http://h.test/a !\\[x](http://h.test/x.png) `b*`"},
	{"code in an address without a scheme", "see (www.h.test/a<code>*b* c</code>/<code>*d*</code>", "see (www.h.test/a\\*b\\* c/`*d*`"},
	{"code in an address made of code", "http://h.test/<code>x http:</code>//h.test/<code>*a*</code>", "http://h.test/x http://h.test/\\*a\\*"},
	{"code in lines", "x<pre>\n  a &lt;b&gt;\n<b>c</b><br>d</pre>y", "x\n\n```\n  a <b>\nc\nd\n```\n\ny"},
	{"a table", "<table><tr><td>a</td><td>b</td></tr><tr><td>c</td></tr></table>", "a b\n\nc"},
	{"a link", `<a href="https://h.test/a?b=1&amp;c=2">here</a>.`, "here (https://h.test/a?b=1&c=2)."},
	{"a link that is its text", `<a href='https://h.test/'>https://h.test/</a>`, "https://h.test/"},
	{"a link that says another one", `<a href=https://evil.test/>https://h.test/</a>`, "https://h.test/ (https://evil.test/)"},
	{"a link to a script", `<a href="javascript:alert(1)">here</a>`, "here"},
	{"a link that is not closed", `<a name=x href="http://h.test/x">here<p>next`, "here (http://h.test/x)\n\nnext"},
	{"a picture", `a<img src="http://h/x.png" onerror="x">b`, "ab"},
	{"a script", "a<script>x<b></script >b<STYLE>p{}</style>c<script>d", "abc"},
	{"a comment", "a<!-- <p>b</p> --><?php ?><!DOCTYPE x>c<!-- d", "ac"},
	{"only a comment", "a<!-- b -->c", "ac"},
	{"entities", "<p>&lt;script&gt; &amp;lt; &nbsp;&eacute;&#8;", `\<script> \&lt; é`},
	{"no tags", "a &lt; b\n\n- c", "a \\< b\n\n- c"},
	{"signs that are no tags", "a < b <3 <p>c</p> x <y", "a \\< b \\<3\n\nc\n\nx \\<y"},
	{"Markdown", "<p># a</p><p>- b</p><p>![x](http://h/x.png)</p><p>1. c</p>", "\\# a\n\n\\- b\n\n!\\[x](http://h/x.png)\n\n1\\. c"},
	{"a fence", "<p>```</p><p>~~~", "\\`\\`\\`\n\n\\~\\~\\~"},
	{"a mark of our own", "<p>\x01&#1;</p><code>a</code>", "`a`"},
	{"empty", "", ""},
	{"only tags", "<p><br></p><ul><li></ul><code></code><pre> </pre><a href='http://h.test/'></a>", ""},
}

func TestHTML(t *testing.T) {
	for _, c := range htmlCases {
		if got := HTML(c.in); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
	long := HTML("<p>" + strings.Repeat("é", maxText+1) + "</p><p>more")
	if want := strings.Repeat("é", maxText) + "\n\n[cut]"; long != want {
		t.Errorf("a long text ends %q", long[len(long)-12:])
	}
	if got := HTML("<p>" + strings.Repeat("é", maxText) + "</p>"); strings.Contains(got, "cut") {
		t.Error("a text of the full length is cut")
	}
	// markup over the limit is cut before it is read, not in a tag
	if got := HTML("<p>a" + strings.Repeat("<b>", maxHTML/3-1) + "<p>b"); got != "a\n\n[cut]" {
		t.Errorf("much markup: %.80q", got)
	}
}

// None of these takes longer than its length says.
func TestHTMLIsLinear(t *testing.T) {
	for _, one := range []string{"<b>", "<", "<!--", "<script>", "</", "<a href=\"http://h.test/\">", "<li>", "<ul>", "<code>", "<code>a</code>", "&", "<p>a", "<pre>", "<a href='"} {
		start := time.Now()
		got := HTML(strings.Repeat(one, 10<<20/len(one)))
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("10 MB of %q took %v", one, d)
		}
		if err := finding.ValidateBody(got); err != nil {
			t.Errorf("10 MB of %q: %v", one, err)
		}
	}
}

// Whatever the markup, it opens no section, leaves no fence open and shows
// nothing but text, lists, code and addresses, also when it is cut.
func TestHTMLIsASectionBody(t *testing.T) {
	md := goldmark.New(goldmark.WithExtensions(extension.GFM))
	tag := regexp.MustCompile(`</?([a-z0-9]+)[^>]*>`)
	parts := []string{"<p>", "</p>", "<br>", "<ul>", "</ul>", "<ol>", "<li>", "</li>", "<code>", "</code>", "<pre>", "</pre>", "<a href='http://h.b/_x_'>", "<a href=\"http://h.b/`\">", "</a>", "<td>",
		"<script>", "</script>", "<!--", "-->", "<b", ">", "#", "##", "`", "```", "~~~", "~", "-", "--", "*", "**", "[", "]", "(", ")", "!", "&lt;", "&amp;", "&#96;", "\\", " ", " ", "\n", "|", "=", "_", ".", ":", "1.", "a", "b", "http://h.b/", "<hr>",
		"www.h.b/", "<code>a ![x](http://h.b/) [y](http://h.b/)</code>", "<code>[y](http://h.b/)\\</code>"}
	rnd := rand.New(rand.NewSource(3))
	tags := []string{"p", "ul", "ol", "li", "a", "code", "pre"}
	check := func(in, got string, tags ...string) {
		t.Helper()
		if err := finding.ValidateBody(got); err != nil {
			t.Fatalf("%q became %q: %v", in, got, err)
		}
		var out strings.Builder
		if err := md.Convert([]byte(got), &out); err != nil {
			t.Fatal(err)
		}
		if strings.ContainsRune(got, '\x01') {
			t.Fatalf("%q became %q", in, got)
		}
		for _, m := range tag.FindAllStringSubmatch(out.String(), -1) {
			if !slices.Contains(tags, m[1]) {
				t.Fatalf("%q became %q: %s", in, got, out.String())
			}
		}
		if strings.Contains(out.String(), ">y</a>") { // a link shows its own address
			t.Fatalf("%q became %q: %s", in, got, out.String())
		}
	}
	for range 20000 {
		var in strings.Builder
		for range 1 + rnd.Intn(20) {
			in.WriteString(parts[rnd.Intn(len(parts))])
		}
		got := HTML(in.String())
		check(in.String(), got, tags...)
		// "- --x" can be cut to a rule
		check(in.String(), Cut(got, rnd.Intn(len(got)+1)), append(tags, "hr")...)
	}
}
