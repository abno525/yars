package export

import (
	"context"
	"strings"
	"testing"
	"unicode"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// mdToJira is Markdown as an issue without files has it.
func mdToJira(md string) string { return jiraMarkup(md, nil) }

// With files in the issue a picture and a link to an attached file name them.
// One that is not sent, any other address, and what looks like one in code
// stay as without files.
func TestJiraMarkupAttachments(t *testing.T) {
	var asked []string
	names := map[string]string{"attachments/shot.png": "F-001-shot.png", "attachments/log.txt": "F-001-log.txt"}
	att := func(rel string, image bool) (string, bool) {
		asked = append(asked, rel)
		if strings.HasSuffix(rel, ".png") && !image { // a link to the picture
			return "F-001-shot.png", rel == "attachments/shot.png"
		}
		n, ok := names[rel]
		return n, ok
	}
	for name, c := range map[string]struct {
		md, want string
		asked    int
	}{
		"a picture":              {"see ![shot](attachments/shot.png) here", "see !F-001-shot.png! here", 1},
		"with a title":           {`![shot](attachments/shot.png "Login page")`, "!F-001-shot.png!", 1},
		"without a text":         {"![](attachments/shot.png)", "!F-001-shot.png!", 1},
		"in bold":                {"**see ![shot](attachments/shot.png)**", "*see !F-001-shot.png!*", 1},
		"a link":                 {"[the log](attachments/log.txt)", "[the log|^F-001-log.txt]", 1},
		"a link by its name":     {"[log.txt](attachments/log.txt)", "[^F-001-log.txt]", 1},
		"its name as code":       {"[`log.txt`](attachments/log.txt)", "[^F-001-log.txt]", 1},
		"bold and code in it":    {"[**the** `x{y}` log](attachments/log.txt)", `[*the* {{x\{y\}}} log|^F-001-log.txt]`, 1},
		"a bar in it":            {"[a|b](attachments/log.txt)", `a\|b ([^F-001-log.txt])`, 1},
		"a bar in its code":      {"[`a|b`](attachments/log.txt)", `{{a\|b}} ([^F-001-log.txt])`, 1},
		"brackets in it":         {"[a [b] c](attachments/log.txt)", `a \[b\] c ([^F-001-log.txt])`, 1},
		"a picture in it":        {"[![shot](attachments/shot.png)](attachments/shot.png)", "[!F-001-shot.png!|^F-001-shot.png]", 2},
		"a lost picture in it":   {"[![s](attachments/no.png)](attachments/shot.png)", `\[image: s\] ([^F-001-shot.png])`, 2},
		"in a table":             {"| A | B |\n|---|---|\n| ![s](attachments/shot.png) | [the log](attachments/log.txt) |", "||A||B||\n|!F-001-shot.png!|[the log|^F-001-log.txt]|", 2},
		"in a list":              {"- [the log](attachments/log.txt)", "* [the log|^F-001-log.txt]", 1},
		"in inline code":         {"`![s](attachments/shot.png)` `[l](attachments/log.txt)`", `{{\!\[s\](attachments/shot.png)}} {{\[l\](attachments/log.txt)}}`, 0},
		"in a code block":        {"```\n![s](attachments/shot.png)\n```", "{code}\n![s](attachments/shot.png)\n{code}", 0},
		"a server file":          {"![x](/etc/passwd)", `\[image: x\]`, 0},
		"a remote picture":       {"![x](https://h.test/attachments/a.png)", `\[image: x\]`, 0},
		"out of the folder":      {"![x](attachments/../a.png)", `\[image: x\]`, 0},
		"an empty address":       {"![x]()", `\[image: x\]`, 0},
		"a picture not sent":     {"![x](attachments/no.png)", `\[image: x\]`, 1},
		"a file not sent":        {"[x](attachments/no.txt) and [no.txt](attachments/no.txt)", "x ({{no.txt}}) and {{no.txt}}", 2},
		"beside another link":    {"[l](attachments/log.txt) [t](https://x.test/a)", "[l|^F-001-log.txt] [t|https://x.test/a]", 1},
		"a macro in a link":      {"[{html}](attachments/log.txt)", `[\{html\}|^F-001-log.txt]`, 1},
		"a macro beside picture": {"{panel}![{x}](attachments/shot.png)", `\{panel\}!F-001-shot.png!`, 1},
	} {
		asked = nil
		if got := jiraMarkup(c.md, att); got != c.want || len(asked) != c.asked {
			t.Errorf("%s:\n%q\ngot\n%q\nwant\n%q\nasked for %v", name, c.md, got, c.want, asked)
		}
	}
	none := func(string, bool) (string, bool) { return "", false }
	for name, c := range linkCases {
		if got := jiraMarkup(c.md, none); got != c.jira {
			t.Errorf("no file sent, %s:\n%q\ngot\n%q\nwant\n%q", name, c.md, got, c.jira)
		}
	}
}

// Finding text reaches Jira as text: a brace outside a code block is
// escaped (Jira reads {name} as a macro), a code block names only a language
// Jira knows, a block whose text holds {code} cannot end itself, and a
// Markdown table becomes a Jira table.
func TestMdToJira(t *testing.T) {
	for name, c := range map[string]struct{ md, want string }{
		"braces in prose":           {"a {color:red}x{color} b", `a \{color:red\}x\{color\} b`},
		"braces in inline code":     {"use `a{b}` here", `use {{a\{b\}}} here`},
		"braces in a heading":       {"## Sub {x}", `h3. Sub \{x\}`},
		"braces in a list":          {"- one {html}\n  - two", "* one \\{html\\}\n** two"},
		"a backslash before":        {`a \{b}`, `a \{b\}`}, // Markdown's own escape
		"bold and a link":           {"**b** [t](https://x.test/a)", "*b* [t|https://x.test/a]"},
		"a link in inline code":     {"`[t](https://x.test/a)`", `{{\[t\](https://x.test/a)}}`},
		"a picture, bold in code":   {"`![s](attachments/s.png) **b**`", `{{\!\[s\](attachments/s.png) \*\*b\*\*}}`},
		"code in a link, in bold":   {"[`a{b}` c](https://x.test/a) **`x*y`**", `[{{a\{b\}}} c|https://x.test/a] *{{x\*y}}*`},
		"code in a lost address":    {"![s](`a`) `b`", `\[image: s\] {{b}}`},
		"a zero byte":               {"\x000\x00 `a` \x007\x00", strings.ReplaceAll("?0? {{a}} ?7?", "?", string(unicode.ReplacementChar))},
		"unknown language":          {"```http\nGET / HTTP/1.1\n```", "{code}\nGET / HTTP/1.1\n{code}"},
		"mapped language":           {"```js\nx({a: 1})\n```", "{code:javascript}\nx({a: 1})\n{code}"},
		"language in capitals":      {"```Python title\nx\n```", "{code:python}\nx\n{code}"},
		"macro as a language":       {"```x}{panel:title=y\nbody\n```", "{code}\nbody\n{code}"},
		"language then a macro":     {"```sql}{html}\nbody\n```", "{code}\nbody\n{code}"},
		"{code} in the block":       {"```\nline\n{code}\n{panel}evil{panel}\n```\nafter", "{noformat}\nline\n{code}\n{panel}evil{panel}\n{noformat}\nafter"},
		"{CODE:x} in the block":     {"```sh\n{CODE:java}\n```", "{noformat}\n{CODE:java}\n{noformat}"},
		"both in the block":         {"```\n{code}\n{noformat}\n```", "{noformat}\n{code}\n{\u200bnoformat}\n{noformat}"},
		"a fence of the other kind": {"~~~\n```\n{panel}\n~~~\nafter {x}", "{code}\n```\n{panel}\n{code}\nafter \\{x\\}"},
		"a shorter fence":           {"````\n```\n{x}\n````", "{code}\n```\n{x}\n{code}"},
		"an unclosed block":         {"```\n{x}", "{code}\n{x}\n{code}"},
		"a table": {"before\n\n| A | B {x} |\n|---|:--:|\n| 1 | x\\|y |\n| `{z}` |  |\n\nafter",
			"before\n\n||A||B \\{x\\}||\n|1|x\\|y|\n|{{\\{z\\}}}| |\n\nafter"},
		"a link in a cell's code":     {"| A |\n|---|\n| `[x](attachments/evil.svg)` |", "||A||\n|{{\\[x\\](attachments/evil.svg)}}|"},
		"a table without outer pipes": {"A | B\n-- | --\n1 | 2", "||A||B||\n|1|2|"},
		"a table without rows":        {"| A | B |\n|---|---|\ntext", "||A||B||\n|text| |"},
		"a table in a code block":     {"```\n|a|b|\n|---|---|\n```", "{code}\n|a|b|\n|---|---|\n{code}"},
		"no table":                    {"a | b\nc | d", "a \\| b\nc \\| d"},
	} {
		if got := mdToJira(c.md); got != c.want {
			t.Errorf("%s:\n%q\ngot\n%q\nwant\n%q", name, c.md, got, c.want)
		}
	}
}

// A line begins a list item, or is code, where the pages have one there, and no
// number of the text is lost. Jira counts the items of a list itself, from 1 and
// without a gap: where the finding's numbers are others, they are text.
func TestJiraLists(t *testing.T) {
	for name, c := range map[string]struct{ md, want string }{
		"code in three backticks":    {"```whoami```\n\nThe answer is **root**.\n\n```\nuid=0\n```\n\nEnd.", "{{whoami}}\n\nThe answer is *root*.\n\n{code}\nuid=0\n{code}\n\nEnd."},
		"such a line in a block":     {"````\n```a```\n````\nafter", "{code}\n```a```\n{code}\nafter"},
		"tildes behind tildes":       {"~~~ a~b\nx\n~~~\nafter", "{code}\nx\n{code}\nafter"},
		"a number in a paragraph":    {"last patched in\n2021. Nobody has\nchanged it", "last patched in\n2021. Nobody has\nchanged it"},
		"one in a paragraph":         {"Steps:\n1. Open\n2. Send", "Steps:\n# Open\n# Send"},
		"a number in an item":        {"- patched in\n  2021. Nobody", "* patched in\n  2021. Nobody"},
		"a wrapped item":             {"1. Open\nthe page\n2. Send", "# Open\nthe page\n# Send"},
		"a list from 3":              {"3. third\n4. fourth", "3. third\n4. fourth"},
		"the pages count too":        {"1. a\n1. b\n\n3) c\n3) d", "# a\n# b\n\n3) c\n4) d"},
		"code between steps":         {"1. Open\n\n```\ncurl x\n```\n\n2. Send\n3. Look", "# Open\n\n{code}\ncurl x\n{code}\n\n2. Send\n3. Look"},
		"code in a step":             {"1. Open\n   ```\n   curl x\n   ```\n2. Send", "1. Open\n{code}\n   curl x\n{code}\n2. Send"},
		"text in a step":             {"1. Open\n\n   It loads.\n\n2. Send\n   - by hand", "1. Open\n\n   It loads.\n\n2. Send\n* by hand"},
		"empty lines between":        {"1. Open\n\n2. Send", "1. Open\n\n2. Send"},
		"an item with a tab":         {"- one\n\t- two\n\t\t- three", "* one\n** two\n*** three"},
		"by three spaces":            {"1. one\n   1. two\n      1. three\n2. four", "# one\n## two\n### three\n# four"},
		"bullets under a number":     {"1. one\n   - two\n2. three", "# one\n#* two\n# three"},
		"numbers under a bullet":     {"- one\n  1. two\n  2. three", "* one\n*# two\n*# three"},
		"by one space":               {"- one\n - two", "* one\n* two"},
		"two marks on a line":        {"- - two\n  - three", "** two\n** three"},
		"text in a list in a step":   {"1. one\n   - x\n\n     y\n2. two", "1. one\n* x\n\n     y\n2. two"},
		"a marker on its own line":   {"-\n  - x\n- y", "\\-\n** x\n* y"},
		"a quotation in an item":     {"- > said", "* > said"},
		"a list in a quotation":      {"> - a\n> 2. b", "> - a\n> 2. b"},
		"an empty item":              {"1.\n- ", "1.\n\\-"},
		"indented code":              {"Request:\n\n    GET /a_b?x=[1]\n\n      Host: *.test\n\nEnd.", "Request:\n\n{code}\nGET /a_b?x=[1]\n\n  Host: *.test\n{code}\n\nEnd."},
		"indented code with a fence": {"    a\n    ```\n    - b\n\nafter {x}", "{code}\na\n```\n- b\n{code}\n\nafter \\{x\\}"},
		"indented code in a step":    {"1. Open\n\n       curl {x}\n\n2. Send", "1. Open\n\n{code}\ncurl {x}\n{code}\n\n2. Send"},
		"a step that is code":        {"1.     curl {x}\n2. Send", "1.\n{code}\ncurl {x}\n{code}\n2. Send"},
		"a step that is a table":     {"1. | A | B |\n   |---|---|\n   | 1 | 2 |\n2. Send", "1.\n||A||B||\n|1|2|\n2. Send"},
		"an item that is a table":    {"- | A | B |\n  |---|---|\n  | 1 | 2 |", "||A||B||\n|1|2|"},
		"{code} in indented code":    {"    {code}\n    [~x]", "{noformat}\n{code}\n[~x]\n{noformat}"},
		"a wide wrapped line":        {"text\n        - more", "text\n        \\- more"},
		"an element in an item":      {"- a\n- <script>x()</script>\n- b", "* a\n* <script>x()</script>\n* b"},
		"a name in angle brackets":   {"* <tenant>\n* b", "* <tenant>\n* b"},
		"one in a list in a list":    {"- a\n  - <tenant>\n- b", "* a\n** <tenant>\n* b"},
		"one under a number":         {"1. a\n   - <tenant>\n2. b", "1. a\n* <tenant>\n2. b"},
		"one as a step":              {"1. a\n2. <tenant>\n3. b", "1. a\n2. <tenant>\n3. b"},
		"steps that are lists":       {"1. - Open\n   - Log in\n\n2. - Send\n   - Look", "1.\n* Open\n* Log in\n\n2.\n* Send\n* Look"},
		"without an empty line":      {"1. - Open\n   - Log in\n2. - Send", "1.\n* Open\n* Log in\n2.\n* Send"},
		"from 3":                     {"3. - x\n4. - y", "3.\n* x\n4.\n* y"},
		"numbers in a step from 3":   {"3. 1. x\n   2. y\n4. z", "3.\n1. x\n2. y\n4. z"},
		"bullets that are numbers":   {"- 1. x\n- 1. y", "1. x\n1. y"},
		"numbers without a gap":      {"1. 5. - x", "1.\n5.\n* x"},
		"steps under their number":   {"1.\n   - x\n2.\n   y\n3. z", "1.\n* x\n2.\n   y\n3. z"},
		"a step without text":        {"1. a\n2.\n3. c", "1. a\n2.\n3. c"},
		"a bullet over its text":     {"1. a\n   - b\n   -\n     x\n2. c", "1. a\n* b\n   \\-\n     x\n2. c"},
		"a step over its text":       {"1. a\n2.\n   x\n3. c", "1. a\n2.\n   x\n3. c"},
		"a bullet without text":      {"1. a\n   - b\n   -\n2. c", "1. a\n* b\n   \\-\n2. c"},
	} {
		if got := mdToJira(c.md); got != c.want {
			t.Errorf("%s:\n%q\ngot\n%q\nwant\n%q", name, c.md, got, c.want)
		}
	}
}

// Lists stand in each other up to 20 deep; the marks of a deeper one are text,
// however many there are.
func TestJiraListDepth(t *testing.T) {
	for deep, typed := range map[int]string{20: "", 21: `\+ `, 60_000: `\+ ` + strings.Repeat("+ ", 59_979)} {
		if got, want := mdToJira(strings.Repeat("+ ", deep)+"x"), strings.Repeat("*", 20)+" "+typed+"x"; got != want {
			t.Errorf("%d lists on a line: %d bytes, want %d: %.60q", deep, len(got), len(want), got)
		}
	}
	var lines []string
	for i := range 22 {
		lines = append(lines, strings.Repeat("  ", i)+"- x")
	}
	got := strings.Split(mdToJira(strings.Join(lines, "\n")), "\n")
	if want := strings.Repeat("*", 20) + " x"; got[19] != want || got[20] != strings.Repeat("  ", 20)+`\- x` {
		t.Errorf("a list on each line: %q", got[19:])
	}
	if got := mdToJira(strings.Repeat("1. ", 21) + "x"); got != strings.Repeat("1.\n", 19)+"1. 1. x" {
		t.Errorf("21 numbers on a line: %q", got)
	}
}

// What the wiki notation reads as markup is text when a finding says it: only
// what Markdown means by it becomes markup of Jira's. A code block stays as it
// is.
func TestJiraTextIsNoMarkup(t *testing.T) {
	for name, c := range map[string]struct{ md, want string }{
		"a mention":               {"ask [~admin] now", `ask \[\~admin\] now`},
		"a mention in code":       {"`[~admin]`", `{{\[\~admin\]}}`},
		"a mention as a link":     {"[me](~admin)", `me (\~admin)`},
		"a remote picture":        {"!http://h.test/x.png!", `\!http://h.test/x.png\!`},
		"a picture by its name":   {"!x.png|width=9!", `\!x.png\|width=9\!`},
		"a link of Jira's":        {"[t|https://x.test/a]", `\[t\|https://x.test/a\]`},
		"a link to a file":        {"[^x.pdf] and [#top]", `\[\^x.pdf\] and \[#top\]`},
		"a heading":               {"h1. Big", zwsp + "h1. Big"},
		"a heading, indented":     {"  h2. Big", "  " + zwsp + "h2. Big"},
		"a heading in a list":     {"- h1. Big", "* " + zwsp + "h1. Big"},
		"a quotation":             {"bq. said", zwsp + "bq. said"},
		"no heading":              {"see h1. there", "see h1. there"},
		"a numbered list":         {"#1 first\n####### x", "\\#1 first\n\\####### x"},
		"a table row":             {"||a||b||", `\|\|a\|\|b\|\|`},
		"a colour":                {"{color:red}x{color}", `\{color:red\}x\{color\}`},
		"deleted and inserted":    {"-gone- +new+", `\-gone\- \+new\+`},
		"a citation":              {"??who?? why?", `\?\?who\?\? why?`},
		"raised and lowered":      {"x^2^ ~ 2 ~", `x\^2\^ \~ 2 \~`},
		"one star":                {`5 * 3, a*b`, `5 \* 3, a\*b`},
		"inside words":            {"snake_case_name, well-known, a+b", "snake_case_name, well-known, a+b"},
		"a dash between words":    {"this - that -- so", `this - that \-\- so`},
		"an option":               {"--insecure -k", `\-\-insecure \-k`},
		"a path":                  {"`C:\\Windows\\_x\\`", `{{C:\Windows&#92;\_x&#92;}}`},
		"two backslashes":         {"`\\\\srv\\share`", `{{&#92;&#92;srv\share}}`},
		"escaped in Markdown":     {`\*x\* a\_b \[t\]`, `\*x\* a_b \[t\]`},
		"an entity":               {"&lt;b&gt; &#123;html&#125; &copy;", `<b> \{html\} ©`},
		"a line break as entity":  {"a&#10;h1. b&NewLine;c", "a h1. b c"},
		"emphasis of Markdown":    {"*a* _b_ **c** __d__ ***e*** ~~f~~", "_a_ _b_ *c* *d* _*e*_ -f-"},
		"a rule of Markdown":      {"a\n\n---\n***\n- - -", "a\n\n----\n----\n----"},
		"an address":              {"see https://x.test/a_b-c?d=~e#f.", "see https://x.test/a_b-c?d=~e#f."},
		"an address with markup":  {"https://x.test/?q={a}|[~b]!", `[https://x.test/?q=\{a\}\|\[\~b\]|https://x.test/?q=%7Ba%7D%7C%5B~b%5D]\!`},
		"an address in brackets":  {"(https://x.test/a) <https://x.test/b>", "(https://x.test/a) https://x.test/b"},
		"a bar in a link":         {"[t](https://x.test/a|b)", "[t|https://x.test/a%7Cb]"},
		"brackets in a link":      {"[a [b]](https://x.test/a)", `a \[b\] ([https://x.test/a])`},
		"a mail link":             {"[t](mailto:a@x.test)", "[t|mailto:a@x.test]"},
		"a script as a link":      {"[t](javascript:alert)", "t (javascript:alert)"},
		"a file as a link":        {"[t](file:///etc/passwd)", "t (file:///etc/passwd)"},
		"a picture's text":        {"![[~admin]](https://x.test/a.png)", `\[image: \[\~admin\]\]`},
		"in a cell":               {"| A |\n|---|\n| h1. !x! \\| [~y] |", "||A||\n|" + zwsp + `h1. \!x\! \| \[\~y\]|`},
		"a list in a cell":        {"| A |\n|---|\n| # x |", "||A||\n|\\# x|"},
		"a code block as written": {"```\n[~admin] !x.png! h1. *b* \\\\ -d-\n```", "{code}\n[~admin] !x.png! h1. *b* \\\\ -d-\n{code}"},
	} {
		if got := mdToJira(c.md); got != c.want {
			t.Errorf("%s:\n%q\ngot\n%q\nwant\n%q", name, c.md, got, c.want)
		}
	}
	// the cells YARS writes itself
	for in, want := range map[string]string{
		"[~admin] !x!":              `\[\~admin\] \!x\!`,
		"# x":                       `\# x`,
		"h1. x":                     zwsp + "h1. x",
		"db:443 (https://x.test/a)": "db:443 (https://x.test/a)",
		"-":                         `\-`,
		"h1.example":                "h1.example",
		"2026-12-24":                "2026-12-24",
	} {
		if got := jiraCell(in); got != want {
			t.Errorf("a cell %q: %q, want %q", in, got, want)
		}
	}
}

// The summary table, the CVSS explanations and a section's name are
// escaped as the text is.
func TestJiraTextEscapes(t *testing.T) {
	f, err := finding.Parse([]byte("---\nid: F-009\ntitle: T\nseverity: high\ncvss: CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\ncvss_reasons:\n  AV: \"{html}x|y\"\ndetails:\n  Location: \"{panel}a|b\"\n---\n\n## Description\n\nText {html}.\n\n## Notes {x}\n\nMore.\n"))
	if err != nil {
		t.Fatal(err)
	}
	got := jiraText(f, Input{Cfg: config.Default()})
	for _, want := range []string{`||Location|\{panel\}a\|b|`, `|\{html\}x\|y|`, "h2. Description\n\nText \\{html\\}.", `h2. Notes \{x\}`} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(strings.ReplaceAll(got, `\{`, ""), "{") {
		t.Errorf("a brace is left as it was:\n%s", got)
	}
}

// The reason of a severity set over the CVSS rating is escaped as the
// metrics' reasons are.
func TestJiraOverrideEscapes(t *testing.T) {
	in := oneFinding(t)
	f := in.Findings[0]
	f.SetMeta("severity", "low")
	f.SetMeta("severity_reason", "{html}a|b")
	got := jiraText(f, in)
	for _, want := range []string{"||Severity|low|\n", "||CVSS rating|high|\n", "||Explanation||\n" + `|Severity|low|\{html\}a\|b|` + "\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "{html}") {
		t.Errorf("a macro is left as it was:\n%s", got)
	}
}

// The priority a severity is sent with comes from the destination's file:
// a named severity takes the name written (none when it is empty), one the
// file does not name keeps Jira's default name, and a severity without
// either sends no priority.
func TestJiraPriorities(t *testing.T) {
	send := func(set map[string]string, in Input) (any, bool) {
		t.Helper()
		r, e, j, _ := jiraSetup(t)
		e.Jira.Priorities = set
		if _, err := r.Run(context.Background(), e, in); err != nil {
			t.Fatal(err)
		}
		f := j.bodies[len(j.bodies)-1]["fields"].(map[string]any)
		p, ok := f["priority"].(map[string]any)
		return p["name"], ok
	}
	sent := func(set map[string]string) (any, bool) {
		t.Helper()
		return send(set, oneFinding(t)) // F-001, high
	}
	if p, _ := sent(nil); p != "High" {
		t.Errorf("without the key: %v", p)
	}
	if p, _ := sent(map[string]string{"high": "P2"}); p != "P2" {
		t.Errorf("high named P2: %v", p)
	}
	if p, _ := sent(map[string]string{"critical": "P1"}); p != "High" {
		t.Errorf("a file that names another severity: %v", p)
	}
	if p, ok := sent(map[string]string{"high": ""}); ok {
		t.Errorf("an empty name still sends a priority: %v", p)
	}
	// a severity set over the CVSS rating is the one sent
	in := oneFinding(t)
	in.Findings[0].SetMeta("severity", "low")
	in.Findings[0].SetMeta("severity_reason", "lab host")
	if p, _ := send(map[string]string{"high": "P2", "low": "P4"}, in); p != "P4" {
		t.Errorf("an overridden severity: %v", p)
	}
	// the key is read from the file
	e, err := Parse("j.yaml", []byte("type: jira\njira:\n  base_url: https://j.example.com\n  project: SEC\n  user_env: JIRA_USER\n  token_env: JIRA_TOKEN\n  priorities:\n    critical: Blocker\n    info: \"\"\n"))
	if err != nil || e.Jira.Priorities["critical"] != "Blocker" || e.Jira.priority("critical") != "Blocker" || e.Jira.priority("info") != "" || e.Jira.priority("low") != "Low" || e.Jira.priority("urgent") != "" {
		t.Fatalf("%+v %v", e.Jira, err)
	}
	if _, err := Parse("j.yaml", []byte("type: jira\njira:\n  base_url: https://j.example.com\n  project: SEC\n  user_env: JIRA_USER\n  token_env: JIRA_TOKEN\n  priorities:\n    high: \"P2\\nx\"\n")); err == nil {
		t.Fatal("a priority name with a line break was taken")
	}
}
