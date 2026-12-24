package export

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"html"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
	"github.com/abno525/yars/internal/wstg"
)

// The table has each key once, in a form a YAML file takes without quotes,
// with its English text.
func TestWordKeys(t *testing.T) {
	form := regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9]+)*$`)
	seen := map[Word]bool{}
	for _, k := range Keys() {
		if seen[k.Key] || !form.MatchString(string(k.Key)) || k.English == "" {
			t.Errorf("the key %q, in English %q, there before: %v", k.Key, k.English, seen[k.Key])
		}
		seen[k.Key] = true
	}
	// those made from other tables
	for k, want := range map[Word]string{"severity.critical": "critical", "retest.notfixed": "Not fixed", "cvss.av": "Attack Vector", "cvss.s.c": "Changed", "cvss.a.h": "High"} {
		if got := Words(nil).text(k); got != want {
			t.Errorf("%s is %q, want %q", k, got, want)
		}
	}
	Keys()[0].English = "changed"
	if Keys()[0].English != "Penetration test report" {
		t.Error("a caller can change the table")
	}
}

// A word a language does not have, and every word without a language, is
// English.
func TestWordsFallBack(t *testing.T) {
	w := Words{wSummary: "‹1›", wScope: ""}
	for _, c := range []struct {
		w    Words
		k    Word
		want string
	}{{nil, wSummary, "Executive summary"}, {w, wSummary, "‹1›"}, {w, wScope, "Scope and overview"}, {w, wFindings, "Findings"}} {
		if got := c.w.text(c.k); got != c.want {
			t.Errorf("%v: %s is %q, want %q", c.w, c.k, got, c.want)
		}
	}
	if m := w.Missing(); len(m) != len(Keys())-1 || slices.Contains(m, wSummary) || !slices.Contains(m, wScope) || m[0] != wPentest {
		t.Errorf("missing: %v", m)
	}
	if got := w.severity("own"); got != "own" {
		t.Errorf("a severity of the team's own is %q", got)
	}
}

// A language file holds texts by key; what is wrong with one is said with the
// key it is about.
func TestParseLanguage(t *testing.T) {
	w, err := ParseLanguage("pt-br.yaml", []byte("# a comment\nchapter.summary: \" ‹1› \"\nseverity.critical: "+strings.Repeat("É", 12)+"\ncover.date: "+strings.Repeat("é", 80)+"\ncvss.ui.n: no\n"))
	if err != nil || len(w) != 4 || w[wSummary] != "‹1›" || w["severity.critical"] != strings.Repeat("É", 12) || w["cvss.ui.n"] != "no" {
		t.Errorf("a good file: %v %v", w, err)
	}
	for _, body := range []string{"", "# later\n"} {
		if w, err := ParseLanguage("de.yaml", []byte(body)); err != nil || len(w.Missing()) != len(Keys()) {
			t.Errorf("a file without a word, %q: %v %v", body, w, err)
		}
	}
	const names = "language files are <code>.yaml, like de.yaml or pt-br.yaml"
	for _, c := range []struct{ file, body, want string }{
		{"DE.yaml", "", names}, {"german.yaml", "", names}, {"d.yaml", "", names}, {"de_at.yaml", "", names}, {"de-x.yaml", "", names},
		{"de.yml", "", names}, {"../de.yaml", "", names}, {"de", "", names},
		{"en.yaml", "", "en is built in"},
		{"de.yaml", "chapter.sumary: x\n", "chapter.sumary: there is no such word"},
		{"de.yaml", "\"a\\nb\": x\n", `"a\nb": there is no such word`},
		{"de.yaml", "chapter.summary: \" \"\n", "chapter.summary: one line of 1 to 80 characters"},
		{"de.yaml", "chapter.summary:\n", "chapter.summary: one line of 1 to 80 characters"},
		{"de.yaml", "chapter.summary: \"a\\nb\"\n", "chapter.summary: one line of 1 to 80 characters"},
		{"de.yaml", "chapter.summary: " + strings.Repeat("é", 81) + "\n", "chapter.summary: one line of 1 to 80 characters"},
		{"de.yaml", "severity.critical: " + strings.Repeat("é", 13) + "\n", "severity.critical: one line of 1 to 12 characters"},
		{"de.yaml", "issue.head: " + strings.Repeat("é", 21) + "\n", "issue.head: one line of 1 to 20 characters"},
		{"de.yaml", "issue.draft: " + strings.Repeat("é", 21) + "\n", "issue.draft: one line of 1 to 20 characters"},
		{"de.yaml", "chapter.summary: a\nchapter.summary: b\n", "yaml: unmarshal errors:\n  line 2: mapping key \"chapter.summary\" already defined at line 1"},
		{"de.yaml", "- a\n", "yaml: unmarshal errors:"},
		{"de.yaml", "chapter:\n  summary: a\n", "yaml: unmarshal errors:"},
		{"de.yaml", "chapter.summary: [\n", "yaml: "},
		{"de.yaml", "chapter.summary: a\n---\nchapter.scope: b\n", "a language file is one YAML document"},
		{"de.yaml", "#" + strings.Repeat("x", 64<<10), "at most 64 KB"},
	} {
		if w, err := ParseLanguage(c.file, []byte(c.body)); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s %.40q: %v %v\nwant %s", c.file, c.body, w, err, c.want)
		}
	}
}

func TestLoadLanguages(t *testing.T) {
	dir := LanguagesDir(t.TempDir())
	if ls, errs := LoadLanguages(dir); ls != nil || errs != nil {
		t.Fatalf("a missing folder: %v %v", ls, errs)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"de.yaml": "chapter.scope: ‹1›\n", "de-at.yaml": "", "fr.yaml": "chapter.scop: x\n", "German.yaml": "", "README.md": "no language"} {
		writeFile(t, dir, name, body, 0o644)
	}
	ls, errs := LoadLanguages(dir)
	if len(ls) != 2 || ls[0].Code != "de" || ls[0].Words[wScope] != "‹1›" || ls[1].Code != "de-at" {
		t.Errorf("languages: %v", ls)
	}
	if len(errs) != 2 || !strings.HasPrefix(errs[0].Error(), "German.yaml: language files are ") || errs[1].Error() != "fr.yaml: chapter.scop: there is no such word" {
		t.Errorf("errors: %v", errs)
	}
}

// A report never goes out half in another language: a brand whose language is
// missing or broken does not open. It can still be read, to be put right.
func TestOpenBrandLanguage(t *testing.T) {
	dir := brandsDir(t, map[string]string{"plain.yaml": acmeBrand, "acme.yaml": acmeBrand + "language: de\n", "gone.yaml": acmeBrand + "language: fr\n", "broken.yaml": acmeBrand + "language: it\n",
		"default.yaml": acmeBrand + "language: fr\n"})
	langs := filepath.Join(filepath.Dir(dir), "languages")
	if err := os.MkdirAll(langs, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, langs, "de.yaml", "chapter.scope: ‹1›\n", 0o644)
	writeFile(t, langs, "it.yaml", "chapter.scop: ‹1›\n", 0o644)
	if b, err := OpenBrand(dir, "acme"); err != nil || b.Language != "de" || b.Words.text(wScope) != "‹1›" {
		t.Errorf("acme: %+v %v", b, err)
	}
	if b, err := OpenBrand(dir, "plain"); err != nil || b.Language != "" || b.Words != nil {
		t.Errorf("a brand without a language: %+v %v", b, err)
	}
	for _, c := range [][3]string{
		{"gone", "gone", "brand gone: language fr: .yars/languages/fr.yaml not found"},
		{"broken", "broken", "brand broken: language it: it.yaml: chapter.scop: there is no such word"},
		{"", "default", "brand default: language fr: .yars/languages/fr.yaml not found"},
	} {
		if b, err := OpenBrand(dir, c[0]); err == nil || err.Error() != c[2] || b.ID != "" {
			t.Errorf("%q: %+v %v\nwant %s", c[0], b, err, c[2])
		}
		if b, err := ReadBrand(dir, c[0]); err != nil || b.ID != c[1] || b.Language == "" {
			t.Errorf("%q read alone: %+v %v", c[0], b, err)
		}
	}
}

func TestBrandDate(t *testing.T) {
	want := map[string]string{"": "2026-11-04", "YYYY-MM-DD": "2026-11-04", "DD.MM.YYYY": "04.11.2026", "DD/MM/YYYY": "04/11/2026", "MM/DD/YYYY": "11/04/2026"}
	for _, f := range append([]string{""}, DateFormats...) {
		b := Brand{DateFormat: f}
		if got := b.date("2026-11-04"); got != want[f] || got == "" {
			t.Errorf("%q: %s, want %s", f, got, want[f])
		}
		for _, s := range []string{"", "November 2026", "2026-02-30", "2026-1-2"} { // no date: as it is
			if got := b.date(s); got != s {
				t.Errorf("%q: %q became %q", f, s, got)
			}
		}
	}
}

// markers is a language whose text for every key is a number in ‹ and ›.
func markers() Words {
	w := Words{}
	for i, k := range Keys() {
		w[k.Key] = fmt.Sprintf("‹%d›", i)
	}
	return w
}

// printed is all that prints words of a report, by its name: the documents, the
// head of Word's pages, what pandoc is told and the title of a Confluence page.
func printed(t *testing.T, in Input) map[string]string {
	t.Helper()
	out := map[string]string{"report": Report(in), "preview": Preview(in), "HTML": XHTML(in, false), "Confluence": XHTML(in, true), "title": in.pageTitle()}
	z, err := HTMLZip(in)
	if err != nil {
		t.Fatal(err)
	}
	out["HTML ZIP"] = unzip(t, z.Data)["acme/index.html"]
	ref, err := wordReference(in)
	if err != nil {
		t.Fatal(err)
	}
	out["Word head"] = unzip(t, ref)["word/header1.xml"]
	for _, format := range []string{"pdf", "docx", "html"} {
		out[format+" arguments"] = strings.Join(slices.Sorted(maps.Values(metadataOf(t, Exporter{ID: format, Type: "pandoc", Format: format}, in))), "\n")
	}
	return out
}

// metadataOf is the metadata pandoc gets with its arguments, without the
// colours and the language's code.
func metadataOf(t *testing.T, e Exporter, in Input) map[string]string {
	t.Helper()
	pb, pdir := fakePandoc(t, recordingPandoc)
	r, _ := runner(t, pb)
	if _, err := r.Run(context.Background(), e, in); err != nil {
		t.Fatal(err)
	}
	args, err := os.ReadFile(filepath.Join(pdir, "args.txt"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	lines := strings.Split(string(args), "\n")
	for i, l := range lines[:len(lines)-1] {
		if k, v, _ := strings.Cut(lines[i+1], "="); l == "--metadata" && !slices.Contains([]string{"yars-cover", "yars-rule", "yars-mark", "yars-ink", "lang"}, k) {
			out[k] = v
		}
	}
	return out
}

// refCells is a row of a finding's references: the names of the standards, and
// an ID with the name its standard gives it, stay as they are in any language.
var refCells = regexp.MustCompile(`<tr><th>(?:CWE|OWASP|CVE)?</th><td>(?:<a href="[^"]*">)?(?:CWE-\d+|A\d\d:\d{4}|CVE-\d{4}-\d+)\b[^<]*(?:</a>[^<]*)?</td></tr>`)

// guideNames is what the Web Security Testing Guide calls itself, its chapters
// and its tests: it is English in any language.
var guideNames = func() *strings.Replacer {
	var out []string
	add := func(s string) { out = append(out, ">"+esc(s)+"<", "> <") }
	add(wstg.Credit)
	for _, c := range wstg.Chapters() {
		add(c.Name)
		for _, t := range c.Tests {
			add(t.ID)
			add(t.Name)
		}
	}
	return strings.NewReplacer(out...)
}()

// strange are the words of x that a reader sees and that are neither the
// language's nor the team's.
func strange(x string) []string {
	x = guideNames.Replace(refCells.ReplaceAllString(x, " "))
	var seen strings.Builder
	for _, m := range regexp.MustCompile(` (?:data-k|data-sev|alt|title|ac:alt)="([^"]*)"`).FindAllStringSubmatch(x, -1) {
		seen.WriteString(m[1] + "\n")
	}
	seen.WriteString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(x, " "))
	// the letter of an appendix stands between its word and its title
	rest := regexp.MustCompile(`‹\d+› [A-Z] · ‹[^›]*›|‹[^›]*›|CVSS:(3\.1|4\.0)(/[A-Z]+:[A-Z])+|CVSS|YARS`).ReplaceAllString(html.UnescapeString(seen.String()), " ")
	return strings.FieldsFunc(rest, func(r rune) bool { return !unicode.IsLetter(r) })
}

// No report prints a word of YARS's own that the table does not have.
func TestNoFixedWordLeft(t *testing.T) {
	if got := strange(`<p title="a ‹b 1›" class="c">‹2› d CVSS CVSS:3.1/AV:N/AC:L 1.0 &amp;</p>`); !slices.Equal(got, []string{"a", "d"}) {
		t.Fatalf("this test reads %q", got)
	}
	for i, in := range wordInputs(t) {
		in.Brand.Words = markers()
		for name, x := range printed(t, in) {
			if got := strange(x); len(got) != 0 {
				t.Errorf("report %d, %s: not from the table: %q", i, name, got)
			}
		}
	}
}

// No key is without a use: whoever translates one sees it in a report.
func TestEveryWordPrinted(t *testing.T) {
	var all strings.Builder
	none := input(t)
	none.Findings = nil
	for _, in := range append(wordInputs(t), none) {
		in.Brand.Words = markers()
		for _, x := range printed(t, in) {
			all.WriteString(x)
		}
	}
	for k, marker := range markers() {
		if !strings.Contains(all.String(), marker) {
			t.Errorf("nothing prints %s", k)
		}
	}
}

// What the filters and the LaTeX template print by themselves is no word but
// "CVSS": neither test above sees it. LaTeX has a word of its own for the
// contents, which the template sets.
func TestNoWordInFilters(t *testing.T) {
	if !bytes.Contains(themeTemplate, []byte(`\renewcommand{\contentsname}{$yars-contents$}`)) || !bytes.Contains(wordFilter, []byte("x(C.contents)")) {
		t.Error("the PDF's template or Word's filter does not take the word for the contents")
	}
	for name, file := range map[string][]byte{"theme.lua": themeCommon, "pdf/report.lua": themeFilter, "word/report.lua": wordFilter, "pdf/report.latex": themeTemplate} {
		for _, k := range Keys() {
			for _, q := range []string{"'" + k.English + "'", `"` + k.English + `"`, "{" + k.English + "}", "{" + strings.ToUpper(k.English) + "}"} {
				if bytes.Contains(file, []byte(q)) {
					t.Errorf("%s has %s, the word of %s", name, q, k.Key)
				}
			}
		}
	}
}

var update = flag.Bool("update", false, "write testdata/english.txt")

// An English report is what testdata/english.txt has, which was recorded before
// the words came from a table. A change of the report that is meant is written
// there with -update.
func TestEnglishReportRecorded(t *testing.T) {
	var b strings.Builder
	for i, in := range wordInputs(t) {
		ref, err := wordReference(in)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range [][2]string{{"report", Report(in)}, {"preview", Preview(in)}, {"HTML", XHTML(in, false)}, {"Confluence", XHTML(in, true)}, {"Word head", unzip(t, ref)["word/header1.xml"]}} {
			fmt.Fprintf(&b, "=== report %d, %s\n%s\n", i, d[0], strings.TrimSpace(d[1]))
		}
	}
	got := strings.ReplaceAll(b.String(), time.Now().Format(time.DateOnly), "<today>")
	file := filepath.Join("testdata", "english.txt")
	if *update {
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got == string(want) {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	for i := range min(len(g), len(w)) {
		if g[i] != w[i] {
			t.Fatalf("line %d is\n%s\nwant\n%s", i+1, g[i], w[i])
		}
	}
	t.Fatalf("%d lines, want %d", len(g), len(w))
}

// Without a language, and with one that has the English texts, every output is
// the same.
func TestEnglishReportUnchanged(t *testing.T) {
	english := Words{}
	for _, k := range Keys() {
		english[k.Key] = k.English
	}
	for i, in := range wordInputs(t) {
		was := printed(t, in)
		in.Brand.Words = english
		for name, x := range printed(t, in) {
			if x != was[name] {
				t.Errorf("report %d, %s:\n%s\nwant\n%s", i, name, x, was[name])
			}
		}
	}
}

// Jira gets English whatever the brand's language is.
func TestJiraEnglish(t *testing.T) {
	for _, in := range wordInputs(t) {
		for _, f := range in.Findings {
			was := jiraText(f, in)
			in := in
			in.Brand.Words, in.Brand.DateFormat = markers(), "DD.MM.YYYY"
			if got := jiraText(f, in); got != was || !strings.Contains(got, "Retest result") && f.Meta.Retest != nil {
				t.Errorf("%s:\n%s\nwant\n%s", f.Meta.ID, got, was)
			}
		}
	}
}

// A word of a language file is a person's text: it is escaped wherever it
// stands.
func TestReportEscapesWords(t *testing.T) {
	evil := Words{}
	for _, k := range Keys() {
		evil[k.Key] = `<b title="x">&'` + string(k.Key)
	}
	for i, in := range wordInputs(t) {
		in.Brand.Words = evil
		for name, x := range map[string]string{"report": Report(in), "preview": Preview(in), "HTML": XHTML(in, false), "Confluence": XHTML(in, true)} {
			if strings.Contains(x, "<b") || strings.Contains(x, `title="x"`) || !strings.Contains(x, "&lt;b title=&#34;x&#34;&gt;&amp;&#39;finding.retest") {
				t.Errorf("report %d, %s: a word is not escaped:\n%s", i, name, x)
			}
		}
		ref, err := wordReference(in)
		if err != nil {
			t.Fatal(err)
		}
		head := unzip(t, ref)["word/header1.xml"]
		wellFormed(t, "word/header1.xml", head)
		if strings.Contains(head, "<b") || strings.Contains(head, "<B") {
			t.Errorf("report %d, Word's head:\n%s", i, head)
		}
	}
}

// The website shows the document control table in English and with its own
// dates; the report has it in the brand's.
func TestControlTableEnglish(t *testing.T) {
	in := wordInputs(t)[0]
	in.Brand.Words, in.Brand.DateFormat = markers(), "DD.MM.YYYY"
	if x := ControlTable(in.Issue.Rows); !strings.Contains(x, "<th>Version</th><th>Status</th><th>Date</th><th>Author</th><th>Change</th>") || !strings.Contains(x, "<td>final</td><td>2026-11-10</td>") {
		t.Errorf("the website's table:\n%s", x)
	}
	if x := Report(in); strings.Contains(x, "<th>Version</th>") || !strings.Contains(x, "<td>10.11.2026</td>") || !strings.Contains(x, "<td>12.11.2026</td>") {
		t.Errorf("the report's table:\n%s", x)
	}
}

// Every date YARS prints is in the brand's format. A date in a text of the team
// stays as it is written.
func TestReportDates(t *testing.T) {
	iso := regexp.MustCompile(`\d{4}-\d{2}-\d{2}`)
	for _, in := range wordInputs(t) {
		in.Brand.DateFormat = "DD/MM/YYYY"
		out := printed(t, in)
		z, err := HTMLZip(in)
		if err != nil {
			t.Fatal(err)
		}
		out["HTML ZIP"] = unzip(t, z.Data)["acme/index.html"]
		for name, x := range out {
			if got := iso.FindAllString(x, -1); len(got) != 0 {
				t.Errorf("%s: %q", name, got)
			}
		}
		for _, name := range []string{"report", "preview", "HTML ZIP", "html arguments"} {
			if !strings.Contains(out[name], "04/11/2026 – 07/11/2026") {
				t.Errorf("%s lacks the time of testing:\n%s", name, out[name])
			}
		}
		if today := time.Now().Format("02/01/2006"); !strings.Contains(out["report"], `data-k="Date">`+today+"<") {
			t.Errorf("the cover's date is not %s", today)
		}
		in.Report = slices.Clone(in.Report)
		in.Report[0].Body = "Tested on 2026-11-05."
		if !strings.Contains(Report(in), "Tested on 2026-11-05.") {
			t.Error("a date of the team is changed")
		}
		in.Engagement.End = "" // one end alone
		if x := Report(in); !strings.Contains(x, `">04/11/2026<`) {
			t.Errorf("without an end:\n%s", x)
		}
	}
}

// A document says which language it is in, if it is not English: browsers and
// Word go by it. A destination's own arguments come first.
func TestDocumentLanguage(t *testing.T) {
	in := wordInputs(t)[0]
	docs := func(in Input) map[string]string {
		t.Helper()
		z, err := HTMLZip(in)
		if err != nil {
			t.Fatal(err)
		}
		var full bytes.Buffer
		if _, err := FullZip(&full, in, t.TempDir(), nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		r, _ := runner(t, "")
		c, err := r.Run(context.Background(), Exporter{ID: "c", Type: "confluence"}, in)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{"HTML ZIP": unzip(t, z.Data)["acme/index.html"], "Full ZIP": unzip(t, full.Bytes())["acme/report.html"], "Confluence": string(c.Data)}
	}
	for name, x := range docs(in) {
		if !strings.HasPrefix(x, "<!DOCTYPE html>\n<html><head>") {
			t.Errorf("%s in English: %.60s", name, x)
		}
	}
	de := in
	de.Brand.Language, de.Brand.Words = "de", Words{wContents: "‹1›"}
	for name, x := range docs(de) {
		if !strings.HasPrefix(x, "<!DOCTYPE html>\n<html lang=\"de\"><head>") {
			t.Errorf("%s in German: %.60s", name, x)
		}
	}

	args := func(format, template string, in Input, own ...string) string {
		t.Helper()
		pb, pdir := fakePandoc(t, recordingPandoc)
		r, edir := runner(t, pb)
		writeFile(t, edir, "own.latex", "$body$", 0o644)
		if _, err := r.Run(context.Background(), Exporter{ID: "x", Type: "pandoc", Format: format, Template: template, Args: own}, in); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(pdir, "args.txt"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const lang, title = "--metadata\nlang=de\n", "--metadata\ntoc-title=‹1›\n"
	for _, c := range []struct {
		format, template string
		in               Input
		own              []string
		lang, title      bool
	}{
		{"html", "", in, []string{"--toc"}, false, false},
		{"docx", "", in, nil, false, false},
		{"pdf", "own.latex", in, []string{"--toc"}, false, false},
		{"html", "", de, nil, true, false},
		{"docx", "", de, []string{"--toc"}, true, false}, // the Word theme has contents of its own
		{"pdf", "", de, []string{"--toc"}, false, false}, // the PDF's too; its hyphenation is English
		{"pdf", "own.latex", de, []string{"--toc"}, false, true},
		{"pdf", "own.latex", de, nil, false, false},
		{"pdf", "own.latex", de, []string{"--toc", "--variable=toc-title:Inhalt"}, false, false},
		{"html", "", de, []string{"--toc"}, true, true},
		{"odt", "", de, []string{"--table-of-contents"}, true, true},
		{"html", "", de, []string{"--toc", "--metadata=lang:fr", "--metadata=toc-title=Inhalt"}, false, false},
		{"html", "", de, []string{"--toc", "--variable=lang:fr", "--variable=toc-title:Inhalt"}, false, false},
		{"html", "", de, []string{"--toc", "--metadata=language:fr"}, true, true},
	} {
		if got := args(c.format, c.template, c.in, c.own...); strings.Contains(got, lang) != c.lang || strings.Contains(got, title) != c.title {
			t.Errorf("%s with the template %q of a brand in %q with %q:\n%s", c.format, c.template, c.in.Brand.Language, c.own, got)
		}
	}
}

// german is a report in German, as a brand with a language file gives it. It has
// the letters of other languages with Latin ones too, and the longest names a
// severity can have.
func german(t *testing.T) Input {
	t.Helper()
	in := reportInput(t)
	in.Engagement.Start, in.Engagement.End, in.Engagement.Risk = "2026-11-04", "2026-11-07", "high"
	in.Issue = &Issue{Version: "0.2", Status: store.IssueDraft, Rows: []IssueRow{{Version: "0.2", Status: store.IssueDraft, Date: "2026-11-10", Author: "dana", Change: "First"}}}
	in.Report = []ReportText{{Name: "Kurzfassung", Body: "Drei Funde."}, {Name: "Tools", Body: "Burp.", Appendix: true}}
	in.Findings[0].Meta.Retest = &finding.Retest{Source: "old/1", Result: "not_fixed"}
	in.Withdrawn = []AppendixRow{{Title: "Offener Port", Type: "not_reproducible"}, {Title: "Alte Kopie", Type: workflow.Duplicate, DuplicateOf: "F-001"}}
	in.Brand = Brand{ID: "acme", Name: "ACME", Cover: "#102A43", Accent: "#F2C230", Language: "de", DateFormat: "DD.MM.YYYY", Words: Words{
		wPentest: "Prüfbericht", wVersion: "Fassung", wTesting: "Prüfzeitraum", wDate: "Datum", wTesters: "Prüfer", wClient: "Auftraggeber", wRisk: "Gesamtrisiko",
		wIssueDraft: "Entwurf", wContents: "Übersicht & <Größe>", wControl: "Änderungen", wSummary: "Zusammenfassung", wScope: "Umfang", wFindings: "Schwächen", wFactCount: "Anzahl", wAppendix: "Anhang",
		wSeverity: "Schweregrad", wRetestResult: "Nachprüfung", "retest.notfixed": "Offen, čaká ő", wMetric: "Größe", wWhy: "Begründung", metricKey("AC"): "Aufwand",
		wWithdrawn: "Zurückgezogene Schwächen", wWdTitle: "Bezeichnung", wWdType: "Grund", wWdDuplicateOf: "Dublette zu", withdrawKey(workflow.Duplicate): "Dublette", withdrawKey("not_reproducible"): "Nicht nachvollziehbar",
		severityKey("critical"): "außerordentl", severityKey("high"): "schwerwiegen", severityKey("medium"): "mittel", severityKey("low"): "überschaubar",
	}}
	return in
}

// The real thing in another language: the words, the dates, the contents'
// heading and the capitals, and nothing runs out of the page.
func TestLanguageReal(t *testing.T) {
	in := german(t)
	files := wordParts(t, in)
	doc := files["word/document.xml"]
	for style, want := range map[string]string{"TOCHeading": "Übersicht &amp; &lt;Größe&gt;", "CoverKicker": "Prüfbericht · Fassung 0.2 Entwurf", "CoverSubtitle": "ACME · 04.11.2026 – 07.11.2026"} {
		if got := styled(doc, style); len(got) != 1 || got[0] != want {
			t.Errorf("Word, %s: %q, want %q", style, got, want)
		}
	}
	if got := styled(doc, "Heading1"); strings.Join(got, "|") != "Änderungen|1 · Zusammenfassung|2 · Umfang|3 · Schwächen|Anhang A · Tools|Anhang B · Zurückgezogene Schwächen" {
		t.Errorf("Word's chapters: %q", got)
	}
	for _, want := range []string{"ÜBERSCHAUBAR", "SCHWERWIEGEN", "10.11.2026", "Offen, čaká ő", "Größe", "Begründung", "Bezeichnung", "Dublette zu", "Nicht nachvollziehbar"} {
		if !strings.Contains(doc, want) {
			t.Errorf("Word lacks %s", want)
		}
	}
	if s := files["word/styles.xml"]; !strings.Contains(s, `w:val="de"`) {
		t.Errorf("Word does not know the language: %q", regexp.MustCompile(`<w:lang [^>]*>`).FindAllString(s, -1))
	}
	if h := files["word/header1.xml"] + files["word/header2.xml"]; !strings.Contains(h, "ENTWURF 0.2") {
		t.Errorf("Word's head:\n%s", h)
	}

	p, err := exec.LookPath("pandoc")
	if err != nil {
		t.Skip("pandoc not installed")
	}
	for _, tool := range []string{"xelatex", "pdftotext"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	r, _ := runner(t, p)
	r.Timeout = 2 * time.Minute
	res, err := r.Run(context.Background(), Exporter{ID: "pdf", Type: "pandoc", Format: "pdf"}, in)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "r.pdf")
	if err := os.WriteFile(file, res.Data, 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command("pdftotext", "-layout", file, "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, want := range []string{"PRÜFBERICHT · FASSUNG 0.2 ENTWURF", "PRÜFZEITRAUM", "04.11.2026 – 07.11.2026", "Gesamtrisiko", "Übersicht & <Größe>", "ENTWURF 0.2", "10.11.2026",
		"2 · Umfang", "Anhang A · Tools", "ÜBERSCHAUBAR", "SCHWERWIEGEN", "Offen, čaká ő", "Begründung", "Anhang B · Zurückgezogene Schwächen", "Bezeichnung", "Dublette zu", "Nicht nachvollziehbar"} {
		if !strings.Contains(text, want) {
			t.Errorf("the PDF lacks %s:\n%s", want, text)
		}
	}
	for _, not := range []string{"Contents", "Findings", "DRAFT", "HIGH"} {
		if strings.Contains(text, not) {
			t.Errorf("the PDF has %s:\n%s", not, text)
		}
	}
	if got := tooWide(t, t.TempDir(), Report(in)); len(got) != 0 {
		t.Errorf("runs off the page:\n%s", strings.Join(got, "\n"))
	}
}

// The overview of a retest in another language: its six columns fit the page of
// the PDF and of Word beside a long location, and each result is the
// language's.
func TestRetestOverviewReal(t *testing.T) {
	in := german(t)
	in.Engagement.Type = "retest"
	for i, r := range []string{"not_fixed", "risk_accepted", "not_retested"} {
		in.Findings[i].Meta.Retest = &finding.Retest{Source: "old/1", Result: r}
		in.Findings[i].SetMeta("details", map[string]string{"Location": longURL})
	}
	in.Findings = append(in.Findings, mk(t, "F-009", "Another", "low", "complete", nil))
	for k, v := range map[Word]string{wOvResult: "Ergebnis", wOvNew: "Neuentdeckung", "retest.notfixed": "Offen, čaká ő", "retest.riskaccepted": "Risikoübernahme", "retest.notretested": "Unüberprüft"} {
		in.Brand.Words[k] = v
	}
	words := []string{"Ergebnis", "Neuentdeckung", "Offen, čaká ő", "Risikoübernahme", "Unüberprüft"}
	english := []string{"Not fixed", "Risk accepted", "Not retested"}
	check := func(name, x string) {
		t.Helper()
		for _, w := range words {
			if !strings.Contains(x, w) {
				t.Errorf("%s lacks %s", name, w)
			}
		}
		for _, w := range english {
			if strings.Contains(x, w) {
				t.Errorf("%s has %s", name, w)
			}
		}
	}
	check("the preview", Preview(in))

	doc := wordParts(t, in)["word/document.xml"]
	check("Word", doc)
	six := 0
	for _, m := range regexp.MustCompile(`(?s)<w:tblGrid>.*?</w:tblGrid>`).FindAllString(doc, -1) {
		sum, cols := 0, wordColumn.FindAllStringSubmatch(m, -1)
		for _, c := range cols {
			n, _ := strconv.Atoi(c[1])
			sum += n
		}
		if len(cols) == 6 {
			six++
			if sum == 0 || sum > wordLine {
				t.Errorf("six columns are %d wide, the text %d: %s", sum, wordLine, m)
			}
		}
	}
	if six != 1 {
		t.Errorf("%d tables of six columns in Word", six)
	}

	if got := tooWide(t, t.TempDir(), Report(in)); len(got) != 0 {
		t.Errorf("runs off the page:\n%s", strings.Join(got, "\n"))
	}
	if _, err := exec.LookPath("pdftotext"); err != nil {
		t.Skip("pdftotext not installed")
	}
	p, _ := exec.LookPath("pandoc")
	r, _ := runner(t, p)
	r.Timeout = 2 * time.Minute
	res, err := r.Run(context.Background(), Exporter{ID: "pdf", Type: "pandoc", Format: "pdf"}, in)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "r.pdf")
	if err := os.WriteFile(file, res.Data, 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command("pdftotext", "-layout", file, "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	_, over, _ := strings.Cut(string(b), "Location")
	over, _, _ = strings.Cut(over, "\f")
	check("the PDF's overview", over)
}

// The longest word for a draft, beside the longest classification, leaves the
// running head room for the engagement's name.
func TestPDFHeadFits(t *testing.T) {
	p, err := exec.LookPath("pandoc")
	if err != nil {
		t.Skip("pandoc not installed")
	}
	for _, tool := range []string{"xelatex", "pdftotext"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	in := german(t)
	in.Brand.Classification = "STRENG VERTRAULICH – NUR FÜR DEN KUNDEN!"
	in.Brand.Words[wIssueDraft] = strings.Repeat("ENTWURF ", 3)[:maxWordOfHead]
	if n := len([]rune(in.Brand.Classification)); n != 40 {
		t.Fatalf("the classification has %d characters", n)
	}
	r, _ := runner(t, p)
	r.Timeout = 2 * time.Minute
	res, err := r.Run(context.Background(), Exporter{ID: "pdf", Type: "pandoc", Format: "pdf"}, in)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "r.pdf")
	if err := os.WriteFile(file, res.Data, 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command("pdftotext", "-layout", file, "-").Output()
	if err != nil {
		t.Fatal(err)
	}
	pages := strings.Split(strings.TrimRight(string(b), "\f\n"), "\f")
	if len(pages) < 3 {
		t.Fatalf("%d pages", len(pages))
	}
	want := regexp.MustCompile(`^\s*ACME Web\s+` + regexp.QuoteMeta(in.Issue.head(in.Brand.Words)+" · "+in.Brand.Classification) + `\n`)
	for i, page := range pages[1:] {
		if !want.MatchString(page) {
			t.Errorf("page %d begins\n%.300s", i+2, page)
		}
	}
}

// A long word as a label of the cover stays in its column.
func TestPDFCoverLabelsFit(t *testing.T) {
	in := german(t)
	in.Brand.Words[wTesting] = "Prüfungsdurchführungszeitraumsangabe"
	in.Brand.Words[wDate] = strings.Repeat("W", 80)
	in.Brand.Words[wClient] = "Name der Auftraggeberin oder des Auftraggebers"
	if got := tooWide(t, t.TempDir(), Report(in)); len(got) != 0 {
		t.Errorf("runs over the next label:\n%s", strings.Join(got, "\n"))
	}
}

// wordInputs are reports that print every fixed word between them: a draft
// version of a pentest and a final one of a retest, a finding for each result
// of a retest, and vectors that have every value of every metric, those of 4.0
// in a report of their own, which has the test coverage too. Each text of the team's own is in ‹ and ›, and
// holds a digit.
func wordInputs(t *testing.T) []Input {
	t.Helper()
	cfg := config.Default()
	cfg.Severities = append(append([]string{}, cfg.Severities...), "‹own 1›")
	cfg.Sections, cfg.DetailsRows = []string{"‹section 1›"}, []string{"‹row 1›", "‹row 2›"}
	reasons := map[string]string{}
	for _, k := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		reasons[k] = "‹reason 1›"
	}
	var fs []*finding.Finding
	for i, c := range []struct{ id, vector, sev, reason string }{
		{"‹1›", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "", ""}, // critical
		{"‹2›", "CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L", "", ""},
		{"‹3›", "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:N", "high", "‹reason 2›"}, // info
		{"‹4›", "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "", ""},
		{"‹5›", "", "‹own 1›", ""},
		{"‹6›", "", "low", ""},
		{"‹7›", "", "low", ""},
	} {
		f := finding.New(c.id, "‹title 1›", "‹author 1›", cfg.Sections)
		f.SetSection("‹section 1›", "‹text 1›\n\n![‹picture 1›](attachments/gone.png)")
		f.SetMeta("status", "complete")
		f.SetMeta("severity", c.sev)
		if c.vector != "" {
			f.SetMeta("cvss", c.vector)
			f.SetMeta("cvss_reasons", reasons)
		}
		if c.reason != "" {
			f.SetMeta("severity_reason", c.reason)
		}
		f.SetMeta("details", map[string]string{"‹row 1›": "‹value 1›", "‹row 2›": "‹value 2›"})
		// the fifth is no copy, and the fourth is one without a result
		if results := []string{"fixed", "not_fixed", "partially_fixed", "", "", "risk_accepted", "not_retested"}; i != 4 {
			f.Meta.Retest = &finding.Retest{Source: "old/1", Result: results[i]}
		}
		if i == 0 {
			f.Meta.Assets = []finding.Asset{{Host: "‹host 1›", Port: "443", Result: "fixed"}, {URL: "‹url 1›"}}
			f.SetMeta("references", []string{"CWE-89", "CWE-564", "A03:2021", "CVE-2024-3094"})
		}
		if i == 4 {
			f.Meta.Assets = []finding.Asset{{Host: "‹host 2›", Port: "8443", URL: "‹url 2›"}, {Host: "‹host 3›"}}
		}
		fs = append(fs, f)
	}
	pentest := Input{
		Engagement: store.Engagement{ID: "acme", Name: "‹name 1›", Client: "‹client 1›", Type: "pentest", Start: "2026-11-04", End: "2026-11-07", Risk: "high"},
		Findings:   fs, Cfg: cfg,
		Brand: Brand{ID: "acme", Name: "‹brand 1›", Cover: "#102A43", Accent: "#F2C230", Classification: "‹class 1›"},
		Issue: &Issue{Version: "0.2", Status: store.IssueDraft, Rows: []IssueRow{
			{Version: "0.1", Status: store.IssueFinal, Date: "2026-11-10", Author: "‹author 1›", Change: "‹change 1›"},
			{Version: "0.2", Status: store.IssueDraft, Date: "2026-11-12", Author: "‹author 2›", Change: "‹change 2›"},
		}},
		Report: []ReportText{{Name: "‹summary 1›", Body: "‹text 2›"}, {Name: "‹scope 1›", Body: "‹text 3›\n\n![‹picture 2›](attachments/gone.png)"},
			{Name: "‹tools 1›", Body: "‹text 4›", Appendix: true}, {Name: "‹hosts 1›", Body: "‹text 5›", Appendix: true}},
		Scope:     store.Scope{Targets: []store.ScopeTarget{{Target: "‹target 1›", Note: "‹note 1›"}, {Target: "‹target 2›"}}, OutOfScope: []store.ScopeTarget{{Target: "‹target 3›", Note: "‹note 2›"}}},
		Withdrawn: []AppendixRow{{Title: "‹gone 1›"}, {Title: "‹gone 2›", Type: workflow.Duplicate, DuplicateOf: "‹1›"}},
	}
	for _, typ := range workflow.WithdrawTypes {
		pentest.Withdrawn = append(pentest.Withdrawn, AppendixRow{Title: "‹gone 3›", Type: typ})
	}
	retest := pentest
	retest.Engagement.Type = "retest"
	issue := *pentest.Issue
	issue.Version, issue.Status = "1.0", store.IssueFinal
	retest.Issue = &issue
	// the metrics and values that only CVSS 4.0 has
	reasons = map[string]string{}
	for _, m := range cvss.MetricsOf(cvss.V40) {
		reasons[m.Key] = "‹reason 1›"
	}
	four := pentest
	four.Findings = nil
	four.Coverage = store.Coverage{WSTG: "4.2", Tests: []store.CoverageRow{{Test: "WSTG-INFO-01", State: store.CoverageTested, Note: "‹note 3›", Findings: []string{"‹1›", "‹9›"}},
		{Test: "WSTG-INFO-02", State: store.CoverageNotTested}, {Test: "WSTG-APIT-01", State: store.CoverageNotApplicable, Note: "‹note 4›"}}}
	for i, vector := range []string{
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
		"CVSS:4.0/AV:A/AC:H/AT:P/PR:L/UI:P/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L",
		"CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
	} {
		f := finding.New(fmt.Sprintf("‹%d›", i+1), "‹title 1›", "‹author 1›", cfg.Sections)
		f.SetSection("‹section 1›", "‹text 1›")
		f.SetMeta("status", "complete")
		f.SetMeta("severity", "high")
		f.SetMeta("cvss", vector)
		f.SetMeta("cvss_reasons", reasons)
		f.Meta.Retest = &finding.Retest{Source: "old/1", Result: "fixed"}
		four.Findings = append(four.Findings, f)
	}
	return []Input{pentest, retest, four}
}
