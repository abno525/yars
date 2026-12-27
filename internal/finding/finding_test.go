package finding

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const canonical = `---
id: F-001
title: SQL injection in login form
status: draft
severity: high
cvss: CVSS:3.1/AV:N
author: alice
reviewers:
    - bob
---

## Description

text

## Location

/login
`

func TestParseBasic(t *testing.T) {
	f, err := Parse([]byte(canonical))
	if err != nil {
		t.Fatal(err)
	}
	if f.Meta.ID != "F-001" || f.Meta.Severity != "high" {
		t.Fatalf("meta: %+v", f.Meta)
	}
	// workflow state lives in the database: keys in a file are legacy
	if f.Meta.Status != "" || f.Meta.Reviewers != nil {
		t.Fatalf("state read from the file: %+v", f.Meta)
	}
	l, ok := f.Legacy()
	if !ok || l.Status != "draft" || !reflect.DeepEqual(l.Reviewers, []string{"bob"}) || !reflect.DeepEqual(l.Keys, []string{"reviewers", "status"}) {
		t.Fatalf("legacy %+v %v", l, ok)
	}
	var names []string
	for _, s := range f.Sections {
		names = append(names, s.Name)
	}
	if !reflect.DeepEqual(names, []string{"Description", "Location"}) {
		t.Fatalf("sections: %v", names)
	}
}

// A section is unclear when its heading is only in a code fence, or is there
// twice. One the file has once, or not at all, is clear.
func TestUnclear(t *testing.T) {
	for body, want := range map[string]string{
		"## A\n\na\n\n## B\n\nb\n":                     "",
		"## A\n\n```\na\n\n## B\n\nb\n":                "B",
		"```\n## A\n\n## B\n":                          "A B",
		"## A\n\n~~~\n\n## B\n\n```x\n~~~\n\n## C\n":   "B",
		"## A\n\n## B\n\n## A\n":                       "A",
		"## A\n\n```\n## B\n```\n\n## B\n\nb\n":        "",
		"## A\n\n```\n### B\n ## B\n## Bb\n```\n\na\n": "Bb",
	} {
		f, err := Parse([]byte("---\nid: F-001\n---\n\n" + body))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, name := range []string{"A", "B", "Bb", "C", "D"} {
			if f.Unclear()[name] {
				got = append(got, name)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: %q, want %q", body, got, want)
		}
	}
}

const bom = "\xef\xbb\xbf"

// Files an editor may write are read: a UTF-8 byte order mark (dropped on
// the next write), empty front matter, and a closing "---" with no newline
// after it (backlog, Core).
func TestParseEditorQuirks(t *testing.T) {
	f, err := Parse([]byte(bom + canonical))
	if err != nil || f.Meta.ID != "F-001" || len(f.Sections) != 2 {
		t.Fatalf("with a BOM: %v %+v", err, f)
	}
	if got := string(f.Bytes()); got != canonical {
		t.Fatalf("with a BOM, written back:\n%q", got)
	}
	empty := "---\n---\n\n## Description\n\ntext\n"
	f, err = Parse([]byte(empty))
	if err != nil || f.Meta.ID != "" || len(f.Sections) != 1 || f.Sections[0].Name != "Description" {
		t.Fatalf("empty front matter: %v %+v", err, f)
	}
	if got := string(f.Bytes()); got != empty {
		t.Fatalf("empty front matter, written back:\n%q", got)
	}
	for _, in := range []string{"---\nid: F-001\ntitle: X\n---", "---\nid: F-001\ntitle: X\n---\r\n", "---\n---"} {
		f, err := Parse([]byte(in))
		if err != nil || len(f.Sections) != 0 || f.Preamble != "" {
			t.Fatalf("%q: %v %+v", in, err, f)
		}
		if in != "---\n---" && f.Meta.ID != "F-001" {
			t.Fatalf("%q: meta %+v", in, f.Meta)
		}
	}
	// a body without a final newline is written back as it was (review)
	noEOL := "---\nid: F-001\n---\n\n## Impact\n\ntext"
	if f, err := Parse([]byte(noEOL)); err != nil || string(f.Bytes()) != noEOL {
		t.Fatalf("no final newline: %v %q", err, f.Bytes())
	}
	for _, in := range []string{"", "id: F-001\n", "---\nid: F-001\n", "---\nid: F-001\n----\n"} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%q parsed", in)
		}
	}
}

// Sections reads what Parse reads, without the front matter's YAML.
func TestSectionsAsParse(t *testing.T) {
	for name, in := range map[string]string{
		"plain":              canonical,
		"CRLF":               strings.ReplaceAll(canonical, "\n", "\r\n"),
		"BOM":                bom + canonical,
		"empty front matter": "---\n---\n\n## Description\n\ntext\n",
		"heading in a fence": strings.Replace(canonical, "text\n", "```\n## not a heading\n```\n", 1),
		"text before":        "---\nid: F-001\n---\nbefore\n\n## Impact\n\ntext",
		"ends in ---":        "---\nid: F-001\ntitle: X\n---",
	} {
		f, err := Parse([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := Sections([]byte(in))
		if err != nil || !reflect.DeepEqual(got, f.Sections) {
			t.Errorf("%s: %q %v, Parse has %q", name, got, err, f.Sections)
		}
	}
	for _, in := range []string{"", "id: F-001\n", "---\nid: F-001\n", "---\nid: F-001\n----\n"} {
		_, want := Parse([]byte(in))
		got, err := Sections([]byte(in))
		if err == nil || want == nil || err.Error() != want.Error() || got != nil {
			t.Errorf("%q: %q %v, Parse says %v", in, got, err, want)
		}
	}
	// the YAML is not decoded: what Parse refuses there has its sections
	bad := "---\nid: [\n---\n\n## Impact\n\ntext\n"
	if _, err := Parse([]byte(bad)); err == nil {
		t.Fatal("bad front matter parsed")
	}
	if got, err := Sections([]byte(bad)); err != nil || len(got) != 1 || got[0] != (Section{Name: "Impact", Body: "\ntext\n"}) {
		t.Errorf("bad front matter: %q %v", got, err)
	}
}

func TestRoundTrip(t *testing.T) {
	f, err := Parse([]byte(canonical))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(f.Bytes()); got != canonical {
		t.Fatalf("round trip mismatch:\n%q\nwant\n%q", got, canonical)
	}
}

func TestFencedHeading(t *testing.T) {
	in := strings.Replace(canonical, "text\n", "```\n## not a heading\n```\n", 1)
	f, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Sections) != 2 {
		t.Fatalf("got %d sections", len(f.Sections))
	}
	if string(f.Bytes()) != in {
		t.Fatal("round trip mismatch")
	}
}

func TestUnknownKeysPreserved(t *testing.T) {
	in := strings.Replace(canonical, "author: alice\n", "author: alice\nfoo: bar\n", 1)
	f, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	f.SetSection("Location", "/admin\n")
	if !strings.Contains(string(f.Bytes()), "foo: bar") {
		t.Fatalf("unknown key lost:\n%s", f.Bytes())
	}
}

func TestCRLF(t *testing.T) {
	lf, _ := Parse([]byte(canonical))
	crlf, err := Parse([]byte(strings.ReplaceAll(canonical, "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(lf.Meta, crlf.Meta) || !reflect.DeepEqual(lf.Sections, crlf.Sections) {
		t.Fatal("CRLF parse differs from LF")
	}
}

func TestSetSection(t *testing.T) {
	f, _ := Parse([]byte(canonical))
	f.SetSection("Location", "/admin\n")
	if b, _ := f.Section("Location"); b != "\n/admin\n" {
		t.Fatalf("Location = %q", b)
	}
	if b, _ := f.Section("Description"); b != "\ntext\n\n" {
		t.Fatalf("Description changed: %q", b)
	}
	f.SetSection("Notes", "n\n")
	if f.Sections[len(f.Sections)-1].Name != "Notes" {
		t.Fatal("Notes not appended")
	}
	if !strings.Contains(string(f.Bytes()), "## Notes\n") {
		t.Fatal("Notes heading missing")
	}
}

// The first section of a file that has text and no heading starts on a line of
// its own, after a blank one. The text stays as it is.
func TestSetSectionAfterText(t *testing.T) {
	const meta = "---\nid: F-001\ntitle: T\n---\n"
	for text, want := range map[string]string{
		"":                     "## Impact\n\nnew\n",
		"\n":                   "\n## Impact\n\nnew\n",
		"\nSome text":          "\nSome text\n\n## Impact\n\nnew\n",
		"Some text\n":          "Some text\n\n## Impact\n\nnew\n",
		"\nSome text\n\n":      "\nSome text\n\n## Impact\n\nnew\n",
		"\nSome text\n\n\n":    "\nSome text\n\n\n## Impact\n\nnew\n",
		"\n```\n## code\n```":  "\n```\n## code\n```\n\n## Impact\n\nnew\n",
		"\r\nSome text\r\nand": "\nSome text\nand\n\n## Impact\n\nnew\n",
	} {
		f, err := Parse([]byte(meta + text))
		if err != nil {
			t.Fatal(err)
		}
		f.SetSection("Impact", "new")
		if got := string(f.Bytes()); got != meta+want {
			t.Errorf("after %q got:\n%s\nwant:\n%s", text, got, meta+want)
		}
		g, err := Parse(f.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if b, ok := g.Section("Impact"); !ok || b != "\nnew\n" {
			t.Errorf("after %q the section reads %q, %t", text, b, ok)
		}
	}
}

func sectionNames(f *Finding) string {
	var n []string
	for _, s := range f.Sections {
		n = append(n, s.Name)
	}
	return strings.Join(n, ",")
}

func TestFenceRulesCommonMark(t *testing.T) {
	cases := map[string]string{
		"inline triple backticks": "```/api/login``` is vulnerable\n",
		"tilde inside backticks":  "```\n~~~\n## in fence\n```\n",
		"four-backtick fence":     "````\n```\n## in fence\n````\n",
	}
	for name, body := range cases {
		in := "---\nid: F-001\n---\n## A\n" + body + "## B\nb\n"
		f, err := Parse([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		if got := sectionNames(f); got != "A,B" {
			t.Errorf("%s: sections %q", name, got)
		}
	}
}

func TestValidateBody(t *testing.T) {
	if err := ValidateBody("```\nunclosed\n"); err == nil {
		t.Error("unclosed fence accepted")
	}
	if err := ValidateBody("text\n## Impact\nmore"); err == nil {
		t.Error("top-level ## heading accepted")
	}
	if err := ValidateBody("```\n## fine in fence\n```\n### sub ok\n```a``` inline"); err != nil {
		t.Errorf("valid body rejected: %v", err)
	}
}

// A body has at most MaxBody bytes. How it is laid out does not count: a form
// sends its lines with CRLF, and the blank lines around it are not the text's.
func TestValidateBodyLength(t *testing.T) {
	line := strings.Repeat("x", 63) + "\n"
	most := strings.Repeat(line, MaxBody/len(line)-1) + strings.Repeat("y", len(line))
	if len(most) != MaxBody {
		t.Fatalf("the text has %d bytes", len(most))
	}
	for what, body := range map[string]string{
		"the most":              most,
		"sent by a form":        strings.ReplaceAll(most, "\n", "\r\n"),
		"blank lines around it": "\n\n" + most + "\n\n",
	} {
		if err := ValidateBody(body); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	for what, body := range map[string]string{
		"a byte more":                 most + "z",
		"a byte more, sent by a form": strings.ReplaceAll(most+"z", "\n", "\r\n"),
		"letters of two bytes":        strings.Repeat("ä", MaxBody/2+1),
	} {
		if err := ValidateBody(body); !errors.Is(err, ErrTooLong) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// a text that is wrong in both ways is told of what would break the file
	if err := ValidateBody("## A\n" + most); err == nil || errors.Is(err, ErrTooLong) {
		t.Errorf("a heading in a long text: %v", err)
	}
}

func TestFrontMatterPreservedVerbatim(t *testing.T) {
	in := "---\nid: F-001\ntitle: T\nstatus: draft   # draft|verification|complete|reported\nreviewers: [bob]\ncvss: 9.8\nretest: { source: e/F-001, result: not_fixed, note: x }\n---\n## Impact\nold\n"
	f, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	f.SetSection("Impact", "new")
	want := strings.Replace(in, "## Impact\nold\n", "## Impact\n\nnew\n", 1)
	if got := string(f.Bytes()); got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// state filled in from the database is never written back to the file
	f.Meta.Status, f.Meta.Reviewers, f.Meta.ClearedBy = "verification", []string{"carol"}, []string{"carol"}
	f.Meta.Returned = &Returned{By: "carol", Reason: "x"}
	if got := string(f.Bytes()); got != want {
		t.Fatalf("state leaked into the file:\n%s", got)
	}
	f.Meta.Severity = "low"
	if !strings.Contains(string(f.Bytes()), "severity: low") {
		t.Fatal("deliberate meta change not written")
	}
}

func TestNoLegacyStateInCleanFile(t *testing.T) {
	f, _ := Parse([]byte("---\nid: F-001\ntitle: T\nseverity: high\n---\n## Impact\nx\n"))
	if _, ok := f.Legacy(); ok {
		t.Fatal("clean file reported as legacy")
	}
	if b := string(New("F-002", "X", "alice", []string{"Impact"}).Bytes()); strings.Contains(b, "status") || strings.Contains(b, "reviewers") {
		t.Fatalf("new finding writes state:\n%s", b)
	}
}

func TestCRLFWriteBack(t *testing.T) {
	in := strings.ReplaceAll(canonical, "\n", "\r\n")
	f, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(f.Bytes()) != in {
		t.Fatal("CRLF not preserved on round trip")
	}
	f.SetSection("Location", "/a\r\n/b")
	out := string(f.Bytes())
	if strings.Contains(strings.ReplaceAll(out, "\r\n", ""), "\n") {
		t.Fatalf("bare LF in CRLF output: %q", out)
	}
}

// The front matter decides the file's line endings: the opening "---" line
// and every line up to the closing one. One CRLF line in the text (a pasted
// HTTP response) does not turn an LF file into a CRLF one.
func TestCRLFOnlyWhenTheFrontMatterUsesIt(t *testing.T) {
	pasted := strings.Replace(canonical, "text\n", "```\nHTTP/1.1 200 OK\r\nServer: x\r\n```\n", 1)
	f, err := Parse([]byte(pasted))
	if err != nil {
		t.Fatal(err)
	}
	f.SetSection("Location", "/admin")
	if out := string(f.Bytes()); strings.Contains(out, "\r") {
		t.Fatalf("an LF file with one CRLF line was written with CRLF:\n%q", out)
	}
	// a pure CRLF file stays CRLF on every line through a metadata edit
	crlf := strings.ReplaceAll(canonical, "\n", "\r\n")
	if f, err = Parse([]byte(crlf)); err != nil {
		t.Fatal(err)
	}
	if err := f.SetMeta("severity", "low"); err != nil {
		t.Fatal(err)
	}
	out := string(f.Bytes())
	if !strings.Contains(out, "severity: low\r\n") || strings.Contains(strings.ReplaceAll(out, "\r\n", ""), "\n") {
		t.Fatalf("a CRLF file lost its line endings:\n%q", out)
	}
	// untouched files come back as they were
	for _, in := range []string{canonical, crlf, "---\r\n---\r\n\r\n## Impact\r\n\r\nx\r\n"} {
		f, err := Parse([]byte(in))
		if err != nil || string(f.Bytes()) != in {
			t.Fatalf("%q: %v, written back %q", in, err, f.Bytes())
		}
	}
	// front matter with both kinds of line ending counts as LF, and so does
	// CRLF front matter under an LF opening line
	for _, in := range []string{
		"---\r\nid: F-001\ntitle: X\r\n---\r\n\r\n## Impact\r\n\r\nx\r\n",
		"---\nid: F-001\r\ntitle: X\r\n---\r\n\r\n## Impact\r\n\r\nx\r\n",
		"---\r\nid: F-001\r\ntitle: X\r\n---\n\n## Impact\n\nx\n",
	} {
		f, err := Parse([]byte(in))
		if err != nil || f.Meta.ID != "F-001" || f.Meta.Title != "X" {
			t.Fatalf("%q: %v", in, err)
		}
		if out := string(f.Bytes()); strings.Contains(out, "\r") {
			t.Errorf("%q: mixed front matter written with CRLF: %q", in, out)
		}
	}
}

func TestNew(t *testing.T) {
	defaults := []string{"Description", "Location", "Impact", "Steps to Reproduce", "Remediation", "References"}
	f := New("F-002", "XSS", "alice", defaults)
	if f.Meta.Status != "draft" || f.Meta.ID != "F-002" || f.Meta.Author != "alice" {
		t.Fatalf("meta: %+v", f.Meta)
	}
	if len(f.Sections) != 6 {
		t.Fatalf("sections: %d", len(f.Sections))
	}
	for i, s := range f.Sections {
		if s.Name != defaults[i] {
			t.Fatalf("section %d = %s", i, s.Name)
		}
	}
	if _, err := Parse(f.Bytes()); err != nil {
		t.Fatal(err)
	}
}
