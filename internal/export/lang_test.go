package export

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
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

// wordInputs are reports that print every fixed word between them: a draft
// version of a pentest and a final one of a retest, a finding for each result
// of a retest, and vectors that have every value of every metric. Each text of
// the team's own is in ‹ and ›, and holds a digit.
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
		if i < 4 {
			f.Meta.Retest = &finding.Retest{Source: "old/1", Result: []string{"fixed", "not_fixed", "partially_fixed", ""}[i]}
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
	}
	retest := pentest
	retest.Engagement.Type = "retest"
	issue := *pentest.Issue
	issue.Version, issue.Status = "1.0", store.IssueFinal
	retest.Issue = &issue
	return []Input{pentest, retest}
}
