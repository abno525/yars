package store

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
)

// asked is a template with a placeholder in every kind of text.
func asked(t *testing.T, s *Store) {
	t.Helper()
	newTemplate(t, s, "asked", "{{host}} does not ask")
	err := s.SaveTemplate("asked", alice, func(f *finding.Finding) (*finding.Finding, error) {
		f.SetSection("Description", "{{title}} on {{host}}, {{ host }}.\n\n```\nGET {{url}}\n```")
		f.SetSection("Impact", "{{client}}, {{engagement}}")
		if err := f.SetMeta("details", finding.OrderedMap(nil, map[string]string{"Location": "{{url}}", "Cause": "plain"})); err != nil {
			return nil, err
		}
		return f, f.SetMeta("cvss_reasons", map[string]string{"AC": "only on {{host}}", "UI": "a click"})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// fieldsOf is what the finding keeps of the placeholders' values.
func fieldsOf(t *testing.T, ref FindingRef) map[string]string {
	t.Helper()
	v, ok := ref.F.Meta.Extra[TemplateFieldsKey]
	if !ok {
		return nil
	}
	m, ok := TemplateFields(v)
	if !ok {
		t.Fatalf("template_fields %#v", v)
	}
	return m
}

// A new finding has the values in place of the template's placeholders, keeps
// them in its front matter, and has what was typed as its affected asset.
func TestCreateFindingFilled(t *testing.T) {
	s, dir := withEngagement(t)
	asked(t, s)
	made, err := s.CreateFindingFilled(eng, " No login on api ", "asked", TemplateFill{Host: " api.acme.test ", URL: "https://api.acme.test/x"}, alice)
	if err != nil {
		t.Fatal(err)
	}
	ref := load(t, s, made.Dir)
	m := ref.F.Meta
	if got, want := bodyOf(ref.F, "Description"), "No login on api on api.acme.test, {{ host }}.\n\n```\nGET https://api.acme.test/x\n```"; got != want {
		t.Errorf("description %q", got)
	}
	if got := bodyOf(ref.F, "Impact"); got != "ACME, ACME web" {
		t.Errorf("impact %q", got)
	}
	if m.Title != "No login on api" || m.Details["Location"] != "https://api.acme.test/x" || m.Details["Cause"] != "plain" || m.CVSSReasons["AC"] != "only on api.acme.test" {
		t.Errorf("meta %+v", m)
	}
	if want := []finding.Asset{{Host: "api.acme.test", URL: "https://api.acme.test/x"}}; !slices.Equal(m.Assets, want) {
		t.Errorf("assets %+v", m.Assets)
	}
	want := map[string]string{"host": "api.acme.test", "url": "https://api.acme.test/x", "client": "ACME", "engagement": "ACME web", "title": "No login on api"}
	if got := fieldsOf(t, ref); !maps.Equal(got, want) {
		t.Errorf("kept %q", got)
	}
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(findingPath(eng, ref.Dir))))
	if err != nil || !strings.Contains(string(b), "\ntemplate_fields:\n    host: api.acme.test\n    url: https://api.acme.test/x\n    client: ACME\n") {
		t.Errorf("finding.md: %v\n%s", err, b)
	}
	if tp, err := s.Template("asked"); err != nil || !strings.Contains(bodyOf(tp.F, "Description"), "{{host}}") {
		t.Errorf("the template changed: %v", err)
	}
}

// What was not typed stays a placeholder and is not kept; a template without
// placeholders keeps nothing, not even a list of its own.
func TestCreateFindingFilledPart(t *testing.T) {
	s, _ := withEngagement(t)
	asked(t, s)
	ref := fromTpl(t, s, "asked")
	if got := bodyOf(ref.F, "Description"); !strings.HasPrefix(got, "From asked on {{host}}") || len(ref.F.Meta.Assets) != 0 {
		t.Errorf("description %q, assets %+v", got, ref.F.Meta.Assets)
	}
	if got, want := fieldsOf(t, ref), map[string]string{"client": "ACME", "engagement": "ACME web", "title": "From asked"}; !maps.Equal(got, want) {
		t.Errorf("kept %q", got)
	}
	newTemplate(t, s, "plain", "Plain")
	if err := s.SaveTemplate("plain", alice, func(f *finding.Finding) (*finding.Finding, error) {
		return f, f.SetMeta(TemplateFieldsKey, map[string]string{"host": "from the template"})
	}); err != nil {
		t.Fatal(err)
	}
	made, err := s.CreateFindingFilled(eng, "Plain one", "plain", TemplateFill{Host: "api"}, alice)
	if err != nil {
		t.Fatal(err)
	}
	ref = load(t, s, made.Dir)
	if v, ok := ref.F.Meta.Extra[TemplateFieldsKey]; ok {
		t.Errorf("kept %v", v)
	}
	if !slices.Equal(ref.F.Meta.Assets, []finding.Asset{{Host: "api"}}) {
		t.Errorf("assets %+v", ref.F.Meta.Assets)
	}
}

// A name of the engagement over two lines goes in as one, and an engagement
// without a client leaves the placeholder.
func TestCreateFindingFilledEngagement(t *testing.T) {
	s, dir := withEngagement(t)
	asked(t, s)
	if err := os.WriteFile(filepath.Join(dir, "engagements", eng, "engagement.yaml"), []byte("name: \"ACME\\n## web\"\ntype: pentest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ref := fromTpl(t, s, "asked")
	if got := bodyOf(ref.F, "Impact"); got != "{{client}}, ACME ## web" {
		t.Errorf("impact %q", got)
	}
}

// What cannot be filled in makes no finding and spends no number.
func TestCreateFindingFilledRefused(t *testing.T) {
	s, _ := withEngagement(t)
	asked(t, s)
	newTemplate(t, s, "lines", "Lines")
	setTplSection(t, s, "lines", "Impact", "Of:\n\n{{title}}")
	c := New(s.repo, config.Default(), nil)
	num := 0
	c.NumberFrom = func(string) (int, error) { num++; return num, nil }
	for name, x := range map[string]struct {
		title, slug string
		fill        TemplateFill
		is          error
		says        string
	}{
		"a URL without a scheme": {"x", "asked", TemplateFill{URL: "api.acme.test/x"}, ErrInvalidValue, "invalid value: URL needs a scheme and host"},
		"two lines":              {"x", "asked", TemplateFill{Host: "a\nb"}, ErrInvalidValue, "invalid value: one line, at most 2000 characters"},
		"a long one":             {"x", "asked", TemplateFill{Host: strings.Repeat("a", 2001)}, ErrInvalidValue, "invalid value: one line, at most 2000 characters"},
		"a heading":              {"## x", "lines", TemplateFill{}, ErrInvalidBody, "invalid section body: Impact: level-2 headings (## ) are reserved for sections; use ### instead"},
		"an open fence":          {"```", "lines", TemplateFill{}, ErrInvalidBody, "invalid section body: Impact: unclosed code fence"},
		"no title":               {" ", "asked", TemplateFill{}, ErrInvalidValue, "invalid value: the title must be one line of 1–200 characters"},
		"no such template":       {"x", "nope", TemplateFill{URL: "bad"}, ErrNotFound, "not found"},
	} {
		if _, err := s.CreateFindingFilled(eng, x.title, x.slug, x.fill, alice); !errors.Is(err, x.is) || err.Error() != x.says {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.CreateFindingFilled("nope", "x", "asked", TemplateFill{}, alice); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such engagement: %v", err)
	}
	if fs, err := s.ListFindings(eng); err != nil || len(fs) != 0 {
		t.Fatalf("findings %v %v", fs, err)
	}
	if ref, err := s.CreateFinding(eng, "next", alice); err != nil || ref.F.Meta.ID != "F-001" {
		t.Fatalf("the next one is %s %v", ref.F.Meta.ID, err)
	}
	var sec *SectionError
	if _, err := c.CreateFindingFilled(eng, "## x", "lines", TemplateFill{}, alice); !errors.As(err, &sec) || sec.Name != "Impact" || num != 0 {
		t.Fatalf("the clone asked for %d numbers: %v", num, err)
	}
}

// A later version is compared with the finding's own values in both texts:
// only what really changed is a change, and nothing marks the finding when
// nothing did.
func TestTemplateDiffFillsValues(t *testing.T) {
	s, _ := withEngagement(t)
	asked(t, s)
	made, err := s.CreateFindingFilled(eng, "No login", "asked", TemplateFill{Host: "api"}, alice)
	if err != nil {
		t.Fatal(err)
	}
	ref := load(t, s, made.Dir)
	setTplSection(t, s, "asked", "Impact", "ACME, {{engagement}}")
	if d := tplDiff(t, s, ref, ""); len(partNames(d)) != 0 || tplText(t, d.Base, "Impact") != "ACME, ACME web" {
		t.Errorf("the same text once filled: %q\n%s", partNames(d), d.Base)
	}
	if l := tplLink(t, s, ref); l.Updated {
		t.Error("marked for a version with nothing to take")
	}
	setTplSection(t, s, "asked", "Remediation", "Ask on {{host}} and {{url}}.")
	d := tplDiff(t, s, ref, "")
	if got := partNames(d); !slices.Equal(got, []string{"Remediation"}) || tplText(t, d.Next, "Remediation") != "Ask on api and {{url}}." {
		t.Errorf("parts %q\n%s", got, d.Next)
	}
	if l := tplLink(t, s, ref); !l.Updated {
		t.Error("not marked")
	}
	if err := s.DismissTemplate(eng, ref.Dir, d.To.Hash, uAlice); err != nil {
		t.Error(err)
	}
}

// A block of the front matter that is filled in one version only is written
// the same way in both: its other rows are no change, however the files that
// were pushed write them.
func TestTemplateDiffKeepsRows(t *testing.T) {
	const (
		rows    = "details:\n  Location: \"{{title}}\"\n  Cause: \"no header\"\n"
		reasons = "cvss_reasons:\n  UI: \"a click\"\n  AC: \"only on {{title}}\"\n"
	)
	for name, x := range map[string]struct{ old, next, less, more string }{
		"row filled before":    {rows, strings.Replace(rows, "{{title}}", "/login", 1), "    Location: Third\n", "    Location: /login\n"},
		"row filled after":     {strings.Replace(rows, "{{title}}", "/login", 1), rows, "    Location: /login\n", "    Location: Third\n"},
		"reason filled before": {reasons, strings.Replace(reasons, "{{title}}", "api", 1), "    AC: only on Third\n", "    AC: only on api\n"},
		"reason filled after":  {strings.Replace(reasons, "{{title}}", "api", 1), reasons, "    AC: only on api\n", "    AC: only on Third\n"},
		"nothing but the way":  {rows, strings.Replace(rows, "\"{{title}}\"", "Third", 1), "", ""},
		"a block that is new":  {"", rows, "", "details:\n    Location: Third\n    Cause: no header\n"},
	} {
		s, _ := withEngagement(t)
		push := func(meta string) {
			t.Helper()
			raw := "---\ntitle: Weak\ncvss: CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N\n" + meta + "---\n\n## Impact\n\nOf {{title}}.\n"
			if err := s.EditSettings("push it", alice, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
				return []SettingsFile{{Path: templatePath("weak"), Data: []byte(raw)}}, nil
			}, nil); err != nil {
				t.Fatal(err)
			}
		}
		push(x.old)
		made, err := s.CreateFindingFrom(eng, "Third", "weak", alice)
		if err != nil {
			t.Fatal(err)
		}
		push(x.next)
		d := tplDiff(t, s, load(t, s, made.Dir), "")
		less, more := onlyIn(d.Base, d.Next), onlyIn(d.Next, d.Base)
		if less != x.less || more != x.more {
			t.Errorf("%s: less\n%smore\n%s", name, less, more)
		}
	}
}

// onlyIn are the lines of a that b does not have.
func onlyIn(a, b []byte) string {
	var out strings.Builder
	have := strings.SplitAfter(string(b), "\n")
	for _, l := range strings.SplitAfter(string(a), "\n") {
		if !slices.Contains(have, l) {
			out.WriteString(l)
		}
	}
	return out.String()
}

// A value that would end a section of a later version is left out there: the
// comparison shows the section as the template has it.
func TestTemplateDiffKeepsSections(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "lines", "Lines")
	setTplSection(t, s, "lines", "Impact", "Of {{title}}.")
	made, err := s.CreateFindingFrom(eng, "## x", "lines", alice)
	if err != nil {
		t.Fatal(err)
	}
	setTplSection(t, s, "lines", "Impact", "Of:\n\n{{title}}\n\nAnd more.")
	d := tplDiff(t, s, load(t, s, made.Dir), "")
	if got := tplText(t, d.Next, "Impact"); got != "Of:\n\n{{title}}\n\nAnd more." || tplText(t, d.Base, "Impact") != "Of ## x." {
		t.Fatalf("next %q", got)
	}
}

// A push can leave any text under the key: what is not the store's own form
// reads as no value.
func TestTemplateFieldsOddValues(t *testing.T) {
	for name, v := range map[string]any{
		"nothing":        nil,
		"a text":         "host",
		"a list":         []any{"host"},
		"another name":   map[string]any{"host": "a", "config": "b"},
		"a number":       map[string]any{"host": 7},
		"no value":       map[string]any{"host": nil},
		"a map in it":    map[string]any{"host": map[string]any{"a": "b"}},
		"two lines":      map[string]any{"host": "a\nb"},
		"a long value":   map[string]any{"host": strings.Repeat("a", 2001)},
		"no string keys": map[any]any{1: "a"},
	} {
		if m, ok := TemplateFields(v); ok || m != nil {
			t.Errorf("%s: %v", name, m)
		}
	}
	if m, ok := TemplateFields(map[string]any{"host": strings.Repeat("ä", 2000), "title": "## x"}); !ok || len(m) != 2 {
		t.Errorf("a good one: %v %v", m, ok)
	}

	s, _ := withEngagement(t)
	asked(t, s)
	ref := fromTpl(t, s, "asked")
	if err := ref.F.SetMeta(TemplateFieldsKey, map[string]any{"client": "ACME", "engagement": "ACME web\n## x", "title": "From asked"}); err != nil {
		t.Fatal(err)
	}
	setTplSection(t, s, "asked", "Impact", "changed for {{client}}")
	if d := tplDiff(t, s, ref, ""); tplText(t, d.Next, "Impact") != "changed for {{client}}" || !slices.Equal(partNames(d), []string{"Impact"}) {
		t.Errorf("filled from an odd list:\n%s", d.Next)
	}
}
