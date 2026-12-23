package store

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/history"
)

// tplDiff is TemplateDiff of ref up to commit, which must be there.
func tplDiff(t *testing.T, s *Store, ref FindingRef, commit string) TemplateDiff {
	t.Helper()
	d, err := s.TemplateDiff(ref, commit)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// partNames are the parts that differ from d's one file to the other.
func partNames(d TemplateDiff) []string {
	var names []string
	for _, c := range history.Changes(d.Base, d.Next) {
		names = append(names, c.Name)
	}
	return names
}

// tplText is a section of the template file raw.
func tplText(t *testing.T, raw []byte, section string) string {
	t.Helper()
	f, err := finding.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return bodyOf(f, section)
}

// dropTemplate deletes template slug as a push does: the list of its versions
// goes on.
func dropTemplate(t *testing.T, s *Store, slug string) {
	t.Helper()
	if err := s.EditSettings("drop it", alice, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
		return []SettingsFile{{Path: templatePath(slug)}}, nil
	}, nil); err != nil {
		t.Fatal(err)
	}
}

// What a template changed since a finding took it: the finding's version
// against the newest, or against the one asked for.
func TestTemplateDiff(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	ref := fromTpl(t, s, "hsts")
	setTplSection(t, s, "hsts", "Description", "second")
	setTplSection(t, s, "hsts", "Description", "third")
	vs := tplVersions(t, s, "hsts")

	d := tplDiff(t, s, ref, "")
	if d.To != vs[0] || d.Link.N != 1 || d.Link.NowN != 3 || tplText(t, d.Base, "Description") != "The server does not send HSTS." || tplText(t, d.Next, "Description") != "third" {
		t.Fatalf("v1 to the newest: %+v", d)
	}
	if got := partNames(d); !slices.Equal(got, []string{"Description"}) {
		t.Fatalf("parts %q", got)
	}
	if d = tplDiff(t, s, ref, vs[1].Hash); d.To != vs[1] || tplText(t, d.Next, "Description") != "second" {
		t.Fatalf("v1 to v2: %+v", d)
	}

	newTemplate(t, s, "xss", "XSS")
	other := tplVersions(t, s, "xss")[0].Hash
	for name, c := range map[string]struct {
		ref    FindingRef
		commit string
	}{
		"no template":              {linked(t, nil, nil), ""},
		"no recorded version":      {linked(t, "hsts", nil), ""},
		"an unknown one":           {linked(t, "hsts", strings.Repeat("a", 40)), ""},
		"nothing newer":            {linked(t, "hsts", vs[0].Hash), ""},
		"the recorded one":         {ref, vs[2].Hash},
		"an older one":             {linked(t, "hsts", vs[1].Hash), vs[2].Hash},
		"another template's":       {ref, other},
		"no commit id":             {ref, "HEAD"},
		"a template that is gone":  {linked(t, "nope", vs[2].Hash), ""},
		"a commit of no template":  {ref, strings.Repeat("b", 40)},
		"a name that is no name":   {linked(t, "../config", vs[2].Hash), ""},
		"another template as slug": {linked(t, "xss", vs[2].Hash), ""},
	} {
		if d, err := s.TemplateDiff(c.ref, c.commit); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %+v %v", name, d, err)
		}
	}
}

// A version in between that a push deleted is stepped over, and is none to
// compare with. A template deleted for good has nothing to compare.
func TestTemplateDiffOverDeletion(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	ref := fromTpl(t, s, "hsts")
	dropTemplate(t, s, "hsts")
	newTemplate(t, s, "hsts", "HSTS")
	setTplSection(t, s, "hsts", "Impact", "Traffic can be read.")
	vs := tplVersions(t, s, "hsts")
	if len(vs) != 4 {
		t.Fatalf("%d versions: the deletion is none, and the test tests nothing", len(vs))
	}
	if got := partNames(tplDiff(t, s, ref, "")); !slices.Equal(got, []string{"Impact"}) {
		t.Fatalf("parts %q", got)
	}
	if _, err := s.TemplateDiff(ref, vs[2].Hash); !errors.Is(err, ErrNotFound) {
		t.Errorf("the deletion as the later version: %v", err)
	}
	if err := s.DeleteTemplate("hsts", alice); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TemplateDiff(ref, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted template: %v", err)
	}
}

// The page draws it at every view: the texts are read from git once.
func TestTemplateDiffStartsNoGit(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	ref := fromTpl(t, s, "hsts")
	if _, err := s.RenameNames("section", toBusiness, alice); err != nil {
		t.Fatal(err)
	}
	setTplSection(t, s, "hsts", "Description", "third")
	tplDiff(t, s, ref, "")
	before := gitrepo.Spawned()
	tplDiff(t, s, ref, "")
	if n := gitrepo.Spawned() - before; n != 0 {
		t.Errorf("%d git processes at the second call", n)
	}
}

// A section the structure renamed is no change of the template: the old text
// stands under the new name.
func TestTemplateDiffFollowsRename(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	setTplSection(t, s, "hsts", "Impact", "Data loss.")
	ref := fromTpl(t, s, "hsts")
	if _, err := s.RenameNames("section", toBusiness, alice); err != nil {
		t.Fatal(err)
	}
	if got := partNames(tplDiff(t, s, ref, "")); len(got) != 0 {
		t.Fatalf("after the rename alone: %q", got)
	}
	setTplSection(t, s, "hsts", "Description", "second")
	d := tplDiff(t, s, ref, "")
	if b := string(d.Base); !strings.Contains(b, "## Business impact\n") || strings.Contains(b, "## Impact\n") || tplText(t, d.Base, "Business impact") != "Data loss." {
		t.Fatalf("base:\n%s", b)
	}
	if got := partNames(d); !slices.Equal(got, []string{"Description"}) {
		t.Fatalf("parts %q", got)
	}
	// made after the rename: nothing to rename
	ref = fromTpl(t, s, "hsts")
	setTplSection(t, s, "hsts", "Description", "third")
	if got := partNames(tplDiff(t, s, ref, "")); !slices.Equal(got, []string{"Description"}) {
		t.Fatalf("a finding from after the rename: %q", got)
	}
}

// The renamed section is also changed later: it differs under its new name,
// against its old text.
func TestTemplateDiffRenameThenEdit(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	setTplSection(t, s, "hsts", "Impact", "Data loss.")
	ref := fromTpl(t, s, "hsts")
	if _, err := s.RenameNames("section", toBusiness, alice); err != nil {
		t.Fatal(err)
	}
	setTplSection(t, s, "hsts", "Business impact", "Data loss and fines.")
	d := tplDiff(t, s, ref, "")
	cs := history.Changes(d.Base, d.Next)
	if len(cs) != 1 || cs[0].Name != "Business impact" || cs[0].Before != "Data loss." || cs[0].After != "Data loss and fines." {
		t.Fatalf("changes %+v", cs)
	}
}

// A blank section is renamed like one with text: not taken for another blank
// one that stands before it, whatever text the finding's version had there.
func TestTemplateDiffRenamesBlankSection(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	setTplSection(t, s, "hsts", "Remediation", "Send the header.")
	ref := fromTpl(t, s, "hsts")
	setTplSection(t, s, "hsts", "Remediation", "")
	if _, err := s.RenameNames("section", map[string]string{"Remediation": "Fix"}, alice); err != nil {
		t.Fatal(err)
	}
	d := tplDiff(t, s, ref, "")
	cs := history.Changes(d.Base, d.Next)
	if len(cs) != 1 || cs[0].Name != "Fix" || cs[0].Before != "Send the header." || cs[0].After != "" {
		t.Fatalf("changes %+v", cs)
	}
}

func TestTemplateDiffRenamesRowAndSeverity(t *testing.T) {
	s, _ := withEngagement(t)
	if err := s.SaveTemplate("weak", alice, func(*finding.Finding) (*finding.Finding, error) {
		f := s.NewTemplate("Weak cipher")
		if err := f.SetMeta("severity", "low"); err != nil {
			return nil, err
		}
		return f, f.SetMeta("details", map[string]string{"Location": "/login", "Cause": ""})
	}); err != nil {
		t.Fatal(err)
	}
	ref := fromTpl(t, s, "weak")
	if _, err := s.RenameNames("details row", map[string]string{"Location": "Where"}, alice); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RenameNames("severity", map[string]string{"low": "minor"}, alice); err != nil {
		t.Fatal(err)
	}
	setTplSection(t, s, "weak", "Impact", "Traffic can be read.")
	d := tplDiff(t, s, ref, "")
	f, err := finding.Parse(d.Base)
	if err != nil {
		t.Fatal(err)
	}
	if f.Meta.Severity != "minor" || !maps.Equal(f.Meta.Details, map[string]string{"Where": "/login", "Cause": ""}) {
		t.Fatalf("base:\n%s", d.Base)
	}
	if got := partNames(d); !slices.Equal(got, []string{"Impact"}) {
		t.Fatalf("parts %q", got)
	}
}

// The rows of the base stand in the order the rename wrote them in, not in the
// one configured since: a new order alone is no change of the template.
func TestTemplateDiffRowOrderOfRename(t *testing.T) {
	s, _ := withEngagement(t)
	if err := s.SaveTemplate("weak", alice, func(*finding.Finding) (*finding.Finding, error) {
		f := s.NewTemplate("Weak cipher")
		return f, f.SetMeta("details", map[string]string{"Location": "/login", "Cause": "old"})
	}); err != nil {
		t.Fatal(err)
	}
	ref := fromTpl(t, s, "weak")
	rows := func(names ...string) {
		c := s.Config()
		c.DetailsRows = names
		s.SetConfig(c)
	}
	rows("Where", "Cause")
	if _, err := s.RenameNames("details row", map[string]string{"Location": "Where"}, alice); err != nil {
		t.Fatal(err)
	}
	rows("Cause", "Where")
	d := tplDiff(t, s, ref, "")
	if got := partNames(d); len(got) != 0 {
		t.Fatalf("parts %q, base:\n%s\nnext:\n%s", got, d.Base, d.Next)
	}
}

// A rename the finding's version has text for under both names is left out:
// more is shown, nothing is lost.
func TestTemplateDiffRenameRefused(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	setTplSection(t, s, "hsts", "Impact", "Data loss.")
	setTplSection(t, s, "hsts", "Business impact", "Fines.")
	ref := fromTpl(t, s, "hsts")
	setTplSection(t, s, "hsts", "Business impact", "")
	// a finding with both would stop the rename
	if err := s.UpdateSection(eng, ref.Dir, "Business impact", "", "", alice); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RenameNames("section", toBusiness, alice); err != nil {
		t.Fatal(err)
	}
	d := tplDiff(t, s, ref, "")
	if tplText(t, d.Base, "Impact") != "Data loss." || tplText(t, d.Base, "Business impact") != "Fines." {
		t.Fatalf("base:\n%s", d.Base)
	}
}

func TestRenamesBetween(t *testing.T) {
	type sec = finding.Section
	tpl := func(sev string, details map[string]string, secs ...sec) *finding.Finding {
		return &finding.Finding{Meta: finding.Meta{Severity: sev, Details: details}, Sections: secs}
	}
	type lists = map[string]map[string]string
	for name, c := range map[string]struct {
		before, after *finding.Finding
		want          lists
	}{
		"no change": {tpl("low", map[string]string{"A": "1"}, sec{Name: "X", Body: "x"}), tpl("low", map[string]string{"A": "1"}, sec{Name: "X", Body: "x"}), lists{}},
		"one section": {tpl("", nil, sec{Name: "X", Body: "x"}, sec{Name: "Y", Body: "y"}), tpl("", nil, sec{Name: "X", Body: "x"}, sec{Name: "Z", Body: "y"}),
			lists{"section": {"Y": "Z"}}},
		"two in one commit": {tpl("", nil, sec{Name: "X", Body: "x"}, sec{Name: "Y", Body: "y"}), tpl("", nil, sec{Name: "W", Body: "x"}, sec{Name: "Z", Body: "y"}),
			lists{"section": {"X": "W", "Y": "Z"}}},
		"onto a blank one": {tpl("", nil, sec{Name: "X", Body: "x"}, sec{Name: "Z", Body: "\n"}), tpl("", nil, sec{Name: "Z", Body: "x"}),
			lists{"section": {"X": "Z"}}},
		"two blank ones": {tpl("", nil, sec{Name: "A", Body: "\n"}, sec{Name: "X", Body: "\n"}, sec{Name: "Y", Body: "\n"}), tpl("", nil, sec{Name: "A", Body: "\n"}, sec{Name: "W", Body: "\n"}, sec{Name: "Z", Body: "\n"}),
			lists{"section": {"X": "W", "Y": "Z"}}},
		"onto one with text": {tpl("", nil, sec{Name: "X", Body: "x"}, sec{Name: "Z", Body: "x"}), tpl("", nil, sec{Name: "Z", Body: "x"}), lists{}},
		"another text":       {tpl("", nil, sec{Name: "X", Body: "x"}), tpl("", nil, sec{Name: "Z", Body: "z"}), lists{}},
		"details rows": {tpl("", map[string]string{"A": "", "B": "1", "C": "2"}), tpl("", map[string]string{"A": "", "D": "1", "E": "2"}),
			lists{"details row": {"B": "D", "C": "E"}}},
		"severity":         {tpl("low", nil), tpl("minor", nil), lists{"severity": {"low": "minor"}}},
		"a severity added": {tpl("", nil), tpl("minor", nil), lists{}},
	} {
		if got := renamesBetween(c.before, c.after); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
