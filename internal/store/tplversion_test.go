package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
)

// tplFile is template slug's file in the work tree of the data dir.
func tplFile(dir, slug string) string {
	return filepath.Join(dir, filepath.FromSlash(templatePath(slug)))
}

// setTplSection changes a section of template slug.
func setTplSection(t *testing.T, s *Store, slug, section, body string) {
	t.Helper()
	if err := s.UpdateTemplateSection(slug, section, body, "", alice); err != nil {
		t.Fatal(err)
	}
}

// tplVersions are the versions of template slug, newest first.
func tplVersions(t *testing.T, s *Store, slug string) []TemplateVersion {
	t.Helper()
	hs, err := s.TemplateHistories()
	if err != nil {
		t.Fatal(err)
	}
	return hs[slug]
}

// fromTpl makes a finding from template slug and reads it back.
func fromTpl(t *testing.T, s *Store, slug string) FindingRef {
	t.Helper()
	ref, err := s.CreateFindingFrom(eng, "From "+slug, slug, alice)
	if err != nil {
		t.Fatal(err)
	}
	return load(t, s, ref.Dir)
}

func bodyOf(f *finding.Finding, section string) string {
	b, _ := f.Section(section)
	return strings.TrimSpace(b)
}

// A finding records the version of its template it took, by commit, and has
// that version's text.
func TestFindingRecordsTemplateVersion(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	setTplSection(t, s, "hsts", "Description", "second")
	ref := fromTpl(t, s, "hsts")
	want := tplVersions(t, s, "hsts")[0].Hash
	if got := ref.F.Meta.Extra[TemplateCommitKey]; got != want || len(want) != 40 || !gitrepo.IsCommitID(want) {
		t.Fatalf("template_commit %v, want %s", got, want)
	}
	if ref.F.Meta.Extra[TemplateKey] != "hsts" || bodyOf(ref.F, "Description") != "second" {
		t.Fatalf("finding:\n%s", ref.F.Bytes())
	}
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(findingPath(eng, ref.Dir))))
	if err != nil || !strings.Contains(string(b), "\ntemplate_commit: "+want+"\n") {
		t.Fatalf("finding.md: %v\n%s", err, b)
	}
}

// The text and the commit match: what lies in the work tree and is in no
// commit is not taken.
func TestFindingTakesCommittedTemplate(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	b, err := os.ReadFile(tplFile(dir, "hsts"))
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(string(b), "The server does not send HSTS.", "typed, not committed", 1)
	if err := os.WriteFile(tplFile(dir, "hsts"), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	ref := fromTpl(t, s, "hsts")
	if got := bodyOf(ref.F, "Description"); got != "The server does not send HSTS." {
		t.Fatalf("description %q", got)
	}
	if ref.F.Meta.Extra[TemplateCommitKey] != tplVersions(t, s, "hsts")[0].Hash {
		t.Fatalf("meta %+v", ref.F.Meta.Extra)
	}
}

// A template that is in no commit yet is taken as it lies there, without a
// version.
func TestFindingFromUncommittedTemplate(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	if err := os.WriteFile(tplFile(dir, "new"), []byte("---\ntitle: New\n---\n\n## Description\n\nFresh.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ref := fromTpl(t, s, "new")
	if _, ok := ref.F.Meta.Extra[TemplateCommitKey]; ok || ref.F.Meta.Extra[TemplateKey] != "new" || bodyOf(ref.F, "Description") != "Fresh." {
		t.Fatalf("finding:\n%s", ref.F.Bytes())
	}
}

// The text a pushed merge of two changed copies leaves is in no version of
// the list: a finding takes it and records none, until the next save.
func TestFindingFromMergedTemplate(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	branch := git(t, dir, "symbolic-ref", "--short", "HEAD")
	edit := func(section, body string) {
		t.Helper()
		b, err := os.ReadFile(tplFile(dir, "hsts"))
		if err != nil {
			t.Fatal(err)
		}
		f, err := finding.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		f.SetSection(section, body)
		if err := os.WriteFile(tplFile(dir, "hsts"), f.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		git(t, dir, "commit", "-q", "-m", "change "+section, "--", templatePath("hsts"))
	}
	git(t, dir, "switch", "-q", "-c", "side")
	edit("Remediation", "from the side")
	git(t, dir, "switch", "-q", branch)
	edit("Description", "from main")
	git(t, dir, "merge", "-q", "--no-edit", "side")
	s.Invalidate("")

	ref := fromTpl(t, s, "hsts")
	if bodyOf(ref.F, "Description") != "from main" || bodyOf(ref.F, "Remediation") != "from the side" {
		t.Fatalf("not the merged text:\n%s", ref.F.Bytes())
	}
	if c, ok := ref.F.Meta.Extra[TemplateCommitKey]; ok {
		t.Fatalf("recorded %v for a text that is in no version", c)
	}
	setTplSection(t, s, "hsts", "Description", "after the merge")
	ref = fromTpl(t, s, "hsts")
	if ref.F.Meta.Extra[TemplateCommitKey] != tplVersions(t, s, "hsts")[0].Hash || bodyOf(ref.F, "Remediation") != "from the side" {
		t.Fatalf("after the next save:\n%s", ref.F.Bytes())
	}
}

// A template changed by a push the store was not told of yet: the list is
// read again and matches the text.
func TestFindingFromTemplateMovedHead(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	tplVersions(t, s, "hsts") // cached
	if err := os.WriteFile(tplFile(dir, "hsts"), []byte("---\ntitle: HSTS\n---\n\n## Description\n\nPushed.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "commit", "-q", "-m", "pushed", "--", templatePath("hsts"))
	head := git(t, dir, "rev-parse", "HEAD")
	ref := fromTpl(t, s, "hsts")
	if ref.F.Meta.Extra[TemplateCommitKey] != head || bodyOf(ref.F, "Description") != "Pushed." {
		t.Fatalf("want %s:\n%s", head, ref.F.Bytes())
	}
}

// A clone view's commits are the view's own: the server knows none of them,
// so a finding made in a clone of one records no version.
func TestFindingOnViewCloneRecordsNoVersion(t *testing.T) {
	s, _ := viewFx(t)
	newTemplate(t, s, "hsts", "HSTS")
	c := cloneStore(t, fetchView(t, s, uAlice).Dir)
	raw, commit, err := c.TemplateSource("hsts")
	if err != nil || commit != "" || !strings.Contains(string(raw), "The server does not send HSTS.") {
		t.Fatalf("commit %q, %v\n%s", commit, err, raw)
	}
}

// cloneStore is a store over a fresh clone of the repository at dir, as yars
// mcp has one: no database.
func cloneStore(t *testing.T, dir string) *Store {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "clone")
	git(t, t.TempDir(), "clone", "-q", dir, dst)
	r, err := gitrepo.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	return New(r, config.Default(), nil)
}

// TemplateAt reads a version as its commit left it, and nothing that is not
// a full commit id reaches git.
func TestTemplateAt(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	setTplSection(t, s, "hsts", "Description", "second")
	vs := tplVersions(t, s, "hsts")
	for i, want := range []string{"second", "The server does not send HSTS."} {
		tp, err := s.TemplateAt("hsts", vs[i].Hash)
		if err != nil || tp.Slug != "hsts" || tp.F.Meta.Title != "HSTS" || bodyOf(tp.F, "Description") != want {
			t.Fatalf("v%d: %+v %v", vs[i].N, tp, err)
		}
		tp.F.SetSection("Description", "changed by a caller")
	}
	for _, c := range []struct{ slug, commit string }{
		{"hsts", ""}, {"hsts", "HEAD"}, {"hsts", "--all"}, {"hsts", vs[0].Hash[:39]},
		{"hsts", strings.Repeat("a", 40)}, {"../config", vs[0].Hash}, {"nope", vs[0].Hash},
	} {
		if _, err := s.TemplateAt(c.slug, c.commit); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q at %q: %v", c.slug, c.commit, err)
		}
	}
	before := gitrepo.Spawned()
	tp, err := s.TemplateAt("hsts", vs[1].Hash)
	if err != nil || bodyOf(tp.F, "Description") != "The server does not send HSTS." {
		t.Fatalf("second read: %v %v", tp, err)
	}
	if n := gitrepo.Spawned() - before; n != 0 {
		t.Fatalf("%d git processes for a second read", n)
	}
}

// linked is a finding whose front matter names template and commit (nil:
// without the key).
func linked(t *testing.T, tpl, commit any) FindingRef {
	t.Helper()
	f := finding.New("F-001", "x", "alice", nil)
	for k, v := range map[string]any{TemplateKey: tpl, TemplateCommitKey: commit} {
		if err := f.SetMeta(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return FindingRef{EngID: eng, F: f}
}

// The template of a finding: the version it took and the newest one, and
// what is left when one of them is not known.
func TestTemplateLink(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	setTplSection(t, s, "hsts", "Description", "second")
	newTemplate(t, s, "xss", "XSS")
	first := tplVersions(t, s, "xss")[0].Hash
	if err := s.DeleteTemplate("xss", alice); err != nil {
		t.Fatal(err)
	}
	newTemplate(t, s, "xss", "XSS again")
	newTemplate(t, s, "gone", "Gone")
	gone := tplVersions(t, s, "gone")[0].Hash
	if err := s.DeleteTemplate("gone", alice); err != nil {
		t.Fatal(err)
	}
	newTemplate(t, s, "dropped", "Dropped")
	dropped := tplVersions(t, s, "dropped")[0].Hash
	// as a push deletes one: the list counts that commit as a version
	if err := s.EditSettings("drop it", alice, func(func(string) ([]byte, error)) ([]SettingsFile, error) {
		return []SettingsFile{{Path: templatePath("dropped")}}, nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	vs, again := tplVersions(t, s, "hsts"), tplVersions(t, s, "xss")[0].Hash
	now, old := vs[0].Hash, vs[1].Hash
	if len(tplVersions(t, s, "dropped")) != 2 {
		t.Fatal("the pushed deletion is no version: the case below tests nothing")
	}
	unknown := strings.Repeat("a", 40)
	noVersion := TemplateLink{Slug: "hsts", Title: "HSTS", NowCommit: now, NowN: 2}
	for name, c := range map[string]struct {
		tpl, commit any
		want        TemplateLink
		newer       bool
		key         string
	}{
		"no template":            {nil, nil, TemplateLink{}, false, ""},
		"a commit alone":         {nil, now, TemplateLink{}, false, ""},
		"a number as template":   {7, now, TemplateLink{}, false, ""},
		"a list as template":     {[]string{"hsts"}, now, TemplateLink{}, false, ""},
		"no template name":       {"../config", now, TemplateLink{}, false, ""},
		"an older version":       {"hsts", old, TemplateLink{Slug: "hsts", Title: "HSTS", Commit: old, N: 1, NowCommit: now, NowN: 2, Updated: true}, true, now[:8]},
		"the newest version":     {"hsts", now, TemplateLink{Slug: "hsts", Title: "HSTS", Commit: now, N: 2, NowCommit: now, NowN: 2}, false, now[:8]},
		"made before":            {"hsts", nil, noVersion, false, now[:8]},
		"HEAD as commit":         {"hsts", "HEAD", noVersion, false, now[:8]},
		"a list as commit":       {"hsts", []string{now}, noVersion, false, now[:8]},
		"a map as commit":        {"hsts", map[string]string{"a": now}, noVersion, false, now[:8]},
		"an unknown commit":      {"hsts", unknown, TemplateLink{Slug: "hsts", Title: "HSTS", Commit: unknown, NowCommit: now, NowN: 2}, false, now[:8]},
		"deleted and made again": {"xss", first, TemplateLink{Slug: "xss", Title: "XSS again", Commit: first, NowCommit: again, NowN: 1}, false, again[:8]},
		"deleted":                {"gone", gone, TemplateLink{Slug: "gone", Commit: gone}, false, "-"},
		"deleted by a push":      {"dropped", dropped, TemplateLink{Slug: "dropped", Commit: dropped}, false, "-"},
	} {
		got, err := s.TemplateLink(linked(t, c.tpl, c.commit))
		if err != nil || got != c.want {
			t.Errorf("%s: %+v %v, want %+v", name, got, err, c.want)
		}
		if got.Newer() != c.newer || got.Key() != c.key {
			t.Errorf("%s: newer %v, key %q", name, got.Newer(), got.Key())
		}
	}
}

// A clone's repository moves outside the program: the next answer knows the
// new version.
func TestTemplateLinkOnClone(t *testing.T) {
	s, dir := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	c := cloneStore(t, dir)
	ref := linked(t, "hsts", tplVersions(t, s, "hsts")[0].Hash)
	if l, err := c.TemplateLink(ref); err != nil || l.N != 1 || l.NowN != 1 {
		t.Fatalf("%+v %v", l, err)
	}
	cdir := c.repo.Dir
	if err := os.WriteFile(tplFile(cdir, "hsts"), []byte("---\ntitle: HSTS\n---\n\n## Description\n\nPulled.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, cdir, "commit", "-q", "-am", "by hand")
	if l, err := c.TemplateLink(ref); err != nil || l.N != 1 || l.NowN != 2 || l.NowCommit != git(t, cdir, "rev-parse", "HEAD") {
		t.Fatalf("after a commit by hand: %+v %v", l, err)
	}
}

// The finding's page asks at every view: no git process while nothing
// changed, and never one for a finding without a template.
func TestTemplateLinkStartsNoGit(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	ref := linked(t, "hsts", tplVersions(t, s, "hsts")[0].Hash)
	setTplSection(t, s, "hsts", "Description", "second")
	link := func(ref FindingRef) int64 {
		t.Helper()
		before := gitrepo.Spawned()
		if _, err := s.TemplateLink(ref); err != nil {
			t.Fatal(err)
		}
		return gitrepo.Spawned() - before
	}
	if n := link(linked(t, nil, nil)); n != 0 {
		t.Errorf("%d git processes without a template", n)
	}
	link(ref)
	if n := link(ref); n != 0 {
		t.Errorf("%d git processes at the second call", n)
	}
}

// A retest's copy keeps the template and the version of its original.
func TestRetestKeepsTemplateVersion(t *testing.T) {
	s, _ := withEngagement(t)
	newTemplate(t, s, "hsts", "HSTS")
	ref := fromTpl(t, s, "hsts")
	whileComplete(t, s, eng, ref.F.Meta.ID, func() {
		if err := s.CreateRetest(Engagement{ID: "rt", Name: "RT"}, eng, []string{ref.Dir}, "", uDora); err != nil {
			t.Fatal(err)
		}
	})
	got, err := s.Finding("rt", ref.F.Meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{TemplateKey, TemplateCommitKey} {
		if v := got.F.Meta.Extra[k]; v == nil || v != ref.F.Meta.Extra[k] {
			t.Errorf("%s: %v, want %v", k, v, ref.F.Meta.Extra[k])
		}
	}
}

// YAML would read a commit id of digits only as a number: it is written as
// text.
func TestDigitsOnlyCommitIsText(t *testing.T) {
	f := finding.New("F-001", "x", "alice", nil)
	id := strings.Repeat("1", 40)
	if err := f.SetMeta(TemplateCommitKey, id); err != nil {
		t.Fatal(err)
	}
	g, err := finding.Parse(f.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := g.Meta.Extra[TemplateCommitKey].(string); !ok || got != id {
		t.Fatalf("%#v", g.Meta.Extra[TemplateCommitKey])
	}
}
