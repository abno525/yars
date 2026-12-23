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
