package policy

import (
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

const (
	tplCommit  = "0123456789abcdef0123456789abcdef01234567"
	tplFixed   = fdir + "/finding.md: template and template_commit are set when the finding is made; keep them or remove them"
	tplNeeds   = "/finding.md: template_commit needs template"
	tplName    = "/finding.md: template must be a template name"
	tplFullID  = "/finding.md: template_commit must be a full commit id"
	newTplMeta = "id: F-002\ntitle: New\nauthor: alice\n"
)

// serverKeys gives the server's F-001 the two keys (nil: without it), past
// the checks, and clones it.
func (f *fx) serverKeys(tpl, commit any) {
	f.t.Helper()
	editMeta(f.repo().Dir, keys(tpl, commit))
	git(f.t, f.repo().Dir, "commit", "-qam", "keys", "--allow-empty")
	f.reclone()
}

func keys(tpl, commit any) func(*finding.Finding) {
	return func(fd *finding.Finding) {
		fd.SetMeta(store.TemplateKey, tpl)
		fd.SetMeta(store.TemplateCommitKey, commit)
	}
}

// Where a finding came from is written when it is made: a push may take the
// keys out and may not write others, a director's neither.
func TestPolicyTemplateKeysFixed(t *testing.T) {
	f := newFx(t)
	f.serverKeys("hsts", tplCommit)
	other := strings.Repeat("a", 40)
	for _, c := range []struct {
		name, want string
		edit       func(*finding.Finding)
	}{
		{"another template", tplFixed, keys("xss", tplCommit)},
		{"another commit", tplFixed, keys("hsts", other)},
		{"a number as template", tplFixed, keys(7, tplCommit)},
		{"both others", tplFixed, keys("xss", other)},
		{"another commit alone", tplFixed, keys(nil, other)},
		{"the template removed", tplNeeds, keys(nil, tplCommit)},
		{"both removed", "", keys(nil, nil)},
		{"the commit removed", "", keys("hsts", nil)},
		{"another part", "", func(fd *finding.Finding) { fd.SetSection("Impact", "All of it.") }},
	} {
		for _, u := range []string{"alice", "dora"} {
			f.reclone()
			ps := f.push(u, func(d string) { editMeta(d, c.edit) })
			if c.want == "" && len(ps) != 0 || c.want != "" && (len(ps) != 1 || !strings.HasSuffix(ps[0], c.want)) {
				t.Errorf("%s by %s: %q, want %q", c.name, u, ps, c.want)
			}
		}
	}
}

// In the simple workflow every account is a director, and the keys are fixed
// for all of them; what a new finding brings is checked too.
func TestSimpleTemplateKeys(t *testing.T) {
	f := newSimpleFx(t)
	f.serverKeys("hsts", tplCommit)
	for _, u := range []string{"anna", "ben"} {
		for _, c := range []struct {
			name, want string
			edit       func(string)
		}{
			{"another template", tplFixed, func(d string) { editMeta(d, keys("xss", tplCommit)) }},
			{"both removed", "", func(d string) { editMeta(d, keys(nil, nil)) }},
			{"a new finding with a bad name", tplName, newFinding("F-002-new", "id: F-002\ntitle: New\nauthor: "+u+"\ntemplate: a b\n")},
		} {
			f.reclone()
			ps := f.push(u, c.edit)
			if c.want == "" && len(ps) != 0 || c.want != "" && (len(ps) != 1 || !strings.HasSuffix(ps[0], c.want)) {
				t.Errorf("%s by %s: %q, want %q", c.name, u, ps, c.want)
			}
		}
	}
}

// The push is judged by its result: a later commit puts the values back.
func TestPolicyTemplateKeysRepaired(t *testing.T) {
	f := newFx(t)
	f.serverKeys("hsts", tplCommit)
	if ps := f.push("alice", func(d string) { editMeta(d, keys("xss", tplCommit)) }); !has(ps, tplFixed) {
		t.Fatalf("another template: %v", ps)
	}
	if ps := f.push("alice", func(d string) { editMeta(d, keys("hsts", tplCommit)) }); len(ps) != 0 {
		t.Fatalf("put back in the next commit: %v", ps)
	}
}

func TestPolicyTemplateKeysAdded(t *testing.T) {
	f := newFx(t)
	for name, edit := range map[string]func(*finding.Finding){
		"both":       keys("hsts", tplCommit),
		"a template": keys("hsts", nil),
		"a commit":   keys(nil, tplCommit),
	} {
		f.reclone()
		if ps := f.push("alice", func(d string) { editMeta(d, edit) }); len(ps) != 1 || !strings.HasSuffix(ps[0], tplFixed) {
			t.Errorf("%s added: %q", name, ps)
		}
	}
}

// A new finding brings its keys, from a copy or a clone: they have the form
// the server writes.
func TestPolicyTemplateKeysNewFinding(t *testing.T) {
	f := newFx(t)
	for _, c := range []struct {
		name, meta string
		want       []string
	}{
		{"both", "template: hsts\ntemplate_commit: " + tplCommit + "\n", nil},
		{"a template", "template: hsts\n", nil},
		{"64 digits", "template: hsts\ntemplate_commit: " + strings.Repeat("ab", 32) + "\n", nil},
		{"a space in the name", "template: a b\n", []string{tplName}},
		{"a line break in the name", "template: \"hsts\\nx\"\n", []string{tplName}},
		{"a list as name", "template: [hsts]\n", []string{tplName}},
		{"HEAD", "template: hsts\ntemplate_commit: HEAD\n", []string{tplFullID}},
		{"39 digits", "template: hsts\ntemplate_commit: " + tplCommit[:39] + "\n", []string{tplFullID}},
		{"digits YAML reads as a number", "template: hsts\ntemplate_commit: " + strings.Repeat("1", 40) + "\n", []string{tplFullID}},
		{"a commit alone", "template_commit: " + tplCommit + "\n", []string{tplNeeds}},
	} {
		f.reclone()
		ps := f.push("alice", newFinding("F-002-new", newTplMeta+c.meta))
		ok := len(ps) == len(c.want)
		for i := range min(len(ps), len(c.want)) {
			ok = ok && strings.HasSuffix(ps[i], c.want[i])
		}
		if !ok {
			t.Errorf("%s: %q, want %q", c.name, ps, c.want)
		}
	}
}

// A value the server has already, of any kind, is not judged while the push
// leaves it alone.
func TestPolicyOldTemplateValueStays(t *testing.T) {
	f := newFx(t)
	for _, v := range []any{"a b", []string{"x"}, map[string]string{"a": "b"}} {
		f.serverKeys(v, v)
		if ps := f.push("alice", func(d string) {
			editMeta(d, func(fd *finding.Finding) { fd.SetSection("Impact", "All of it.") })
		}); len(ps) != 0 {
			t.Errorf("%v: %v", v, ps)
		}
	}
}
