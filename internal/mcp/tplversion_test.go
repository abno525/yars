package mcp

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// saveTpl puts body into a template's Impact, as a new version.
func saveTpl(t *testing.T, f *fx, slug, body string) {
	t.Helper()
	if err := f.s.Store.UpdateTemplateSection(slug, "Impact", body, "", dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
}

// tplCommits are the commits of a template's versions, newest first.
func tplCommits(t *testing.T, f *fx, slug string) (out []string) {
	t.Helper()
	hs, err := f.s.Store.TemplateHistories()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range hs[slug] {
		out = append(out, v.Hash)
	}
	return out
}

// commitIn commits everything in the folder dir by hand.
func commitIn(t *testing.T, dir, msg string) {
	t.Helper()
	for _, cmd := range [][]string{{"add", "-A"}, {"-c", "user.name=alice", "-c", "user.email=a@a", "-c", "commit.gpgsign=false", "commit", "-qm", msg}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, cmd...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
}

func TestReadFindingTemplate(t *testing.T) {
	f := newFx(t)
	addTemplate(t, f, "sqli", "SQL injection")
	c := object(t, "create", f.ok(alice, "create_finding", map[string]any{"engagement": "acme", "title": "SQLi", "template": "sqli"}))
	args := map[string]any{"engagement": "acme", "finding": c["id"]}
	read := func() map[string]any {
		t.Helper()
		text, isErr := f.wire(alice, "read_finding", args)
		if isErr {
			t.Fatal(text)
		}
		return object(t, "read_finding", text)
	}
	saveTpl(t, f, "sqli", "Attackers read every table.")
	vs := tplCommits(t, f, "sqli")
	tpl, _ := read()["template"].(map[string]any)
	if len(tpl) != 6 || tpl["updated"] != true || tpl["slug"] != "sqli" || tpl["version"] != 1.0 || tpl["commit"] != vs[1] || tpl["current_version"] != 2.0 || tpl["current_commit"] != vs[0] {
		t.Fatalf("template %v, versions %v", tpl, vs)
	}
	// without one: no key
	text, _ := f.wire(alice, "read_finding", f001())
	if m := object(t, "F-001", text); m["template"] != nil || strings.Contains(text, `"template"`) {
		t.Errorf("F-001: %s", text)
	}

	// any text can stand in a file from before the push checks
	ed := filepath.Join(f.dir, "engagements", "acme")
	p := filepath.Join(ed, "findings", c["dir"].(string), "finding.md")
	f.s.Store.ReceivePush("acme", alice, func() {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Error(err)
			return
		}
		nf, err := finding.Parse(b)
		if err != nil {
			t.Error(err)
			return
		}
		nf.SetMeta(store.TemplateKey, planted)
		os.WriteFile(p, nf.Bytes(), 0o644)
		commitIn(t, ed, "by hand")
	})
	m := read()
	un, _ := m["untrusted"].(map[string]any)
	if un["template"] != planted || m["template"] != nil {
		t.Errorf("a bad name: %v, untrusted %v", m["template"], un["template"])
	}
}

// updated says that a later version changed something the finding took and
// nobody dismissed it, dismissed which version was. A clone knows of no
// dismissal, and without a recorded version neither is known.
func TestReadFindingTemplateUpdated(t *testing.T) {
	f := newFx(t)
	addTemplate(t, f, "sqli", "SQL injection")
	c := object(t, "create", f.ok(alice, "create_finding", map[string]any{"engagement": "acme", "title": "SQLi", "template": "sqli"}))
	want := func(when string, on *fx, updated, dismissed any) {
		t.Helper()
		m := object(t, "read_finding", on.ok(alice, "read_finding", map[string]any{"engagement": "acme", "finding": c["id"]}))
		tpl, _ := m["template"].(map[string]any)
		if tpl["slug"] != "sqli" || tpl["updated"] != updated || tpl["dismissed"] != dismissed {
			t.Errorf("%s: %v, want updated %v, dismissed %v", when, tpl, updated, dismissed)
		}
	}
	want("the newest version", f, false, nil)
	saveTpl(t, f, "sqli", "Attackers read every table.")
	want("another text", f, true, nil)
	if err := f.s.Store.DismissTemplate("acme", c["dir"].(string), tplCommits(t, f, "sqli")[0], dora); err != nil {
		t.Fatal(err)
	}
	want("dismissed", f, false, 2.0)
	want("dismissed, on a clone", cloneOf(t, f), true, nil)
	saveTpl(t, f, "sqli", "Attackers change every table.")
	want("a third text", f, true, 2.0)

	ref, err := f.s.Store.Finding("acme", c["dir"].(string))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(f.dir, "engagements", "acme", "findings", ref.Dir, "finding.md")
	f.s.Store.ReceivePush("acme", alice, func() {
		if err := ref.F.SetMeta(store.TemplateCommitKey, nil); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(p, ref.F.Bytes(), 0o644); err != nil {
			t.Error(err)
		}
		commitIn(t, filepath.Join(f.dir, "engagements", "acme"), "by hand")
	})
	want("no version recorded", f, nil, nil)
}

// The simple workflow records and reads the version too, on the server and on
// a clone.
func TestSimpleTemplateVersion(t *testing.T) {
	f := newSimpleFx(t)
	addTemplate(t, f, "sqli", "SQL injection")
	c := simpleCloneOf(t, f)
	first := tplCommits(t, f, "sqli")[0]
	for name, on := range map[string]*fx{"server": f, "clone": c} {
		m := object(t, "create", on.ok(ben, "create_finding", map[string]any{"engagement": "acme", "title": "SQLi " + name, "template": "sqli"}))
		m = object(t, "read_finding", on.ok(anna, "read_finding", map[string]any{"engagement": "acme", "finding": m["id"]}))
		if tpl, _ := m["template"].(map[string]any); tpl["slug"] != "sqli" || tpl["version"] != 1.0 || tpl["commit"] != first {
			t.Errorf("%s: %v, want version 1 at %s", name, m["template"], first)
		}
	}
}

// The tools' own texts say what an assistant cannot see otherwise: where a
// template's odd name goes, and which text of a clone's template is taken.
func TestTemplateTexts(t *testing.T) {
	for _, flow := range []workflow.Flow{{}, {Simple: true}} {
		for _, td := range CatalogFor(flow) {
			switch td.Name {
			case "read_finding":
				if !strings.Contains(td.Desc, "assets, template (only a text that is no template name))") {
					t.Errorf("read_finding does not tell of untrusted.template (simple %v): %s", flow.Simple, td.Desc)
				}
			case "create_finding":
				if !strings.Contains(td.Desc, "On a local clone (yars mcp) the template is taken as last committed there") {
					t.Errorf("create_finding does not say which text it takes (simple %v): %s", flow.Simple, td.Desc)
				}
			}
		}
	}
}

func TestReadTemplateVersion(t *testing.T) {
	f := newFx(t)
	addTemplate(t, f, "sqli", "SQL injection")
	saveTpl(t, f, "sqli", "Attackers read every table.")
	addTemplate(t, f, "xss", "XSS")
	vs, other := tplCommits(t, f, "sqli"), tplCommits(t, f, "xss")[0]
	read := func(f *fx, commit string) map[string]any {
		t.Helper()
		a := map[string]any{"template": "sqli"}
		if commit != "" {
			a["commit"] = commit
		}
		return object(t, "read_template", f.ok(alice, "read_template", a))
	}
	if m := read(f, ""); m["version"] != 2.0 || m["commit"] != vs[0] || !strings.Contains(m["markdown"].(string), "every table.") {
		t.Errorf("the newest: %v", m)
	}
	if m := read(f, vs[1]); m["version"] != 1.0 || m["commit"] != vs[1] || !strings.Contains(m["markdown"].(string), "every row.") {
		t.Errorf("the first: %v", m)
	}
	for _, c := range []string{other, "HEAD", vs[1][:8], strings.Repeat("a", 40)} {
		text, isErr := f.call(alice, "read_template", map[string]any{"template": "sqli", "commit": c})
		if m := object(t, c, text); !isErr || m["code"] != "not_found" || m["message"] != "unknown version of sqli" {
			t.Errorf("commit %s: %s", c, text)
		}
	}
	// a file changed by hand in a clone is no version
	c := cloneOf(t, f)
	p := filepath.Join(f.dir, filepath.FromSlash(store.TemplatesDir), "sqli.md")
	b, err := os.ReadFile(p)
	if err == nil {
		err = os.WriteFile(p, []byte(strings.Replace(string(b), "every table.", "everything.", 1)), 0o644)
	}
	if err != nil {
		t.Fatal(err)
	}
	m := read(c, "")
	if _, has := m["version"]; has || m["commit"] != nil || !strings.Contains(m["markdown"].(string), "everything.") {
		t.Errorf("changed by hand: %v", m)
	}
}

// yars mcp on a clone records the clone's last commit of the template, also
// one made beside it.
func TestCreateFindingFromTemplateOnClone(t *testing.T) {
	f := newFx(t)
	addTemplate(t, f, "sqli", "SQL injection")
	c := cloneOf(t, f)
	create := func(want, body string) {
		t.Helper()
		m := object(t, "create", c.ok(alice, "create_finding", map[string]any{"engagement": "acme", "title": "SQLi", "template": "sqli"}))
		ref, err := c.s.Store.Finding("acme", m["dir"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if got := ref.F.Meta.Extra[store.TemplateCommitKey]; got != want {
			t.Errorf("commit %v, want %s", got, want)
		}
		if b, _ := ref.F.Section("Impact"); !strings.Contains(b, body) {
			t.Errorf("Impact %q, want %q", b, body)
		}
	}
	first := tplCommits(t, c, "sqli")[0]
	create(first, "every row.")
	p := filepath.Join(f.dir, filepath.FromSlash(store.TemplatesDir), "sqli.md")
	b, err := os.ReadFile(p)
	if err == nil {
		err = os.WriteFile(p, []byte(strings.Replace(string(b), "every row.", "everything.", 1)), 0o644)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range [][]string{{"add", ".yars/templates/sqli.md"}, {"-c", "user.name=alice", "-c", "user.email=a@a", "-c", "commit.gpgsign=false", "commit", "-qm", "by hand"}} {
		if out, err := exec.Command("git", append([]string{"-C", f.dir}, cmd...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	vs := tplCommits(t, c, "sqli")
	if len(vs) != 2 || vs[0] == first {
		t.Fatalf("versions %v", vs)
	}
	create(vs[0], "everything.")
}
