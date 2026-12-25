package policy

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// A git token's scopes: a new finding (and its files) needs "create";
// changing or deleting anything that exists needs "edit".
func TestPolicyTokenScopes(t *testing.T) {
	f := newFx(t)
	add := newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: alice\n")
	modify := func(d string) {
		write(d, fdir+"/finding.md", "---\nid: F-001\ntitle: SQLi 2\nauthor: alice\n---\n\n## Description\n\ny\n")
	}
	attach := func(d string) { write(d, fdir+"/attachments/a.txt", "x") }

	f.c.Token = &db.TokenInfo{Scopes: []string{"create"}}
	if ps := f.push("alice", modify); !has(ps, "edit") {
		t.Fatalf("create-only token modified a finding: %v", ps)
	}
	f.reclone()
	if ps := f.push("alice", attach); !has(ps, "edit") {
		t.Fatalf("create-only token added to an existing finding: %v", ps)
	}
	f.reclone()
	if ps := f.push("alice", func(d string) {
		add(d)
		write(d, "findings/F-002-xss/attachments/a.txt", "x")
	}); len(ps) != 0 {
		t.Fatalf("create-only token can't add a finding: %v", ps)
	}

	f.c.Token = &db.TokenInfo{Scopes: []string{"edit"}}
	f.reclone()
	if ps := f.push("alice", newFinding("F-003-x", "id: F-003\ntitle: X\nauthor: alice\n")); !has(ps, "create") {
		t.Fatalf("edit-only token added a finding: %v", ps)
	}
	f.reclone()
	if ps := f.push("alice", modify); len(ps) != 0 {
		t.Fatalf("edit-only token can't edit: %v", ps)
	}

	f.c.Token = &db.TokenInfo{Scopes: []string{db.ScopeAll}}
	f.reclone()
	if ps := f.push("alice", newFinding("F-003-x", "id: F-003\ntitle: X\nauthor: alice\n")); len(ps) != 0 {
		t.Fatalf("full token: %v", ps)
	}
}

// The action a commit takes is asked of the server's copy: a create-only
// token may go on with the finding it makes in the same push, and may not
// change one the server has, put back in the next commit or not.
func TestPolicyTokenEveryCommit(t *testing.T) {
	f := newFx(t)
	f.c.Token = &db.TokenInfo{Scopes: []string{"create"}}
	const meta = "id: F-002\ntitle: XSS\nauthor: alice\n"
	f.step("alice", newFinding("F-002-xss", meta+"cvss: garbage\n"))
	f.step("alice", newFinding("F-002-xss", meta))
	if ps := f.check("alice", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 0 {
		t.Errorf("its own new finding: %q", ps)
	}
	f.reclone()
	c1 := f.step("alice", func(d string) { editMeta(d, set("title", "SQLi 2")) })
	f.putBack("alice")
	if ps := f.check("alice", git(t, f.clone, "rev-parse", "HEAD")); !hasLine(ps, "commit "+c1+" "+fdir+"/finding.md: ", "this token cannot edit findings") {
		t.Errorf("the server's finding: %q", ps)
	}
}

// A create-only token may give the finding it makes another number, and drop a
// file of it: the server has neither. What the server has stays.
func TestPolicyTokenTakesBackItsOwn(t *testing.T) {
	f := newFx(t)
	if _, err := f.st.AddAttachment("acme", "F-001-sqli", "shot.txt", []byte("x"), user("alice")); err != nil {
		t.Fatal(err)
	}
	// a folder the server has without its finding.md
	write(f.repo().Dir, "findings/F-008-old/attachments/a.txt", "x")
	git(t, f.repo().Dir, "add", "-A")
	git(t, f.repo().Dir, "commit", "-qm", "left over")
	f.c.Token = &db.TokenInfo{Scopes: []string{"create"}}
	f.reclone()
	f.step("alice", func(d string) {
		newFinding("F-001-xss", "id: F-001\ntitle: XSS\nauthor: alice\n")(d)
		write(d, "findings/F-001-xss/attachments/a.txt", "x")
	})
	f.step("alice", func(d string) {
		os.RemoveAll(filepath.Join(d, "findings/F-001-xss"))
		newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: alice\n")(d)
	})
	if ps := f.check("alice", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 0 {
		t.Errorf("its own new finding: %q", ps)
	}
	for _, file := range []string{fdir + "/attachments/shot.txt", "findings/F-008-old/attachments/a.txt"} {
		f.reclone()
		c1 := f.step("alice", func(d string) { os.Remove(filepath.Join(d, file)) })
		f.putBack("alice")
		if ps := f.check("alice", git(t, f.clone, "rev-parse", "HEAD")); !hasLine(ps, "commit "+c1+" "+file+": ", "this token cannot edit findings") {
			t.Errorf("%s: %q", file, ps)
		}
	}
}

// A create-only token's new finding takes no file along that the server has
// already: a folder can be there without its finding.md.
func TestPolicyTokenServersFile(t *testing.T) {
	f := newFx(t)
	const file = "findings/F-008-old/attachments/a.txt"
	write(f.repo().Dir, file, "the server's")
	git(t, f.repo().Dir, "add", "-A")
	git(t, f.repo().Dir, "commit", "-qm", "left over")
	f.reclone()
	f.c.Token = &db.TokenInfo{Scopes: []string{"create"}}
	c1 := f.step("alice", func(d string) {
		newFinding("F-008-old", "id: F-008\ntitle: Old\nauthor: alice\n")(d)
		write(d, file, "replaced")
	})
	if ps := f.check("alice", git(t, f.clone, "rev-parse", "HEAD")); !slices.Equal(ps, []string{"commit " + c1 + " " + file + ": this token cannot edit findings"}) {
		t.Errorf("%q", ps)
	}
}

// An edit-only token's commit on a finding that the server has deleted since
// is an edit: the pull takes the deletion, and the rest goes in. Keeping the
// finding would make it again.
func TestPolicyTokenEditsADeletedFinding(t *testing.T) {
	f := newFx(t)
	ref, err := f.st.CreateFinding("acme", "XSS", user("alice").GitAuthor())
	if err != nil {
		t.Fatal(err)
	}
	f.reclone()
	f.c.Token = &db.TokenInfo{Scopes: []string{"edit"}}
	gone := "findings/" + ref.Dir
	f.step("alice", func(d string) {
		write(d, gone+"/finding.md", "---\nid: "+ref.F.Meta.ID+"\ntitle: XSS 2\nauthor: alice\n---\n\n## Description\n\ny\n")
		write(d, gone+"/attachments/a.txt", "x")
	})
	f.step("alice", func(d string) { editMeta(d, set("title", "SQLi 2")) })
	git(t, f.repo().Dir, "rm", "-rq", gone)
	git(t, f.repo().Dir, "commit", "-qm", "delete")
	git(t, f.clone, "fetch", "-q", "origin")
	git(t, f.clone, "-c", "user.name=alice", "-c", "user.email=alice@yars.local", "merge", "-q", "-s", "ours", "--no-edit", "origin/main")
	if ps := f.check("alice", git(t, f.clone, "rev-parse", "HEAD")); !has(ps, gone+"/finding.md: this token cannot create findings") {
		t.Errorf("the finding kept: %q", ps)
	}
	git(t, f.clone, "rm", "-rq", gone)
	git(t, f.clone, "-c", "user.name=alice", "-c", "user.email=alice@yars.local", "commit", "-q", "--amend", "--no-edit")
	if ps := f.check("alice", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 0 {
		t.Errorf("the deletion taken: %q", ps)
	}
}

// The main repository holds the server's settings: a push there takes a token
// with every action, as one from the command line (all) or one with all of
// them ticked. The simple workflow offers fewer to tick.
func TestPolicyTokenSettings(t *testing.T) {
	without := func(drop ...string) []string {
		return slices.DeleteFunc(slices.Clone(db.TokenActions), func(a string) bool { return slices.Contains(drop, a) })
	}
	for _, c := range []struct {
		name   string
		scopes []string
		simple bool
		ok     bool
	}{
		{"all", []string{db.ScopeAll}, false, true},
		{"every action", db.TokenActions, false, true},
		{"edit only", []string{"edit"}, false, false},
		{"edit and create", []string{"edit", "create"}, false, false},
		{"all but export", without("export"), false, false},
		{"no review actions", without(db.ReviewActions...), false, false},
		{"read only", []string{db.ScopeRead}, false, false},
		{"simple: every action it has", without(db.ReviewActions...), true, true},
		{"simple: one less", without(append([]string{"export"}, db.ReviewActions...)...), true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t).on("")
			if c.simple {
				f.c.Cfg.Workflow = "simple"
			}
			f.c.Token = &db.TokenInfo{Scopes: c.scopes}
			for _, p := range []string{".yars/exporters/word.yaml", "README.md"} {
				f.reclone()
				ps := f.push("dora", func(d string) { write(d, p, "type: pandoc\nformat: docx\n") })
				if c.ok && len(ps) != 0 {
					t.Errorf("%s refused: %q", p, ps)
				}
				if !c.ok && !has(ps, p+": this token cannot change the settings; use one with every action") {
					t.Errorf("%s: %q", p, ps)
				}
			}
		})
	}
}

// TokenFromEnv reads the scopes the server hands the hook.
func TestParseTokenScopes(t *testing.T) {
	if tk := TokenFromEnv("", false); tk != nil {
		t.Fatal("password login got a token")
	}
	tk := TokenFromEnv("create,comment", true)
	if tk == nil || !tk.Allows("create") || tk.Allows("edit") {
		t.Fatalf("%+v", tk)
	}
	if tk := TokenFromEnv("", true); tk == nil || tk.Allows("edit") || tk.Allows("create") {
		t.Fatalf("empty scopes allow writes: %+v", tk)
	}
}
