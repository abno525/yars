package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// The scope lists (report/scope.yaml) are the team's to push, as the report's
// text, and are held to the website's checks. What must not get into history is
// refused also when a later commit of the push takes it away.
func TestPolicyScope(t *testing.T) {
	f := newFx(t)
	const file = "report/scope.yaml"
	const good = "targets:\n  - target: https://app.example\n    note: production\nout_of_scope:\n  - target: mail.example\n"
	if ps := f.push("alice", put(file, good)); len(ps) != 0 {
		t.Fatalf("both lists: %q", ps)
	}
	f.reclone()
	f.c.Token = &db.TokenInfo{Scopes: []string{"create"}}
	if ps := f.push("alice", put(file, good)); !has(ps, "this token cannot edit findings") {
		t.Fatalf("a token without edit: %q", ps)
	}
	f.c.Token = nil

	long := strings.Repeat("x", 501)
	for body, want := range map[string][]string{
		"targets:\n  - note: production\n":                  {"targets row 1: a target is required"},
		"targets:\n  - target: a\n    note: " + long + "\n": {"targets row 1: one line, at most 500 characters"},
		"targets: a\n": {"cannot parse: "},
		"targets:\n  - note: a\nout_of_scope:\n  - target: b\n  - note: c\n": {"targets row 1: a target is required", "out_of_scope row 2: a target is required"},
	} {
		f.reclone()
		ps := f.push("alice", put(file, body))
		if len(ps) != len(want) {
			t.Errorf("%.40q: %q", body, ps)
		}
		for _, w := range want {
			if !hasLine(ps, "commit ", file+": "+w) {
				t.Errorf("%.40q: %q, want %q", body, ps, w)
			}
		}
		if ps := f.push("alice", put(file, good)); len(ps) != 0 {
			t.Errorf("%.40q, repaired: %q", body, ps)
		}
	}
	for what, tc := range map[string]struct{ body, want string }{
		"in a row":             {good + "    password: marker7q\n", `unknown key "password" (line 6)`},
		"at the top":           {good + "password: marker7q\n", `unknown key "password" (line 6)`},
		"in a second document": {good + "---\npassword: marker7q\n", "only one document is allowed"},
		"in a broken file":     {"targets: [\npassword: marker7q\n", "not valid YAML: "},
		"in broken JSON":       {"targets: [{\"target\":\"a\",\"password\":\"marker7q\"}\n", "not valid YAML: "},
		"a large file":         {good + "# " + strings.Repeat("x", 5<<20) + "\n", "the file is too large"},
	} {
		f.reclone()
		if ps := f.push("alice", put(file, tc.body)); !hasLine(ps, "commit ", file+": "+tc.want) || has(ps, "marker7q") {
			t.Errorf("%s: %q", what, ps)
		}
		if ps := f.push("alice", put(file, good)); !hasLine(ps, "commit ", file+": "+tc.want) {
			t.Errorf("%s, taken out by the next commit: %q", what, ps)
		}
	}
	for _, name := range []string{"report/Scope.yaml", "report/scope.yml", "report/scope.yaml/x", "scope.yaml"} {
		f.reclone()
		if ps := f.push("alice", put(name, good)); !has(ps, name+": not allowed here") {
			t.Errorf("%s: %q", name, ps)
		}
	}

	write(f.repo().Dir, file, good)
	git(t, f.repo().Dir, "add", file)
	git(t, f.repo().Dir, "commit", "-qm", "on the server")
	f.reclone()
	remove := func(d string) {
		if err := os.Remove(filepath.Join(d, file)); err != nil {
			t.Fatal(err)
		}
	}
	if ps := f.push("alice", remove); len(ps) != 0 {
		t.Errorf("taken away: %q", ps)
	}
	if err := f.st.Archive("acme", user("dora")); err != nil {
		t.Fatal(err)
	}
	f.reclone()
	if ps := f.push("alice", remove); !has(ps, "archived") {
		t.Errorf("archived: %q", ps)
	}
}
