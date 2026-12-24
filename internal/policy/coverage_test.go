package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// The coverage (report/coverage.yaml) is the team's to push and held to the
// website's checks, as the scope lists are.
func TestPolicyCoverage(t *testing.T) {
	f := newFx(t)
	const file = "report/coverage.yaml"
	const good = "wstg: \"4.2\"\ntests:\n  - test: WSTG-INFO-01\n    state: tested\n    note: by hand\n    findings: [F-001]\n"
	if ps := f.push("alice", put(file, good)); len(ps) != 0 {
		t.Fatalf("a good file: %q", ps)
	}
	f.reclone()
	f.c.Token = &db.TokenInfo{Scopes: []string{"create"}}
	if ps := f.push("alice", put(file, good)); !has(ps, "this token cannot edit findings") {
		t.Fatalf("a token without edit: %q", ps)
	}
	f.c.Token = nil

	for body, want := range map[string][]string{
		"wstg: \"4.2\"\ntests:\n  - {test: WSTG-INFO-01, note: x}\n": {"WSTG-INFO-01: a state is required"},
		"wstg: \"4.2\"\ntests:\n  - {test: WSTG-INFO-01, state: done}\n  - {test: WSTG-NOPE-01, state: tested}\n": {
			"WSTG-INFO-01: the state is tested, not-tested or not-applicable", `tests row 2: "WSTG-NOPE-01" is no test of the WSTG 4.2`},
		"tests: a\n": {"cannot parse: "},
	} {
		f.reclone()
		ps := f.push("alice", put(file, body))
		if len(ps) != len(want) {
			t.Errorf("%.60q: %q", body, ps)
		}
		for _, w := range want {
			if !hasLine(ps, "commit ", file+": "+w) {
				t.Errorf("%.60q: %q, want %q", body, ps, w)
			}
		}
		if ps := f.push("alice", put(file, good)); len(ps) != 0 {
			t.Errorf("%.60q, repaired: %q", body, ps)
		}
	}
	for what, tc := range map[string]struct{ body, want string }{
		"in a row":             {good + "    password: marker7q\n", `unknown key "password" (line 7)`},
		"at the top":           {good + "password: marker7q\n", `unknown key "password" (line 7)`},
		"in a second document": {good + "---\npassword: marker7q\n", "only one document is allowed"},
		"in a broken file":     {"tests: [\npassword: marker7q\n", "not valid YAML: "},
		"a large file":         {good + "# " + strings.Repeat("x", 2<<20) + "\n", "the file is too large"},
	} {
		f.reclone()
		if ps := f.push("alice", put(file, tc.body)); !hasLine(ps, "commit ", file+": "+tc.want) || has(ps, "marker7q") {
			t.Errorf("%s: %q", what, ps)
		}
		if ps := f.push("alice", put(file, good)); !hasLine(ps, "commit ", file+": "+tc.want) {
			t.Errorf("%s, taken out by the next commit: %q", what, ps)
		}
	}
	for _, name := range []string{"report/Coverage.yaml", "report/coverage.yml", "report/coverage.yaml/x", "coverage.yaml"} {
		f.reclone()
		if ps := f.push("alice", put(name, good)); !has(ps, name+": not allowed here") {
			t.Errorf("%s: %q", name, ps)
		}
	}

	// a test of another release that the server's file has may stay
	const old = "wstg: \"3.0\"\ntests:\n  - {test: WSTG-OLD-01, state: tested}\n"
	write(f.repo().Dir, file, old)
	git(t, f.repo().Dir, "add", file)
	git(t, f.repo().Dir, "commit", "-qm", "on the server")
	f.reclone()
	if ps := f.push("alice", put(file, old+"  - {test: WSTG-INFO-01, state: tested}\n")); len(ps) != 0 {
		t.Errorf("with a test the server's file has: %q", ps)
	}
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
