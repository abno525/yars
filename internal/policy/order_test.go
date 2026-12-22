package policy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/abno525/yars/internal/db"
)

// The order of the findings (report/order.yaml) is the team's to push, as the
// report's text, and is held to the website's checks.
func TestPolicyReportOrder(t *testing.T) {
	f := newFx(t)
	const file = "report/order.yaml"
	has1 := func(ps []string, want string) bool { return len(ps) == 1 && has(ps, " "+want) }
	f.c.Token = &db.TokenInfo{Scopes: []string{"edit"}}
	if ps := f.push("alice", put(file, "findings:\n  - F-001\n")); len(ps) != 0 {
		t.Fatalf("a pentester: %q", ps)
	}
	f.reclone()
	f.c.Token = &db.TokenInfo{Scopes: []string{"create"}}
	if ps := f.push("alice", put(file, "findings:\n  - F-001\n")); !has1(ps, "this token cannot edit findings") {
		t.Fatalf("a token without edit: %q", ps)
	}
	f.c.Token = nil

	for body, want := range map[string]string{
		"findings:\n  - F-001\n  - F-099\n": "F-099 is no finding of this engagement",
		"findings:\n  - F-001-sqli\n":       "F-001-sqli is no finding of this engagement",
		"findings:\n  - F-001\n  - F-001\n": "F-001 is there twice",
		"order: [F-001]\n":                  `unknown key "order"`,
	} {
		f.reclone()
		if ps := f.push("alice", put(file, body)); !has1(ps, file+": "+want) {
			t.Errorf("%q: %q", body, ps)
		}
	}
	for _, name := range []string{"report/other.yaml", "report/order.yml", "report/order.yaml/x", "order.yaml"} {
		f.reclone()
		if ps := f.push("alice", put(name, "findings: []\n")); !has1(ps, name+": not allowed here") {
			t.Errorf("%s: %q", name, ps)
		}
	}

	// a finding and its place, in one push
	f.reclone()
	f.push("alice", func(d string) {
		newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: alice\n")(d)
		write(d, file, "findings: [F-002, F-001]\n")
	})
	if len(f.lastProblems) != 0 {
		t.Errorf("with its finding: %q", f.lastProblems)
	}

	// a later commit of the push can put it right
	f.reclone()
	f.push("alice", put(file, "findings: F-001\n"))
	if ps := f.push("alice", put(file, "findings: [F-001]\n")); len(ps) != 0 {
		t.Errorf("repaired: %q", ps)
	}

	// what the server has: an ID without a finding stays, a file can go
	write(f.repo().Dir, file, "findings: [F-099, F-001]\n")
	git(t, f.repo().Dir, "add", file)
	git(t, f.repo().Dir, "commit", "-qm", "from before")
	f.reclone()
	if ps := f.push("alice", put(file, "findings: [F-001, F-099]\n")); len(ps) != 0 {
		t.Errorf("an ID from before: %q", ps)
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
