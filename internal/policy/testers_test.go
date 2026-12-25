package policy

import (
	"strings"
	"testing"
)

const noTesters = "testers must be one line of at most 200 characters, without hidden characters (or a list of names)"

// The testers of an engagement are a line that prints, or a list of names, and
// a director's to push. A value that was there before is not looked at: the
// engagement can still be edited.
func TestPolicyEngagementTesters(t *testing.T) {
	f := newFx(t)
	has1 := func(ps []string, want string) bool { return len(ps) == 1 && has(ps, " engagement.yaml: "+want) }
	file := func(name, testers string) func(string) {
		return put("engagement.yaml", "name: "+name+"\ntype: pentest\n"+testers)
	}
	const mapping = "testers:\n  lead: alice\n"
	for _, line := range []string{"testers: Alice Example, Ben Smith\n", "testers: [Alice Example, Ben Smith]\n", "testers:\n"} {
		f.reclone()
		if ps := f.push("dora", file("ACME", line)); len(ps) != 0 {
			t.Errorf("%q: %q", line, ps)
		}
	}
	for _, line := range []string{"testers: \"a\\nb\"\n", "testers: " + strings.Repeat("x", 201) + "\n", "testers: \"a\\u202Eb\"\n", mapping} {
		f.reclone()
		if ps := f.push("dora", file("ACME", line)); !has1(ps, noTesters) {
			t.Errorf("%q: %q", line, ps)
		}
	}
	f.reclone()
	if ps := f.push("alice", file("ACME", "testers: alice\n")); !has1(ps, "only a director can create an engagement, only a director or a lead can change one") {
		t.Errorf("a pentester: %q", ps)
	}
	// a later commit of the push can put it right
	f.reclone()
	f.step("dora", file("ACME", mapping))
	f.step("dora", file("ACME", "testers: alice\n"))
	if ps := f.check("dora", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 0 {
		t.Errorf("repaired: %q", ps)
	}

	file("ACME", mapping)(f.repo().Dir)
	git(t, f.repo().Dir, "commit", "-qam", "from before")
	f.reclone()
	if ps := f.push("dora", file("ACME portal", mapping)); len(ps) != 0 {
		t.Errorf("another value beside a mapping: %q", ps)
	}
	f.reclone()
	if ps := f.push("dora", file("ACME", "testers: \"a\\nb\"\n")); !has1(ps, noTesters) {
		t.Errorf("from a mapping to two lines: %q", ps)
	}
}
