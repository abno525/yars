package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const noRisk = "risk must be one of: critical, high, medium, low, info"

// The overall risk of an engagement is a configured severity, and a
// director's to push. A value that was there before is not looked at: the
// engagement can still be edited.
func TestPolicyEngagementRisk(t *testing.T) {
	f := newFx(t)
	has1 := func(ps []string, want string) bool { return len(ps) == 1 && has(ps, " engagement.yaml: "+want) }
	risk := func(line string) func(string) {
		return func(d string) {
			b, err := os.ReadFile(filepath.Join(d, "engagement.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			text, _, _ := strings.Cut(string(b), "risk:")
			write(d, "engagement.yaml", text+line)
		}
	}
	if ps := f.push("dora", risk("risk: high\n")); len(ps) != 0 {
		t.Fatalf("a severity: %q", ps)
	}
	for _, line := range []string{"risk: extreme\n", "risk: High\n", "risk: [high]\n"} {
		f.reclone()
		if ps := f.push("dora", risk(line)); !has1(ps, noRisk) {
			t.Fatalf("%q: %q", line, ps)
		}
	}
	f.reclone()
	if ps := f.push("alice", risk("risk: high\n")); !has1(ps, "only a director can create an engagement, only a director or a lead can change one") {
		t.Fatalf("a pentester: %q", ps)
	}

	for _, old := range []string{"risk: extreme\n", "risk: [a, b]\n"} {
		risk(old)(f.repo().Dir)
		git(t, f.repo().Dir, "commit", "-qam", "from before")
		f.reclone()
		if ps := f.push("dora", func(d string) {
			b, _ := os.ReadFile(filepath.Join(d, "engagement.yaml"))
			write(d, "engagement.yaml", strings.Replace(string(b), "name: ACME", "name: ACME portal", 1))
		}); len(ps) != 0 {
			t.Errorf("another value beside %q: %q", old, ps)
		}
		f.reclone()
		if ps := f.push("dora", risk("risk: worse\n")); !has1(ps, noRisk) {
			t.Errorf("from %q to another unknown value: %q", old, ps)
		}
		f.reclone()
		if ps := f.push("dora", risk("")); len(ps) != 0 {
			t.Errorf("%q taken away: %q", old, ps)
		}
	}

	// a later commit of the push can put it right
	f.reclone()
	f.step("dora", risk("risk: worse\n"))
	f.step("dora", risk("risk: low\n"))
	if ps := f.check("dora", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 0 {
		t.Errorf("repaired: %q", ps)
	}
}
