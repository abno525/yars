package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// reserve gives user the numbers of acme, as they were reserved age ago.
func (f *fx) reserve(user string, age time.Duration, nums ...int) {
	f.t.Helper()
	d := f.st.DB()
	if err := d.Reserve("acme", user, nums); err != nil {
		f.t.Fatal(err)
	}
	for _, n := range nums {
		if _, err := d.Exec("UPDATE id_reservations SET created = ? WHERE num = ?", time.Now().Add(-age).UTC().Format(time.RFC3339), n); err != nil {
			f.t.Fatal(err)
		}
	}
}

// A new finding under a number somebody reserved is theirs to push, or
// anybody's who may push it in their name. The number counts, not how it is
// written.
func TestPolicyReserved(t *testing.T) {
	const day = 24 * time.Hour
	f := newFx(t)
	f.reserve("alice", 0, 12)
	f.reserve("pen2", 0, 1) // the number of alice's F-001
	f.reserve("pen2", 29*day, 13)
	f.reserve("pen2", 31*day, 14)
	xss := func(dir, id, author string) func(string) {
		return newFinding(dir, "id: "+id+"\ntitle: XSS\nauthor: "+author+"\n")
	}
	for name, c := range map[string]struct {
		as, file, want string // want "" is accepted
		edit           func(dir string)
	}{
		"the holder":                 {"alice", "", "", xss("F-012-xss", "F-012", "alice")},
		"another":                    {"pen2", "findings/F-012-xss/finding.md", "F-012 is reserved by alice; yars new gives a free one", xss("F-012-xss", "F-012", "pen2")},
		"another, in 29 days":        {"alice", "findings/F-013-xss/finding.md", "F-013 is reserved by pen2;", xss("F-013-xss", "F-013", "alice")},
		"another, after 31 days":     {"alice", "", "", xss("F-014-xss", "F-014", "alice")},
		"the number written shorter": {"pen2", "findings/F-12-xss/finding.md", "F-12 is reserved by alice;", xss("F-12-xss", "F-12", "pen2")},
		"the number written longer":  {"pen2", "findings/F-0012-xss/finding.md", "F-0012 is reserved by alice;", xss("F-0012-xss", "F-0012", "pen2")},
		"the number in 19 digits":    {"pen2", "findings/F-0000000000000000012-xss/finding.md", "F-0000000000000000012 is reserved by alice;", xss("F-0000000000000000012-xss", "F-0000000000000000012", "pen2")},
		"a director for the holder":  {"dora", "", "", xss("F-012-xss", "F-012", "alice")},
		"a director's own":           {"dora", "findings/F-012-xss/finding.md", "F-012 is reserved by alice;", xss("F-012-xss", "F-012", "dora")},
		"a director for a third":     {"dora", "findings/F-012-xss/finding.md", "F-012 is reserved by alice;", xss("F-012-xss", "F-012", "pen2")},
		"a number nobody has":        {"pen2", "", "", xss("F-015-xss", "F-015", "pen2")},
		"a letter after the number":  {"pen2", "findings/F-012x-xss/finding.md", "F-012x is reserved by alice;", xss("F-012x-xss", "F-012x", "pen2")},
		"a renamed folder": {"dora", "", "", func(d string) {
			if err := os.Rename(filepath.Join(d, fdir), filepath.Join(d, "findings/F-001-login")); err != nil {
				t.Error(err)
			}
		}},
	} {
		f.reclone()
		bad := f.step(c.as, c.edit)
		ps := f.check(c.as, git(t, f.clone, "rev-parse", "HEAD"))
		if c.want == "" && len(ps) != 0 || c.want != "" && (len(ps) != 1 || !hasLine(ps, "commit "+bad+" "+c.file+": ", c.want)) {
			t.Errorf("%s: %q", name, ps)
		}
	}

	// one more commit under another number puts it right
	f.reclone()
	f.step("pen2", xss("F-012-xss", "F-012", "pen2"))
	f.step("pen2", func(d string) {
		if err := os.RemoveAll(filepath.Join(d, "findings/F-012-xss")); err != nil {
			t.Error(err)
		}
		xss("F-015-xss", "F-015", "pen2")(d)
	})
	if ps := f.check("pen2", git(t, f.clone, "rev-parse", "HEAD")); len(ps) != 0 {
		t.Errorf("repaired: %q", ps)
	}
}

// Reservations that cannot be read refuse a new finding, and nothing else.
func TestPolicyReservedUnread(t *testing.T) {
	f := newFx(t)
	if _, err := f.st.DB().Exec("DROP TABLE id_reservations"); err != nil {
		t.Fatal(err)
	}
	if ps := f.push("alice", newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: alice\n")); !has(ps, "findings/F-002-xss/finding.md: server: ") {
		t.Errorf("a new finding: %q", ps)
	}
	f.reclone()
	if ps := f.push("alice", func(d string) { editMeta(d, set("title", "SQL injection")) }); len(ps) != 0 {
		t.Errorf("an edit: %q", ps)
	}
}

// Every account of the simple workflow is a director, and a reservation holds
// among them too.
func TestSimpleReserved(t *testing.T) {
	f := newSimpleFx(t)
	f.reserve("anna", 0, 2)
	own := newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: ben\n")
	if ps := f.push("ben", own); !has(ps, "F-002 is reserved by anna") {
		t.Errorf("another's number: %q", ps)
	}
	f.reclone()
	if ps := f.push("ben", newFinding("F-002-xss", "id: F-002\ntitle: XSS\nauthor: anna\n")); len(ps) != 0 {
		t.Errorf("in the holder's name: %q", ps)
	}
}
