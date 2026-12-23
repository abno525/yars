package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/history"
	"github.com/abno525/yars/internal/store"
)

// diffAnswer is diff_finding's answer as it is sent.
type diffAnswer struct {
	Commit, Since  string
	Unread         bool
	Added, Removed int
	LinesMore      int `json:"lines_more"`
	Changes        []struct {
		Part, Base     string
		Added, Removed int
		Untrusted      struct {
			Part  string
			Lines []struct {
				Op, Text string
				Old, New int
			}
		}
	}
}

func (f *fx) diff(u config.User, a map[string]any) diffAnswer {
	f.t.Helper()
	text, isErr := f.wire(u, "diff_finding", a)
	var d diffAnswer
	if err := json.Unmarshal([]byte(text), &d); isErr || err != nil {
		f.t.Fatalf("diff_finding %v: %v %s", a, err, text)
	}
	return d
}

// parts are the changed parts and their lines, each as its sign and its text:
// "Impact: -old +new".
func (d diffAnswer) parts() string {
	var out []string
	for _, c := range d.Changes {
		s := c.Part + c.Untrusted.Part + ":"
		for _, l := range c.Untrusted.Lines {
			s += " " + l.Op + l.Text
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

// commitsOf are the finding's commits, newest first.
func (f *fx) commitsOf() []string {
	f.t.Helper()
	var vs []struct{ Commit string }
	itemsOf(f.t, f.ok(alice, "list_history", f001()), &vs)
	var out []string
	for _, v := range vs {
		out = append(out, v.Commit)
	}
	return out
}

// byHand runs git in acme's repository, as someone does in a clone.
func (f *fx) byHand(args ...string) {
	f.t.Helper()
	c := exec.Command("git", append([]string{"-C", filepath.Join(f.dir, "engagements", "acme"), "-c", "user.name=alice", "-c", "user.email=a@a", "-c", "commit.gpgsign=false"}, args...)...)
	if out, err := c.CombinedOutput(); err != nil {
		f.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func (f *fx) file() string {
	return filepath.Join(f.dir, "engagements", "acme", "findings", "F-001-sql-injection", "finding.md")
}

// Without arguments diff_finding shows what the newest version changed: its
// lines with their numbers, the counts, and the section's base as it is now.
func TestDiffFindingNewest(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "update_section", f001("section", "Impact", "body", "One.\nTwo."))
	f.ok(alice, "update_section", f001("section", "Impact", "body", "One.\nThree.\nFour."))
	d := f.diff(alice, f001())
	if d.Commit != f.commitsOf()[0] || d.Added != 2 || d.Removed != 1 || d.LinesMore != 0 || d.Unread || d.parts() != "Impact:  One. -Two. +Three. +Four." {
		t.Fatalf("%+v", d)
	}
	c := d.Changes[0]
	if l := c.Untrusted.Lines; l[0].Old != 1 || l[0].New != 1 || l[1].Old != 2 || l[1].New != 0 || l[3].Old != 0 || l[3].New != 3 {
		t.Errorf("line numbers: %+v", l)
	}
	var rd struct {
		Sections []struct{ Name, Base string }
	}
	json.Unmarshal([]byte(f.ok(alice, "read_finding", f001())), &rd)
	for _, s := range rd.Sections {
		if s.Name == "Impact" && s.Base != c.Base {
			t.Errorf("base %q, read_finding's %q", c.Base, s.Base)
		}
	}
	// the base is the section's now, so update_section takes it
	f.ok(alice, "update_section", f001("section", "Impact", "body", "One.", "base", c.Base))

	// the front matter has no base: it is no section
	f.ok(alice, "set_field", f001("field", "severity", "value", "high"))
	if d := f.diff(alice, f001()); len(d.Changes) != 1 || d.Changes[0].Part != history.FrontMatter || d.Changes[0].Base != "" || !strings.Contains(d.parts(), "+severity: high") {
		t.Errorf("a field: %+v", d)
	}
}

// A commit of list_history shows its own change; full gives the new text of
// the changed parts only.
func TestDiffFindingByCommit(t *testing.T) {
	f := newFx(t)
	f.ok(alice, "update_section", f001("section", "Impact", "body", "One.\nTwo."))
	f.ok(alice, "update_section", f001("section", "Impact", "body", "One.\nThree."))
	f.ok(alice, "update_section", f001("section", "Description", "body", "Later."))
	cs := f.commitsOf()
	if d := f.diff(alice, f001("commit", cs[1])); d.Commit != cs[1] || d.parts() != "Impact:  One. -Two. +Three." {
		t.Errorf("an edit: %+v", d)
	}
	first := f.diff(alice, f001("commit", cs[3]))
	if first.Removed != 0 || first.Added == 0 || first.Changes[0].Part != history.FrontMatter || !strings.Contains(first.parts(), "+title: SQL injection") {
		t.Errorf("the first version: %+v", first)
	}
	for _, c := range first.Changes {
		for _, l := range c.Untrusted.Lines {
			if l.Op != "+" {
				t.Errorf("a line of the first version: %+v", l)
			}
		}
	}
	a := f001("commit", cs[1])
	a["full"] = true
	if d := f.diff(alice, a); d.parts() != "Impact:  One.  Three." || d.Added != 1 || d.Removed != 1 || d.Changes[0].Untrusted.Lines[1].New != 2 {
		t.Errorf("full: %+v", d)
	}
	for _, c := range []string{strings.Repeat("0", 40), cs[1][:7], "HEAD"} {
		text, isErr := f.call(alice, "diff_finding", f001("commit", c))
		refused(t, "an unknown commit", text, isErr, "not_found", "no version")
	}
}

// After a pushed merge each version shows its own change, not the other
// side's.
func TestDiffFindingAfterAMerge(t *testing.T) {
	c := mergedFx(t)
	cs := c.commitsOf()
	for i, want := range []string{"Description: +From the clone.", "Impact: +From the website."} {
		if d := c.diff(alice, f001("commit", cs[i])); d.parts() != want {
			t.Errorf("version %d: %q, want %q", i, d.parts(), want)
		}
	}
}

// A finding deleted and put back: the deletion removes every line and has no
// base, and who put the text back changed nothing.
func TestDiffFindingPutBack(t *testing.T) {
	f := newFx(t)
	f.byHand("rm", "-q", "-r", "findings/F-001-sql-injection")
	f.byHand("commit", "-qm", "delete")
	f.byHand("revert", "--no-edit", "HEAD")
	c := cloneOf(t, f)
	cs := c.commitsOf()
	if len(cs) != 3 {
		t.Fatalf("commits %q", cs)
	}
	text, _ := c.wire(alice, "diff_finding", f001())
	if want := `{"ok":true,"commit":"` + cs[0] + `","added":0,"removed":0,"lines_more":0,"changes":[]}`; text != want {
		t.Errorf("put back: %s, want %s", text, want)
	}
	d := c.diff(alice, f001("commit", cs[1]))
	if d.Added != 0 || d.Removed == 0 || !strings.Contains(d.parts(), "-title: SQL injection") {
		t.Errorf("the deletion: %+v", d)
	}
	for _, x := range d.Changes {
		if x.Base != "" {
			t.Errorf("a deletion with a base: %+v", x)
		}
	}
}

// A version whose text History does not read is said to be unread, with no
// changes: none would read as nothing changed.
func TestDiffFindingUnread(t *testing.T) {
	f := newFx(t)
	for _, c := range []string{"a", "b", "c", "d"} {
		f.ok(alice, "update_section", f001("section", "Impact", "body", strings.Repeat(c, 10_000)))
	}
	old := history.MaxLoad
	history.MaxLoad = 25_000
	t.Cleanup(func() { history.MaxLoad = old })
	c := cloneOf(t, f)
	cs := c.commitsOf()
	text, isErr := c.wire(alice, "diff_finding", f001("commit", cs[2]))
	if want := `{"ok":true,"commit":"` + cs[2] + `","unread":true}`; isErr || text != want {
		t.Errorf("%s, want %s", text, want)
	}
	if d := c.diff(alice, f001()); d.Unread || d.Added != 1 {
		t.Errorf("the newest: added %d, unread %v", d.Added, d.Unread)
	}
}

// since: signoff compares the caller's own signed text with the file now.
func TestDiffSinceSignoff(t *testing.T) {
	f := stateFx(t, "cleared")
	since := f001("since", "signoff")
	const none = "you have no sign-off of another version of this finding"
	text, isErr := f.call(bob, "diff_finding", since)
	refused(t, "nothing changed since", text, isErr, "invalid", none)
	f.ok(alice, "update_section", f001("section", "Impact", "body", "First edit."))
	f.ok(alice, "update_section", f001("section", "Description", "body", "Second edit."))
	d := f.diff(bob, since)
	if d.Since != "signoff" || d.Commit != "" || d.Added != 2 || d.parts() != "Description: +Second edit.; Impact: +First edit." || d.Changes[0].Base == "" {
		t.Errorf("since bob's sign-off: %+v", d)
	}
	for _, u := range []config.User{alice, dora} { // whose sign-off it is not
		text, isErr = f.call(u, "diff_finding", since)
		refused(t, u.Username, text, isErr, "invalid", none)
	}
	text, isErr = f.call(bob, "diff_finding", f001("since", "yesterday"))
	refused(t, "another since", text, isErr, "invalid", "since takes signoff only")
	text, isErr = f.call(bob, "diff_finding", f001("since", "signoff", "commit", f.commitsOf()[0]))
	refused(t, "both", text, isErr, "invalid", "give commit or since, not both")
	text, isErr = cloneOf(t, f).call(bob, "diff_finding", since)
	refused(t, "on a clone", text, isErr, "no_database", "")

	// the signed text is in no version (a purge)
	if err := f.s.Store.DB().TxFor("acme", func(tx *db.Tx) error {
		return tx.PutState("acme", "F-001", db.State{Status: "verification", Reviewers: []db.Reviewer{{Name: "bob", SignedHash: store.ApprovalHash([]byte("gone"))}}})
	}); err != nil {
		t.Fatal(err)
	}
	if text, isErr := f.wire(bob, "diff_finding", since); isErr || text != `{"ok":true,"since":"signoff","unread":true}` {
		t.Errorf("a signed text that is gone: %s", text)
	}
}

// The simple workflow has no sign-off; the rest works.
func TestDiffSimple(t *testing.T) {
	f := newSimpleFx(t)
	f.ok(anna, "update_section", f001("section", "Impact", "body", "One."))
	if d := f.diff(ben, f001()); d.parts() != "Impact: +One." {
		t.Errorf("%+v", d)
	}
	text, isErr := f.call(ben, "diff_finding", f001("since", "signoff"))
	refused(t, "since", text, isErr, "invalid", "not part of the simple workflow")
}

// Another team's finding is not found, and a token needs no more than read.
func TestDiffFindingAccess(t *testing.T) {
	f := newFx(t)
	if err := f.s.Store.CreateEngagement(store.Engagement{ID: "beta", Name: "Beta"}, dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Store.CreateFinding("beta", "XSS", dora.GitAuthor()); err != nil {
		t.Fatal(err)
	}
	text, isErr := f.call(alice, "diff_finding", f001("engagement", "beta"))
	refused(t, "another team's", text, isErr, "not_found", "not found")
	if text, isErr := f.callTok(alice, db.TokenInfo{ID: 7, Kind: db.TokenMCP, Scopes: []string{db.ScopeRead}}, "diff_finding", f001()); isErr {
		t.Error(text)
	}
}

// A finding on a clone that is in no commit yet has no version to show.
func TestDiffFindingNotCommitted(t *testing.T) {
	f := newFx(t)
	b, err := os.ReadFile(f.file())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(f.dir, "engagements", "acme", "findings", "F-002-xss")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "finding.md"), []byte(strings.Replace(string(b), "id: F-001", "id: F-002", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	text, isErr := cloneOf(t, f).call(alice, "diff_finding", f001("finding", "F-002"))
	refused(t, "no commit", text, isErr, "not_found", "no version")
}

// One answer has at most maxDiffLines lines. What is far from a change goes
// first, so a change deep in a long section is still there; two long parts
// share the room, and lines_more counts what is left out.
func TestDiffFindingLongText(t *testing.T) {
	f := newFx(t)
	var b strings.Builder
	for i := range 1499 {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	long := b.String()
	both := func(last string) {
		t.Helper()
		if err := f.s.Store.EditParts("acme", "F-001-sql-injection", []store.Part{
			store.SectionEdit{Name: "Description", Body: long + last}, store.SectionEdit{Name: "Impact", Body: long + last}}, alice); err != nil {
			t.Fatal(err)
		}
	}
	both("old")
	if d := f.diff(alice, f001()); d.Added != 3000 || len(d.Changes) != 2 || len(d.Changes[0].Untrusted.Lines) != maxDiffLines/2 || len(d.Changes[1].Untrusted.Lines) != maxDiffLines/2 || d.LinesMore != 3000-maxDiffLines {
		t.Errorf("all new: added %d, %d parts, %d more", d.Added, len(d.Changes), d.LinesMore)
	}
	both("new")
	d := f.diff(alice, f001())
	for i, part := range []string{"Description", "Impact"} {
		if len(d.Changes) != 2 || d.Changes[i].Part != part || len(d.Changes[i].Untrusted.Lines) != 5 || d.Changes[i].Untrusted.Lines[0].Text != "line 1496" || d.Changes[i].Untrusted.Lines[4].Text != "new" {
			t.Fatalf("a change at the end of each: %d parts, %d more", len(d.Changes), d.LinesMore)
		}
	}
	if d.LinesMore != 2*1496 {
		t.Errorf("%d more", d.LinesMore)
	}
	a := f001()
	a["full"] = true
	if d := f.diff(alice, a); d.LinesMore != 3000-maxDiffLines || len(d.Changes[1].Untrusted.Lines) != maxDiffLines/2 {
		t.Errorf("full: %d more", d.LinesMore)
	}
	// under the limit every line is there
	f.ok(alice, "update_section", f001("section", "Impact", "body", long+"newer"))
	if d := f.diff(alice, f001()); len(d.Changes[0].Untrusted.Lines) != 1501 || d.LinesMore != 0 {
		t.Errorf("under the limit: %d lines, %d more", len(d.Changes[0].Untrusted.Lines), d.LinesMore)
	}
}

// A change in a section too long to compare line by line is there, and a part
// that takes more than its share leaves the parts after it their lines.
func TestDiffFindingVeryLongText(t *testing.T) {
	f := newFx(t)
	both := func(desc, impact string) {
		t.Helper()
		if err := f.s.Store.EditParts("acme", "F-001-sql-injection", []store.Part{
			store.SectionEdit{Name: "Description", Body: desc}, store.SectionEdit{Name: "Impact", Body: impact}}, alice); err != nil {
			t.Fatal(err)
		}
	}
	long := strings.Repeat("a line\n", 2500)
	both(long+"old", "One.")
	both(long+"new", "Two.")
	if d := f.diff(alice, f001()); d.parts() != "Description:  a line  a line  a line -old +new; Impact: -One. +Two." || d.Added != 2 || d.Removed != 2 || d.LinesMore != 2497 {
		t.Errorf("a change at the end: added %d, removed %d, %d more", d.Added, d.Removed, d.LinesMore)
	}
	both(strings.Repeat("another\n", 2500)+"last", "Three.")
	a := f001()
	a["full"] = true
	for name, want := range map[string]struct {
		args              map[string]any
		first, then, more int
	}{
		"rewritten": {f001(), maxDiffLines - 2, 2, 2*2501 + 2 - maxDiffLines},
		"full":      {a, maxDiffLines - 1, 1, 2501 + 1 - maxDiffLines},
	} {
		d := f.diff(alice, want.args)
		if len(d.Changes) != 2 || len(d.Changes[0].Untrusted.Lines) != want.first || len(d.Changes[1].Untrusted.Lines) != want.then || d.LinesMore != want.more {
			t.Errorf("%s: %d parts, %d more", name, len(d.Changes), d.LinesMore)
		}
	}
}

// A section that a pushed file has and the configuration does not name has
// its name under untrusted, as its lines are.
func TestDiffFindingPushedNames(t *testing.T) {
	f := newFx(t)
	b, err := os.ReadFile(f.file())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.file(), []byte(string(b)+"\n## "+planted+"\n\n"+planted+" now.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.byHand("commit", "-qam", "by hand")
	c := cloneOf(t, f)
	d := c.diff(alice, f001())
	if len(d.Changes) != 1 || d.Changes[0].Part != "" || d.Changes[0].Untrusted.Part != planted || d.Changes[0].Base == "" || d.Added != 1 {
		t.Errorf("%+v", d)
	}
	text, _ := c.wire(alice, "diff_finding", f001())
	if b, _ := json.Marshal(withoutUntrusted(object(t, "diff_finding", text))); strings.Contains(string(b), planted) {
		t.Errorf("outside untrusted: %s", b)
	}
}
