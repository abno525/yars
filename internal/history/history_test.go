package history

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/gitrepo"
)

var (
	alice = gitrepo.Author{Name: "alice", Email: "alice@x"}
	bob   = gitrepo.Author{Name: "bob", Email: "bob@x"}
)

func write(t *testing.T, r *gitrepo.Repo, rel, body string, a gitrepo.Author, msg string) {
	t.Helper()
	p := filepath.Join(r.Dir, rel)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{rel}, msg, a); err != nil {
		t.Fatal(err)
	}
}

const v1 = "---\nid: F-001\ntitle: SQLi\n---\n\n## Description\n\nOld text.\n\n## Impact\n\nBad.\n"
const v2 = "---\nid: F-001\ntitle: SQLi\nseverity: high\n---\n\n## Description\n\nOld text.\n\n## Impact\n\nVery bad.\nData loss.\n"

func TestVersionsFollowsAndCaches(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write(t, r, "findings/F-001-x/finding.md", v1, alice, "F-001: create")
	write(t, r, "other.txt", "x", alice, "unrelated")
	write(t, r, "findings/F-001-x/finding.md", v2, bob, "F-001: edit Impact")
	vs, err := Versions(r, "findings/F-001-x/finding.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 2 || vs[0].Author != "bob" || vs[0].Subject != "F-001: edit Impact" || vs[1].Author != "alice" || string(vs[0].Raw) != v2 || string(vs[1].Raw) != v1 {
		t.Fatalf("versions %+v", vs)
	}
	if vs[0].Time.IsZero() || len(vs[0].Hash) != 40 {
		t.Fatalf("time/hash %+v", vs[0])
	}
	// the cache answers again for the same head without git
	c := NewCache(8)
	head, _ := r.Head()
	before := gitrepo.Spawned()
	if _, err := c.Versions(r, "e/F-001", head, "findings/F-001-x/finding.md"); err != nil {
		t.Fatal(err)
	}
	mid := gitrepo.Spawned()
	if mid == before {
		t.Fatal("first read spawned no git")
	}
	if _, err := c.Versions(r, "e/F-001", head, "findings/F-001-x/finding.md"); err != nil {
		t.Fatal(err)
	}
	if gitrepo.Spawned() != mid {
		t.Fatal("cached read spawned git")
	}
}

// Past MaxLoad the versions between the first one and the newest ones keep
// their place without a text, and nothing is said of what they changed.
func TestVersionsStopAtMaxLoad(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const path = "findings/F-001-x/finding.md"
	text := func(c string) string { return strings.Replace(v1, "Bad.", strings.Repeat(c, 1000), 1) }
	for _, body := range []string{v1, text("a"), text("b"), text("c"), text("d")} {
		write(t, r, path, body, alice, "F-001: edit Impact")
	}
	old := MaxLoad
	MaxLoad = 2500
	t.Cleanup(func() { MaxLoad = old })
	vs, err := Versions(r, path)
	if err != nil || len(vs) != 5 {
		t.Fatalf("%d versions, %v", len(vs), err)
	}
	if string(vs[0].Raw) != text("d") || string(vs[1].Raw) != text("c") || string(vs[4].Raw) != v1 {
		t.Errorf("the newest two and the first: %q %q %q", vs[0].Raw, vs[1].Raw, vs[4].Raw)
	}
	if vs[2].Raw != nil || vs[3].Raw != nil {
		t.Errorf("read past the limit: %q %q", vs[2].Raw, vs[3].Raw)
	}
	for i, want := range []bool{false, true, true, true, false} {
		if vs[i].Unread != want {
			t.Errorf("version %d: Unread %v", i, vs[i].Unread)
		}
	}
	if c := Changed(vs, 0); !slices.Equal(c, []string{"Impact"}) {
		t.Errorf("the newest changed %q", c)
	}
	// c is read, but not the version before it
	if c := Changed(vs, 1); c != nil {
		t.Errorf("changed against a text that was not read: %q", c)
	}
	if c := Changed(vs, 4); c != nil {
		t.Errorf("the first version changed %q", c)
	}
}

// A text that comes back in a later commit is read and counted once.
func TestVersionsReadATextOnce(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const path = "findings/F-001-x/finding.md"
	for _, body := range []string{v1, v2, v1} {
		write(t, r, path, body, alice, "F-001: edit")
	}
	vs, size, err := read(r, path)
	if err != nil || len(vs) != 3 || string(vs[0].Raw) != v1 || string(vs[1].Raw) != v2 || string(vs[2].Raw) != v1 {
		t.Fatalf("versions %+v, %v", vs, err)
	}
	if want := int64(len(v1) + len(v2) + 3*versionCost); size != want {
		t.Errorf("size %d, want %d", size, want)
	}
}

// A cache stays within its bytes: the history read longest ago goes first.
func TestCacheKeepsItsBudget(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{"findings/F-001-x/finding.md", "findings/F-002-x/finding.md", "findings/F-003-x/finding.md"}
	for i, word := range []string{"alpha ", "bravo ", "delta "} {
		// a text of its own each: git follows a new file to one it resembles
		write(t, r, paths[i], strings.Replace(v1, "Bad.", strings.Repeat(word, 160), 1), alice, "create")
	}
	head, err := r.Head()
	if err != nil {
		t.Fatal(err)
	}
	c := newCache(8, 3000)
	spawns := func(p string) bool {
		t.Helper()
		before := gitrepo.Spawned()
		if vs, err := c.Versions(r, p, head, p); err != nil || len(vs) != 1 {
			t.Fatalf("%s: %d versions, %v", p, len(vs), err)
		}
		return gitrepo.Spawned() != before
	}
	for _, p := range paths {
		spawns(p)
	}
	if n, b := c.c.Len(), c.c.Bytes(); n != 2 || b > 3000 {
		t.Errorf("%d histories of %d bytes kept", n, b)
	}
	if spawns(paths[2]) {
		t.Error("the newest one was dropped")
	}
	if !spawns(paths[0]) {
		t.Error("the one read longest ago was kept")
	}
}

func TestChangesPerSection(t *testing.T) {
	cs := Changes([]byte(v1), []byte(v2))
	if len(cs) != 2 {
		t.Fatalf("changes %+v", cs)
	}
	if cs[0].Name != FrontMatter || cs[0].Added != 1 || cs[0].Removed != 0 {
		t.Fatalf("front matter %+v", cs[0])
	}
	im := cs[1]
	if im.Name != "Impact" || im.Added != 2 || im.Removed != 1 || strings.TrimSpace(im.After) != "Very bad.\nData loss." {
		t.Fatalf("impact %+v", im)
	}
	var ops string
	for _, l := range im.Lines {
		ops += string(l.Op)
	}
	if ops != "-++" {
		t.Fatalf("ops %q %+v", ops, im.Lines)
	}
	// a first version: every section is new
	first := Changes(nil, []byte(v1))
	if len(first) != 3 || first[1].Name != "Description" || first[1].Added != 1 {
		t.Fatalf("first %+v", first)
	}
}

// An edit of only the reason a severity differs from the CVSS rating is an
// edit of the severity.
func TestPartsSeverityReason(t *testing.T) {
	v := func(reason string) []byte {
		return []byte("---\nid: F-001\ntitle: SQLi\nseverity: medium\nseverity_reason: " + reason + "\n---\n\n## Impact\n\nBad.\n")
	}
	if got := strings.Join(Parts(v("lab host"), v("test data")), ", "); got != "severity" {
		t.Fatalf("parts %q", got)
	}
}

// Parts names the sections Changes compares, in its order; it does not
// compare their lines.
func TestPartsNamesAsChanges(t *testing.T) {
	noImpact := strings.Split(v1, "## Impact")[0]
	front := []string{"the title", "severity", "CVSS", "details", "assets"}
	texts := [][]byte{[]byte(v1), []byte(v2), nil, []byte(noImpact)}
	for i, before := range texts {
		for j, after := range texts {
			var want, got []string
			for _, c := range Changes(before, after) {
				if c.Name != FrontMatter {
					want = append(want, c.Name)
				}
			}
			for _, n := range Parts(before, after) {
				if !slices.Contains(front, n) {
					got = append(got, n)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%d to %d: Parts %q, Changes %q", i, j, got, want)
			}
		}
	}
}

// An editor may write a byte order mark in front of the file: the front
// matter after it is compared as without one, and the mark is no change.
func TestChangesWithAByteOrderMark(t *testing.T) {
	const bom = "\xef\xbb\xbf"
	sev := strings.Replace(v1, "title: SQLi\n", "title: SQLi\nseverity: high\n", 1)
	if cs := Changes([]byte(bom+v1), []byte(bom+sev)); len(cs) != 1 || cs[0].Name != FrontMatter || cs[0].Added != 1 {
		t.Errorf("changes %+v", cs)
	}
	if got := strings.Join(Parts([]byte(bom+v1), []byte(bom+sev)), ", "); got != "severity" {
		t.Errorf("parts %q", got)
	}
	if cs := Changes([]byte(bom+v1), []byte(v1)); len(cs) != 0 {
		t.Errorf("only the mark differs: %+v", cs)
	}
}

func TestDiffLines(t *testing.T) {
	ls := Diff("a\nb\nc", "a\nx\nc\nd")
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(string(l.Op) + l.Text + "|")
	}
	if b.String() != " a|-b|+x| c|+d|" {
		t.Fatalf("diff %q", b.String())
	}
	if ls[2].New != 2 || ls[1].Old != 2 || ls[1].New != 0 {
		t.Fatalf("numbers %+v", ls)
	}
}
