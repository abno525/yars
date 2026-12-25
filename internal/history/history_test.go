package history

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/gitrepo"
)

var (
	alice = gitrepo.Author{Name: "alice", Email: "alice@x"}
	bob   = gitrepo.Author{Name: "bob", Email: "bob@x"}
)

func put(t *testing.T, r *gitrepo.Repo, rel, body string) {
	t.Helper()
	p := filepath.Join(r.Dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, r *gitrepo.Repo, rel, body string, a gitrepo.Author, msg string) {
	t.Helper()
	put(t, r, rel, body)
	if err := r.Commit([]string{rel}, msg, a); err != nil {
		t.Fatal(err)
	}
}

// dated runs git in r as dora, at a time of the test's day ("10:01"): the
// order of the rows does not depend on the clock.
func dated(t *testing.T, r *gitrepo.Repo) func(at string, args ...string) {
	return func(at string, args ...string) {
		t.Helper()
		when := "2026-01-01T" + at + ":00Z"
		c := exec.Command("git", append([]string{"-C", r.Dir, "-c", "user.name=dora", "-c", "user.email=dora@x", "-c", "commit.gpgsign=false"}, args...)...)
		c.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+when, "GIT_COMMITTER_DATE="+when)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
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

// merged makes v1 at path at 10:00 and merges two edits of it: "site" changes
// Impact at 10:01, "clone" changes Description at the time clone.
func merged(t *testing.T, r *gitrepo.Repo, path, clone string) {
	t.Helper()
	git := dated(t, r)
	impact := func(s string) string { return strings.Replace(s, "Bad.", "From the website.", 1) }
	description := func(s string) string { return strings.Replace(s, "Old text.", "From the clone.", 1) }
	put(t, r, path, v1)
	git("10:00", "add", "-A")
	git("10:00", "commit", "-qm", "create")
	put(t, r, path, impact(v1))
	git("10:01", "commit", "-qam", "site")
	git(clone, "checkout", "-q", "-b", "side", "HEAD~1")
	put(t, r, path, description(v1))
	git(clone, "commit", "-qam", "clone")
	git("10:03", "checkout", "-q", "-")
	git("10:03", "merge", "-q", "-s", "ours", "--no-commit", "--no-ff", "side")
	put(t, r, path, impact(description(v1)))
	git("10:03", "commit", "-qam", "merge")
}

// git lists the commits of both sides of a merge by date, and not the merge:
// each is compared with its own parent, not with the row below it.
func TestAMergeIsComparedWithTheParents(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const path = "findings/F-001-x/finding.md"
	merged(t, r, path, "10:02")

	vs, err := Versions(r, path)
	if err != nil || len(vs) != 3 || vs[0].Subject != "clone" || vs[1].Subject != "site" || vs[2].Subject != "create" {
		t.Fatalf("versions %+v, %v", vs, err)
	}
	if string(vs[0].Parent) != v1 || string(vs[1].Parent) != v1 || vs[2].Parent != nil {
		t.Errorf("parents %q, %q, %q", vs[0].Parent, vs[1].Parent, vs[2].Parent)
	}
	if c := Changed(vs, 0); !slices.Equal(c, []string{"Description"}) {
		t.Errorf("the clone's commit changed %q", c)
	}
	if c := Changed(vs, 1); !slices.Equal(c, []string{"Impact"}) {
		t.Errorf("the website's commit changed %q", c)
	}
}

// A clone whose clock is behind dates its commit before the one that made the
// file. That one is the last row all the same: it made the file, and nothing
// is compared with a commit after it.
func TestACloneWithAClockBehind(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const path = "findings/F-001-x/finding.md"
	merged(t, r, path, "09:58")
	vs, err := Versions(r, path)
	if err != nil || len(vs) != 3 || vs[0].Subject != "site" || vs[1].Subject != "clone" || vs[2].Subject != "create" {
		t.Fatalf("versions %+v, %v", vs, err)
	}
	if string(vs[1].Parent) != v1 || vs[2].Parent != nil {
		t.Errorf("parents %q, %q", vs[1].Parent, vs[2].Parent)
	}
	if c := Changed(vs, 1); !slices.Equal(c, []string{"Description"}) {
		t.Errorf("the clone's commit changed %q", c)
	}
}

// When both sides of a merge made the file, neither's parent has it: the
// newer one is compared with the row below it.
func TestBothSidesMadeTheFile(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const path = "findings/F-001-x/finding.md"
	git := dated(t, r)
	put(t, r, "other.txt", "x")
	git("10:00", "add", "-A")
	git("10:00", "commit", "-qm", "before")
	git("10:01", "checkout", "-q", "-b", "side")
	put(t, r, path, v1)
	git("10:01", "add", "-A")
	git("10:01", "commit", "-qm", "clone")
	git("10:02", "checkout", "-q", "-")
	put(t, r, path, v2)
	git("10:02", "add", "-A")
	git("10:02", "commit", "-qm", "site")
	git("10:03", "merge", "-q", "-s", "ours", "--no-ff", "-m", "merge", "side")
	vs, err := Versions(r, path)
	if err != nil || len(vs) != 2 || vs[0].Subject != "site" || vs[1].Subject != "clone" {
		t.Fatalf("versions %+v, %v", vs, err)
	}
	if string(vs[0].Parent) != v1 || vs[1].Parent != nil {
		t.Errorf("parents %q, %q", vs[0].Parent, vs[1].Parent)
	}
}

// A commit that renames the folder is compared with the file under its old
// name.
func TestParentOfARenamedFile(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const was, path = "findings/F-001-x/finding.md", "findings/F-001-y/finding.md"
	write(t, r, was, v1, alice, "create")
	if err := os.Rename(filepath.Join(r.Dir, "findings/F-001-x"), filepath.Join(r.Dir, "findings/F-001-y")); err != nil {
		t.Fatal(err)
	}
	renamed := strings.Replace(v1, "Bad.", "Worse.", 1)
	if err := os.WriteFile(filepath.Join(r.Dir, path), []byte(renamed), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{was, path}, "rename", alice); err != nil {
		t.Fatal(err)
	}
	write(t, r, path, v2, alice, "edit")
	vs, err := Versions(r, path)
	if err != nil || len(vs) != 3 {
		t.Fatalf("versions %+v, %v", vs, err)
	}
	if string(vs[0].Parent) != renamed || string(vs[1].Parent) != v1 || vs[2].Parent != nil {
		t.Errorf("parents %q, %q, %q", vs[0].Parent, vs[1].Parent, vs[2].Parent)
	}
	if c := Changed(vs, 1); !slices.Equal(c, []string{"Impact"}) {
		t.Errorf("the rename changed %q", c)
	}
}

// commits is a repository with one commit for each entry, a minute apart: a
// file is written (who wrote the finding is in its text) or, with no text,
// deleted.
func commits(t *testing.T, es ...[3]string) *gitrepo.Repo {
	t.Helper()
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git := dated(t, r)
	for i, e := range es {
		subject, path, text := e[0], e[1], e[2]
		if text == "" {
			err = os.Remove(filepath.Join(r.Dir, path))
		} else {
			put(t, r, path, text)
		}
		if err != nil {
			t.Fatal(err)
		}
		at := fmt.Sprintf("10:%02d", i)
		git(at, "add", "-A")
		git(at, "commit", "-qm", subject)
	}
	return r
}

// subjects are the commits of a history, newest first.
func subjects(vs []Version) string {
	var s []string
	for _, v := range vs {
		s = append(s, v.Subject)
	}
	return strings.Join(s, ", ")
}

// by is a finding of author with text as its Impact.
func by(author, id, title, text string) string {
	return "---\nid: " + id + "\ntitle: " + title + "\nauthor: " + author + "\n---\n\n## Description\n\nThe form.\n\n## Impact\n\n" + text + "\n"
}

// A finding that was deleted and put back is the same one: its history goes
// on, and who put the text back changed nothing of it. So is one that a
// commit deletes and a later one adds under another folder name.
func TestDeletedAndPutBack(t *testing.T) {
	const path, other = "findings/F-001-x/finding.md", "findings/F-001-y/finding.md"
	first, second := by("alice", "F-001", "X", "One."), by("alice", "F-001", "X", "Two.")
	r := commits(t, [3]string{"create", path, first}, [3]string{"edit", path, second}, [3]string{"delete", path, ""}, [3]string{"revert", path, second})
	vs, err := Versions(r, path)
	if err != nil || subjects(vs) != "revert, delete, edit, create" {
		t.Fatalf("%s, %v", subjects(vs), err)
	}
	if string(vs[0].Parent) != second || vs[1].Raw != nil || string(vs[1].Parent) != second {
		t.Errorf("the revert's parent %q, the deletion's texts %q, %q", vs[0].Parent, vs[1].Raw, vs[1].Parent)
	}
	for i, want := range [][]string{nil, nil, {"Impact"}, nil} {
		if got := Changed(vs, i); !slices.Equal(got, want) {
			t.Errorf("%s changed %q", vs[i].Subject, got)
		}
	}

	r = commits(t, [3]string{"create", path, first}, [3]string{"edit", path, second}, [3]string{"delete", path, ""}, [3]string{"note", "other.txt", "x"},
		[3]string{"add", other, by("alice", "F-001", "Y", "Two.")}, [3]string{"later", other, by("alice", "F-001", "Y", "Three.")})
	vs, err = Versions(r, other)
	if err != nil || subjects(vs) != "later, add, delete, edit, create" {
		t.Fatalf("under another name: %s, %v", subjects(vs), err)
	}
	if got := Changed(vs, 1); !slices.Equal(got, []string{"the title"}) || string(vs[1].Parent) != second || string(vs[4].Raw) != first {
		t.Errorf("under another name: changed %q, from %q, first %q", got, vs[1].Parent, vs[4].Raw)
	}
}

// Another finding that had the folder, or the number, before is not this
// one's history.
func TestAnotherFindingBefore(t *testing.T) {
	const path, other = "findings/F-005-x/finding.md", "findings/F-005-y/finding.md"
	hers, his := by("alice", "F-005", "X", "Dropped."), by("bob", "F-005", "X", "")
	for name, r := range map[string]*gitrepo.Repo{
		"the folder": commits(t, [3]string{"create", path, hers}, [3]string{"drop", path, ""}, [3]string{"his", path, his}, [3]string{"edit", path, by("bob", "F-005", "X", "Bad.")}),
		"the number": commits(t, [3]string{"create", other, hers}, [3]string{"drop", other, ""}, [3]string{"his", path, his}, [3]string{"edit", path, by("bob", "F-005", "X", "Bad.")}),
		// a finding made from the same headings, as the website makes them
		"one like it": commits(t, [3]string{"create", "findings/F-004-z/finding.md", by("alice", "F-004", "Z", "")}, [3]string{"his", path, his}, [3]string{"edit", path, by("bob", "F-005", "X", "Bad.")}),
	} {
		vs, err := Versions(r, path)
		if err != nil || subjects(vs) != "edit, his" {
			t.Errorf("%s: %s, %v", name, subjects(vs), err)
		} else if vs[1].Parent != nil {
			t.Errorf("%s: made from %q", name, vs[1].Parent)
		}
	}

	// dropped on one side of a merge, made on the other
	r := commits(t, [3]string{"before", "other.txt", "x"})
	git := dated(t, r)
	git("10:01", "checkout", "-q", "-b", "side")
	put(t, r, path, hers)
	git("10:02", "add", "-A")
	git("10:02", "commit", "-qm", "create")
	git("10:04", "rm", "-q", path)
	git("10:04", "commit", "-qm", "drop")
	git("10:04", "checkout", "-q", "-")
	put(t, r, path, his)
	git("10:03", "add", "-A")
	git("10:03", "commit", "-qm", "his")
	git("10:05", "merge", "-q", "--no-ff", "-m", "merge", "side")
	vs, err := Versions(r, path)
	if err != nil || subjects(vs) != "his" || vs[0].Parent != nil {
		t.Errorf("beside a merge: %s, %v", subjects(vs), err)
	}
}

// A side line can copy a finding's text to its path and be merged without a
// trace in the text. Git may go on with the file the copy came from; none of
// the finding's own commits is missing for it.
func TestACopyHidesNoCommit(t *testing.T) {
	const path, other = "findings/F-005-x/finding.md", "findings/F-009-z/finding.md"
	first, second := by("bob", "F-005", "X", "One."), by("bob", "F-005", "X", "Two.")
	r := commits(t, [3]string{"before", "other.txt", "x"}, [3]string{"create", path, first}, [3]string{"edit", path, second})
	git := dated(t, r)
	git("10:10", "checkout", "-q", "-b", "side", "HEAD~2")
	put(t, r, other, by("pen", "F-009", "X", "Two."))
	git("10:10", "add", "-A")
	git("10:10", "commit", "-qm", "seed")
	put(t, r, path, by("pen", "F-005", "X", "Two."))
	git("10:11", "add", "-A")
	git("10:11", "commit", "-qm", "copy")
	git("10:12", "checkout", "-q", "-")
	git("10:12", "merge", "-q", "-s", "ours", "-m", "merge", "side")
	vs, err := Versions(r, path)
	if err != nil || subjects(vs) != "copy, edit, create" {
		t.Fatalf("%s, %v", subjects(vs), err)
	}
	if string(vs[1].Raw) != second || string(vs[1].Parent) != first || string(vs[2].Raw) != first || vs[2].Parent != nil {
		t.Errorf("the edit %q from %q, the first %q from %q", vs[1].Raw, vs[1].Parent, vs[2].Raw, vs[2].Parent)
	}
}

// A push can hold a file of any number of headings: what changed in it is
// found without reading the file once for each.
func TestManyHeadings(t *testing.T) {
	file := func(prefix string) []byte {
		var b strings.Builder
		for i := range 30000 {
			fmt.Fprintf(&b, "## %s%d\n\nx\n\n", prefix, i)
		}
		return []byte(by("alice", "F-001", "X", b.String()))
	}
	start := time.Now()
	if got := len(Parts(file("a"), file("b"))); got != 60000 {
		t.Errorf("%d parts", got)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("it took %v", d)
	}
}

// A push can make and delete a finding many times: the next one in the folder
// has its own history all the same, and one moved as often does not start
// git for each move.
func TestManyDeletions(t *testing.T) {
	const path = "findings/F-005-x/finding.md"
	var dropped, moved [][3]string
	for i := range maxDeletions + 5 {
		n := strconv.Itoa(i)
		dropped = append(dropped, [3]string{"create " + n, path, by("alice", "F-005", "X", "Dropped "+n)}, [3]string{"drop " + n, path, ""})
		at := "findings/F-005-" + n + "/finding.md"
		moved = append(moved, [3]string{"add " + n, at, by("bob", "F-005", "X", "Bad.")}, [3]string{"move " + n, at, ""})
	}
	made := [3]string{"his", path, by("bob", "F-005", "X", "Bad.")}
	vs, err := Versions(commits(t, append(dropped, made)...), path)
	if err != nil || subjects(vs) != "his" {
		t.Errorf("%s, %v", subjects(vs), err)
	}
	vs, err = Versions(commits(t, append(moved, made)...), path)
	if err != nil || len(vs) != 1+2*maxDeletions || vs[len(vs)-1].Subject != "add 5" {
		t.Errorf("moved: %d versions, %s, %v", len(vs), subjects(vs), err)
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
	if want := int64(len(v1) + len(v2) + 3*(versionCost+len("alice")+len("F-001: edit"))); size != want {
		t.Errorf("size %d, want %d", size, want)
	}
}

// A pushed commit's message can be as long as its author likes: the subject
// counts in a cache, and the rest of the log is not kept with it.
func TestALongCommitMessageCounts(t *testing.T) {
	r, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const path, subject, trailer = "findings/F-001-x/finding.md", 1 << 20, 8 << 20
	msg := filepath.Join(t.TempDir(), "msg")
	if err := os.WriteFile(msg, []byte(strings.Repeat("s", subject)+"\n\n"+gitrepo.ViaKey+": "+strings.Repeat("v", trailer)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	put(t, r, path, v1)
	git := dated(t, r)
	git("10:00", "add", "-A")
	git("10:00", "commit", "-q", "-F", msg)
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	vs, size, err := read(r, path)
	if err != nil || len(vs) != 1 || len(vs[0].Subject) != subject {
		t.Fatalf("%d versions, %v", len(vs), err)
	}
	if size < subject {
		t.Errorf("a subject of %d bytes counts as %d", subject, size)
	}
	if held := heap() - before; held > size+trailer/2 {
		t.Errorf("%d bytes are kept, %d are counted", held, size)
	}
	runtime.KeepAlive(vs)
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

// The caches of the website and of MCP come from NewCache: 64 MB each, as the
// changelog says.
func TestNewCacheHasTheBudget(t *testing.T) {
	c := NewCache(8)
	for _, key := range []string{"a", "b", "c"} {
		c.c.Add(key, cached{size: 30 << 20})
	}
	if n, b := c.c.Len(), c.c.Bytes(); n != 2 || b > 64<<20 {
		t.Errorf("%d histories of %d bytes kept", n, b)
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

// A retest result is a part of its own, not one of the unknown keys.
func TestPartsRetestResult(t *testing.T) {
	v := func(key string) []byte {
		return []byte("---\nid: F-001\ntitle: SQLi\n" + key + "---\n\n## Impact\n\nBad.\n")
	}
	for _, c := range [][2]string{{"", "retest_result: fixed\n"}, {"retest_result: fixed\n", "retest_result: not_fixed\n"}, {"retest_result: fixed\n", ""}} {
		if got := strings.Join(Parts(v(c[0]), v(c[1])), ", "); got != "retest result" {
			t.Errorf("%q to %q: parts %q", c[0], c[1], got)
		}
	}
}

func TestPartsCoAuthors(t *testing.T) {
	v := func(key string) []byte {
		return []byte("---\nid: F-001\ntitle: SQLi\n" + key + "---\n\n## Impact\n\nBad.\n")
	}
	for _, c := range []struct{ before, after, want string }{
		{"", "co_authors: [bob]\n", "co-authors"},
		{"co_authors: [bob]\n", "co_authors: [bob, eve]\n", "co-authors"},
		{"co_authors: {a: b}\n", "", "co-authors"},
		{"", "co_authors: [bob]\ndetails: {Location: /a}\nassets: [{host: a.example}]\n", "details, co-authors, assets"},
		{"", "found_by: [bob]\n", "found by"},
		{"author: alice\n", "author: bob\nfound_by: [alice]\n", "the author, found by"}, // handed over
	} {
		if got := strings.Join(Parts(v(c.before), v(c.after)), ", "); got != c.want {
			t.Errorf("%q to %q: parts %q, want %q", c.before, c.after, got, c.want)
		}
	}
}

// The references have the name of their panel, whatever a file has there.
func TestPartsClassification(t *testing.T) {
	v := func(key string) []byte {
		return []byte("---\nid: F-001\ntitle: SQLi\n" + key + "---\n\n## Impact\n\nBad.\n")
	}
	for _, c := range []struct{ before, after, want string }{
		{"", "references: [CWE-89]\n", "classification"},
		{"references: [CWE-89]\n", "references: [CWE-89, CWE-79]\n", "classification"},
		{"references: see below\n", "references: [CWE-89]\n", "classification"},
		{"references: 89\n", "references: \"89\"\n", "classification"},
		{"references: [CWE-89]\n", "", "classification"},
		{"references: [CWE-89]\n", "details:\n    Location: /login\nreferences: [CWE-79]\n", "details, classification"},
		{"", "retest_result: fixed\nreferences: [CWE-79]\n", "classification, retest result"},
		{"references: [CWE-89]\n", "references:\n    - CWE-89\n", "details"}, // only the layout
	} {
		if got := strings.Join(Parts(v(c.before), v(c.after)), ", "); got != c.want {
			t.Errorf("%q to %q: parts %q, want %q", c.before, c.after, got, c.want)
		}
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

// A commit in the middle of a push may leave a file that does not parse. It
// has no sections to compare, so neither it nor the commit that repairs it is
// said to change one. A side without a file is another thing.
func TestPartsUnparsable(t *testing.T) {
	for name, broken := range map[string]string{
		"no front matter":     "## Impact\n\nBad.\n",
		"no end":              strings.Replace(v1, "\n---\n\n", "\n\n", 1),
		"not YAML":            strings.Replace(v1, "id: F-001", "id: [", 1),
		"nothing in the file": "",
	} {
		if got := Parts([]byte(v1), []byte(broken)); got != nil {
			t.Errorf("%s, broken: %q", name, got)
		}
		if got := Parts([]byte(broken), []byte(v1)); got != nil {
			t.Errorf("%s, repaired: %q", name, got)
		}
		if got := Parts(nil, []byte(broken)); got != nil {
			t.Errorf("%s, the first version: %q", name, got)
		}
	}
	const all = "details, Description, Impact"
	if got := strings.Join(Parts(nil, []byte(v1)), ", "); got != all {
		t.Errorf("made: %q", got)
	}
	if got := strings.Join(Parts([]byte(v1), nil), ", "); got != all {
		t.Errorf("deleted: %q", got)
	}
}

// The diff of such a commit is of the whole file: the lines its author
// changed, and not every section removed or written by them.
func TestChangesUnparsable(t *testing.T) {
	count := func(what, before, after string, removed, added int) {
		t.Helper()
		cs := Changes([]byte(before), []byte(after))
		if len(cs) != 1 || cs[0].Name != WholeFile || cs[0].Removed != removed || cs[0].Added != added {
			t.Errorf("%s: %+v", what, cs)
		}
	}
	broken := strings.TrimPrefix(v1, "---\n")
	count("broken", v1, broken, 1, 0)
	count("repaired", broken, v1, 0, 1)
	count("repaired, with CRLF", broken, strings.ReplaceAll(v1, "\n", "\r\n"), 0, 1)
	if cs := Changes(nil, []byte(broken)); len(cs) != 1 || cs[0].Name != WholeFile || cs[0].Removed != 0 {
		t.Errorf("the first version: %+v", cs)
	}
}

// A code fence that is not closed takes the headings after it for code, and
// of a section that is there twice only the first is read. Such a commit and
// the one that repairs it are shown as one that does not parse.
func TestUnclearSections(t *testing.T) {
	for name, c := range map[string]struct {
		text  string
		lines int
	}{
		"an open fence":                 {strings.Replace(v1, "Old text.\n", "Old text.\n```\ncode\n", 1), 2},
		"an open fence before them all": {strings.Replace(v1, "## Description\n", "```\n## Description\n", 1), 1},
		"a section twice":               {strings.Replace(v1, "## Description\n", "## Impact\n\nCopy.\n\n## Description\n", 1), 4},
	} {
		if got := Parts([]byte(v1), []byte(c.text)); got != nil {
			t.Errorf("%s: %q", name, got)
		}
		if got := Parts([]byte(c.text), []byte(v1)); got != nil {
			t.Errorf("%s, repaired: %q", name, got)
		}
		if cs := Changes([]byte(v1), []byte(c.text)); len(cs) != 1 || cs[0].Name != WholeFile || cs[0].Added != c.lines || cs[0].Removed != 0 {
			t.Errorf("%s: %+v", name, cs)
		}
		// the front matter is read all the same, and an edit of it named
		sev := strings.Replace(c.text, "title: SQLi\n", "title: SQLi\nseverity: high\n", 1)
		if got := Parts([]byte(c.text), []byte(sev)); !slices.Equal(got, []string{"severity"}) {
			t.Errorf("%s, the severity: %q", name, got)
		}
	}
	// a fence closed by one of another section hides what is between
	fenced := strings.Replace(v1, "Bad.\n", "```http\nGET /\n```\n", 1)
	if got := Parts([]byte(fenced), []byte(strings.Replace(fenced, "Old text.\n", "```\nOld text.\n", 1))); got != nil {
		t.Errorf("a fence closed by the next section's: %q", got)
	}
	// an open fence at the end hides nothing, and a heading in a closed one is
	// text
	if got := Parts([]byte(v1), []byte(v1+"```\ncode\n")); !slices.Equal(got, []string{"Impact"}) {
		t.Errorf("an open fence in the last section: %q", got)
	}
	code := strings.Replace(v1, "Old text.\n", "```\n## Impact\n```\n", 1)
	if got := Parts([]byte(v1), []byte(code)); !slices.Equal(got, []string{"Description"}) {
		t.Errorf("a heading in a code block: %q", got)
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

// Of a text too long to compare line by line only what lies between the first
// and the last change shows as all removed and all added.
func TestDiffLongText(t *testing.T) {
	long := strings.Repeat("same\n", 3000)
	changes := func(a, b string) (out []Line) {
		t.Helper()
		ls := Diff(a, b)
		var was, is []string
		for _, l := range ls {
			if l.Op != '+' {
				was = append(was, l.Text)
			}
			if l.Op != '-' {
				is = append(is, l.Text)
			}
			if l.Op != ' ' {
				out = append(out, l)
			}
		}
		if strings.Join(was, "\n") != a || strings.Join(is, "\n") != b {
			t.Error("the lines are not the two texts")
		}
		return out
	}
	if got := changes(long+"old\n"+long+"end", long+"new\n"+long+"end"); !slices.Equal(got, []Line{{Op: '-', Old: 3001, Text: "old"}, {Op: '+', New: 3001, Text: "new"}}) {
		t.Errorf("a line in the middle: %d changed lines", len(got))
	}
	if got := changes(long+"end", long+"new\nend"); !slices.Equal(got, []Line{{Op: '+', New: 3001, Text: "new"}}) {
		t.Errorf("a new line: %d changed lines", len(got))
	}
	if got := changes(long+"end", long+"same\nend"); len(got) != 1 || got[0].Op != '+' {
		t.Errorf("one more of the same: %d changed lines", len(got))
	}
	if got := changes("a\n"+long+"b", "c\n"+long+"d"); len(got) != 2*3002 || got[0].Op != '-' || got[3002].Op != '+' {
		t.Errorf("the first and the last line: %d changed lines", len(got))
	}
}
