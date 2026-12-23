package gitrepo

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The history is read with NUL between its fields: an author name or a
// subject with the control characters the old format split on (0x1e, 0x1f)
// neither drops a commit nor makes a second one, and a file name is taken
// as git has it (a quote, a space at its end), also across a rename.
func TestLogTakesAnyNameAndSubject(t *testing.T) {
	dir := t.TempDir()
	r, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	commit := func(a Author, msg string, files ...string) string {
		t.Helper()
		if err := r.Commit(files, msg, a); err != nil {
			t.Fatal(err)
		}
		h, err := r.Head()
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	alice := Author{Name: "alice", Email: "alice@yars.local"}
	const (
		oddName    = "a\x1fb"
		oddSubject = "one\x1etwo\x1fx\x1fy\x1fz"
		quoted     = `d/q"uote.txt`
		spaced     = "d/trail "
	)
	long := "line one\nline two is long enough for git to see the same file after a rename\nline three\nline four\n"
	write("d/a.txt", long)
	h1 := commit(Author{Name: oddName, Email: "odd@yars.local"}, "first", "d/a.txt")
	write("d/a.txt", long+"more\n")
	write(quoted, "q")
	h2 := commit(alice, oddSubject, "d/a.txt", quoted)
	write(spaced, "s")
	h3 := commit(alice, "third", spaced)
	// a rename, made with git itself
	for _, args := range [][]string{{"mv", "d/a.txt", "d/b.txt"}, {"-c", "user.name=alice", "-c", "user.email=alice@yars.local", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "rename"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	h4, _ := r.Head()

	es, err := r.LogDir("d")
	if err != nil {
		t.Fatal(err)
	}
	want := []LogEntry{
		{Hash: h4, Author: "alice", Subject: "rename", Paths: []string{"d/b.txt"}},
		{Hash: h3, Author: "alice", Subject: "third", Paths: []string{spaced}},
		{Hash: h2, Author: "alice", Subject: oddSubject, Paths: []string{"d/a.txt", quoted}},
		{Hash: h1, Author: oddName, Subject: "first", Paths: []string{"d/a.txt"}},
	}
	check := func(what string, es, want []LogEntry) {
		t.Helper()
		if len(es) != len(want) {
			t.Fatalf("%s: %d entries, want %d: %+v", what, len(es), len(want), es)
		}
		for i, w := range want {
			e := es[i]
			if e.Hash != w.Hash || e.Author != w.Author || e.Subject != w.Subject || !slices.Equal(e.Paths, w.Paths) || e.Path != w.Paths[0] || e.Time.IsZero() {
				t.Errorf("%s entry %d: %+v\nwant %+v", what, i, e, w)
			}
		}
	}
	check("LogDir", es, want)

	// one file, followed across its rename: the old path in the old commits
	es, err = r.LogFollow("d/b.txt")
	if err != nil {
		t.Fatal(err)
	}
	check("LogFollow", es, []LogEntry{
		{Hash: h4, Author: "alice", Subject: "rename", Paths: []string{"d/b.txt"}},
		{Hash: h2, Author: "alice", Subject: oddSubject, Paths: []string{"d/a.txt"}},
		{Hash: h1, Author: oddName, Subject: "first", Paths: []string{"d/a.txt"}},
	})

	// a commit that touched nothing under the path is not listed, and one
	// without files does not shift the entries after it
	if out, err := exec.Command("git", "-C", dir, "-c", "user.name=alice", "-c", "user.email=alice@yars.local", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "empty").CombinedOutput(); err != nil {
		t.Fatalf("empty commit: %v %s", err, out)
	}
	if es, err = r.LogDir("d"); err != nil {
		t.Fatal(err)
	}
	check("LogDir after an empty commit", es, want)
}

// The last deletion of a file by its name's pattern: up to the commit asked
// for, also on a side that a merge brought in, and not a rename.
func TestLastDeletion(t *testing.T) {
	dir := t.TempDir()
	r, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=alice", "-c", "user.email=alice@yars.local", "-c", "commit.gpgsign=false"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	add := func(name, text string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", name)
		git("commit", "-qm", "add "+name)
		return git("rev-parse", "HEAD")
	}
	want := func(what, rev, hash, path string) {
		t.Helper()
		d, err := r.LastDeletion(rev, "d/a/f.txt", "d/a-*/f.txt")
		switch {
		case err != nil:
			t.Errorf("%s: %v", what, err)
		case hash == "" && d != nil || hash != "" && (d == nil || d.Hash != hash || d.Path != path):
			t.Errorf("%s: %+v, want %s %s", what, d, hash, path)
		}
	}
	long := "line one\nline two is long enough for git to see the same file after a rename\nline three\nline four\n"
	made := add("d/a-1/f.txt", long)
	add("d/b-1/f.txt", "another\n")
	git("mv", "d/a-1", "d/a-2")
	git("rm", "-q", "d/b-1/f.txt")
	git("commit", "-qm", "rename")
	want("a rename, and another name", "HEAD", "", "")
	git("switch", "-qc", "side")
	git("rm", "-q", "d/a-2/f.txt")
	git("commit", "-qm", "delete")
	deleted := git("rev-parse", "HEAD")
	git("switch", "-q", "-")
	add("e.txt", "x")
	git("merge", "-q", "--no-ff", "--no-edit", "side")
	want("through a merge", "HEAD", deleted, "d/a-2/f.txt")
	want("the commit itself", deleted, deleted, "d/a-2/f.txt")
	want("before it", made, "", "")
	if _, err := r.LastDeletion("no-such-rev", "d/a/f.txt"); err == nil {
		t.Error("no error for a revision that is not there")
	}
}

// A commit made through an API token ends with the trailer that names its
// number, and the log reads it back; a commit without one has none. Only
// "token #<digits>" counts: a pushed commit's other text names no token.
func TestCommitNamesItsToken(t *testing.T) {
	dir := t.TempDir()
	r, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	body := func() string {
		t.Helper()
		out, err := exec.Command("git", "-C", dir, "log", "-1", "--format=%B").Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	for i, c := range []struct {
		token int64
		want  string
	}{{0, "by hand\n\n"}, {12, "through a token\n\nVia: token #12\n\n"}} {
		name := filepath.Join(dir, "f.txt")
		if err := os.WriteFile(name, []byte{byte('a' + i)}, 0o644); err != nil {
			t.Fatal(err)
		}
		msg, _, _ := strings.Cut(c.want, "\n")
		if err := r.Commit([]string{"f.txt"}, msg, Author{Name: "alice", Email: "alice@yars.local", Token: c.token}); err != nil {
			t.Fatal(err)
		}
		if got := body(); got != c.want {
			t.Errorf("token %d: message %q, want %q", c.token, got, c.want)
		}
	}
	es, err := r.LogFollow("f.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 2 || es[0].Token != 12 || es[0].Subject != "through a token" || es[1].Token != 0 {
		t.Fatalf("%+v", es)
	}
	for v, want := range map[string]int64{"token #7\n": 7, "token #7\ntoken #9\n": 9, "": 0, "token #\n": 0, "token #-1\n": 0, "token #7 and more\n": 0,
		"Token #7\n": 0, "token #99999999999999999999\n": 0} {
		if got := ViaToken(v); got != want {
			t.Errorf("ViaToken(%q) = %d, want %d", v, got, want)
		}
	}
}

// parseLog reads what git log -z --name-only writes for logFormat: a commit
// without names between two with names, and nothing that is no commit.
func TestParseLogShape(t *testing.T) {
	h := func(c string) string { return c + "0123456789abcdef0123456789abcdef0123456" }
	out := "\x00" + h("a") + "\x001700000003\x00al\x00s3\x00token #12\n\x00\x00\nx.txt\x00\ny.txt\x00" +
		"\x00" + h("b") + "\x001700000002\x00al\x00\x00\x00\x00" +
		"\x00" + h("c") + "\x001700000001\x00al\x00s1\x00token #1x\n\x00\x00\n" + h("d") + "\x00"
	es := parseLog(out)
	if len(es) != 3 {
		t.Fatalf("%d entries: %+v", len(es), es)
	}
	if !slices.Equal(es[0].Paths, []string{"x.txt", "\ny.txt"}) || es[0].Subject != "s3" || es[0].Time.Unix() != 1700000003 || es[0].Token != 12 {
		t.Errorf("first %+v", es[0])
	}
	if es[1].Hash != h("b") || es[1].Subject != "" || len(es[1].Paths) != 0 || es[1].Path != "" || es[1].Token != 0 {
		t.Errorf("second %+v", es[1])
	}
	// a file named like a commit id is a file; a trailer that is no number
	// names no token
	if es[2].Hash != h("c") || !slices.Equal(es[2].Paths, []string{h("d")}) || es[2].Token != 0 {
		t.Errorf("third %+v", es[2])
	}
	for _, bad := range []string{"", "junk", "\x00not-hex\x001\x00a\x00s\x00\x00\x00", "\x00" + h("a") + "\x001\x00a\x00s"} {
		if es := parseLog(bad); len(es) != 0 {
			t.Errorf("%q: %+v", bad, es)
		}
	}
}
