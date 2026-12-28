package gitrepo

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/testgit"
)

func lastCommit(t *testing.T, dir string) string {
	t.Helper()
	return testgit.Run(t, dir, "log", "-1", "--format=%an|%ae|%s")
}

func TestCommitAuthor(t *testing.T) {
	dir := t.TempDir()
	r, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{"a.txt"}, "msg", Author{Name: "alice", Email: "alice@yars.local"}); err != nil {
		t.Fatal(err)
	}
	if got := lastCommit(t, dir); got != "alice|alice@yars.local|msg" {
		t.Fatalf("got %q", got)
	}
}

// A removed file that git never had is nothing to commit: the others named with
// it are committed, and without others there is no commit. What git has is
// removed there too.
func TestCommitOfAGoneFileGitNeverHad(t *testing.T) {
	r, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := Author{Name: "a", Email: "a@a"}
	put := func(p, text string) {
		t.Helper()
		full := filepath.Join(r.Dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wantHead := func(when, want string) {
		t.Helper()
		if now, err := r.Head(); err != nil || now != want {
			t.Errorf("%s: HEAD is %q, want %q (%v)", when, now, want, err)
		}
		if out := testgit.Run(t, r.Dir, "status", "--porcelain"); out != "" {
			t.Errorf("%s: the work tree is not clean:\n%s", when, out)
		}
	}
	if err := r.Commit([]string{"left.txt"}, "no commit yet", a); err != nil {
		t.Errorf("before the first commit: %v", err)
	}
	wantHead("before the first commit", "")

	put("kept.txt", "1")
	put("old.txt", "1")
	put("dir/x.txt", "1")
	put("dir/y.txt", "1")
	if err := r.Commit([]string{"kept.txt", "old.txt", "dir"}, "first", a); err != nil {
		t.Fatal(err)
	}
	first, _ := r.Head()
	if err := r.Commit([]string{"left.txt", "gone/left.txt", "a[1].txt"}, "nothing", a); err != nil {
		t.Errorf("alone: %v", err)
	}
	wantHead("alone", first)

	put("staged.txt", "1")
	testgit.Run(t, r.Dir, "add", "staged.txt")
	if err := os.Remove(filepath.Join(r.Dir, "staged.txt")); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{"staged.txt"}, "nothing", a); err != nil {
		t.Errorf("staged by a commit that failed: %v", err)
	}
	wantHead("staged by a commit that failed", first)
	if err := r.Commit([]string{"left.txt", "kept.txt", "dir"}, "nothing", a); err != nil {
		t.Errorf("with others that did not change: %v", err)
	}
	wantHead("with others that did not change", first)

	put("kept.txt", "2")
	for _, p := range []string{"old.txt", "dir"} {
		if err := os.RemoveAll(filepath.Join(r.Dir, p)); err != nil {
			t.Fatal(err)
		}
	}
	// a folder counts as had also when a file in it is named too
	if err := r.Commit([]string{"left.txt", "kept.txt", "old.txt", "dir", "dir/x.txt"}, "second", a); err != nil {
		t.Fatalf("with others: %v", err)
	}
	if got := testgit.Run(t, r.Dir, "show", "--format=%s", "--name-status", "HEAD"); got != "second\n\nD\tdir/x.txt\nD\tdir/y.txt\nM\tkept.txt\nD\told.txt" {
		t.Errorf("with others the commit is\n%s", got)
	}
}

// Committing a nested repository's folder records it as a submodule
// pointer (gitlink) at the nested repo's HEAD.
func TestCommitNestedRepoIsGitlink(t *testing.T) {
	main, _ := Init(t.TempDir())
	sub, err := Init(filepath.Join(main.Dir, "engagements", "acme"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(sub.Dir, "engagement.yaml"), []byte("name: A\n"), 0o644)
	if err := sub.Commit([]string{"engagement.yaml"}, "create", Author{Name: "a", Email: "a@a"}); err != nil {
		t.Fatal(err)
	}
	if err := main.Commit([]string{"engagements/acme"}, "add acme", Author{Name: "a", Email: "a@a"}); err != nil {
		t.Fatal(err)
	}
	head, _ := sub.Head()
	if got, _ := main.Gitlink("HEAD", "engagements/acme"); got != head {
		t.Fatalf("gitlink %q want %q", got, head)
	}
	out := testgit.Run(t, main.Dir, "ls-tree", "HEAD", "engagements/acme")
	if !strings.HasPrefix(out, "160000 commit "+head) {
		t.Fatalf("ls-tree %q", out)
	}
	if got, _ := main.Gitlink("HEAD", "engagements/none"); got != "" {
		t.Fatalf("missing gitlink %q", got)
	}
}

// A moved or removed submodule pointer is a change even when .gitmodules
// says ignore = all (as every engagement's entry does).
func TestChangedFilesSeesIgnoredSubmodules(t *testing.T) {
	main, _ := Init(t.TempDir())
	sub, _ := Init(filepath.Join(main.Dir, "engagements", "acme"))
	a := Author{Name: "a", Email: "a@a"}
	os.WriteFile(filepath.Join(sub.Dir, "engagement.yaml"), []byte("name: A\n"), 0o644)
	sub.Commit([]string{"engagement.yaml"}, "1", a)
	os.WriteFile(filepath.Join(main.Dir, ".gitmodules"), []byte("[submodule \"engagements/acme\"]\n\tpath = engagements/acme\n\turl = ../e/acme\n\tignore = all\n"), 0o644)
	if err := main.Commit([]string{".gitmodules", "engagements/acme"}, "add", a); err != nil {
		t.Fatal(err)
	}
	c1, _ := main.Head()
	os.WriteFile(filepath.Join(sub.Dir, "engagement.yaml"), []byte("name: B\n"), 0o644)
	sub.Commit([]string{"engagement.yaml"}, "2", a)
	h2, _ := sub.Head()
	testgit.Run(t, main.Dir, "update-index", "--cacheinfo", "160000,"+h2+",engagements/acme")
	testgit.Run(t, main.Dir, "commit", "-q", "-m", "move")
	c2, _ := main.Head()
	testgit.Run(t, main.Dir, "rm", "-q", "--cached", "engagements/acme")
	testgit.Run(t, main.Dir, "commit", "-q", "-m", "drop")
	c3, _ := main.Head()
	for _, c := range [][2]string{{c1, c2}, {c2, c3}} {
		cs, err := main.ChangedFiles(c[0], c[1])
		if err != nil || len(cs) != 1 || cs[0].Path != "engagements/acme" {
			t.Errorf("%.8s..%.8s: %+v %v", c[0], c[1], cs, err)
		}
	}
}

func TestHeadChanges(t *testing.T) {
	dir := t.TempDir()
	r, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	h0, err := r.Head()
	if err != nil || h0 != "" {
		t.Fatalf("empty head = %q, %v", h0, err)
	}
	a := Author{Name: "a", Email: "a@x"}
	os.WriteFile(filepath.Join(dir, "a"), []byte("1"), 0o644)
	if err := r.Commit([]string{"a"}, "1", a); err != nil {
		t.Fatal(err)
	}
	h1, _ := r.Head()
	os.WriteFile(filepath.Join(dir, "a"), []byte("2"), 0o644)
	if err := r.Commit([]string{"a"}, "2", a); err != nil {
		t.Fatal(err)
	}
	h2, _ := r.Head()
	if h1 == "" || h1 == h2 {
		t.Fatalf("h1=%q h2=%q", h1, h2)
	}
}

// The hooks of the machine are not the server's: a hook that a person set for
// all repositories does not run on its commits.
func TestMachineHooksDoNotRun(t *testing.T) {
	hooks, mark := t.TempDir(), filepath.Join(t.TempDir(), "ran")
	if err := os.WriteFile(filepath.Join(hooks, "pre-commit"), []byte("#!/bin/sh\ntouch "+mark+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	global := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(global, []byte("[core]\n\thooksPath = "+hooks+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", global)
	r, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.Dir, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{"a.txt"}, "1", Author{Name: "a", Email: "a@a"}); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Error("the machine's hook ran")
	}
}

func TestUnsetConfig(t *testing.T) {
	r, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetConfig("receive.denyDeletes", "true"); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time it is not there
		if err := r.UnsetConfig("receive.denyDeletes"); err != nil {
			t.Fatal(err)
		}
	}
	if v, _ := testgit.Try(r.Dir, "config", "--local", "receive.denyDeletes"); v != "" {
		t.Errorf("still %q", v)
	}
	if err := r.UnsetConfig("no-key"); err == nil {
		t.Error("a key git does not take is no error")
	}
}

// Files lists a folder's files at a revision with those of its folders, by
// their names as they are, and not those of a folder whose name only begins
// like it.
func TestFiles(t *testing.T) {
	r, err := Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	put := []string{"findings/F-001-x/ev\u00eddence.png", "findings/F-001-x/finding.md", "findings/F-001-x/shots/1.png", "findings/F-001-xy/finding.md"}
	for _, p := range put {
		full := filepath.Join(r.Dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Commit(put, "1", Author{Name: "a", Email: "a@a"}); err != nil {
		t.Fatal(err)
	}
	got, err := r.Files("HEAD", "findings/F-001-x")
	slices.Sort(got)
	want := slices.Sorted(slices.Values(put[:3]))
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%q %v, want %q", got, err, want)
	}
	if got, err := r.Files("HEAD", "findings/F-002-y"); err != nil || got != nil {
		t.Errorf("a folder that is not there: %q %v", got, err)
	}
}

func TestOpenNonRepo(t *testing.T) {
	if _, err := Open(t.TempDir()); err == nil {
		t.Fatal("expected error")
	}
}

// A git command that hangs is stopped after Timeout, even when the process
// it started (a hook, here a sleep) still holds its output open.
func TestRunTimesOut(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	old := Timeout
	Timeout = 200 * time.Millisecond
	t.Cleanup(func() { Timeout = old })
	start := time.Now()
	err := (&Repo{Dir: t.TempDir()}).SetConfig("a.b", "c")
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("returned after %s", took)
	}
	if err == nil || !strings.Contains(err.Error(), "timed out after 200ms") {
		t.Fatalf("err %v", err)
	}
}

// Fsck reads every object, which takes long on a big repository: it is
// bounded by FsckTimeout, not by Timeout.
func TestFsckOutlivesTimeout(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\nsleep 0.6\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	old := Timeout
	Timeout = 200 * time.Millisecond
	t.Cleanup(func() { Timeout = old })
	if err := (&Repo{Dir: t.TempDir()}).Fsck(); err != nil {
		t.Fatalf("fsck cut by the command timeout: %v", err)
	}
}

// Fsck passes a sound repository and fails one that lost an object.
func TestFsck(t *testing.T) {
	dir := t.TempDir()
	r, err := Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{"a.txt"}, "msg", Author{Name: "alice", Email: "alice@yars.local"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Fsck(); err != nil {
		t.Fatalf("a sound repository: %v", err)
	}
	blob := testgit.Run(t, dir, "rev-parse", "HEAD:a.txt")
	if err := os.Remove(filepath.Join(dir, ".git", "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	// git fsck says what is wrong on stdout: the error carries it
	if err := r.Fsck(); err == nil || !strings.Contains(err.Error(), "missing blob "+blob) {
		t.Fatalf("a repository without a blob: %v", err)
	}
}
