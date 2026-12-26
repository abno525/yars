package gitserve

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abno525/yars/internal/gitrepo"
)

func put(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// cleanFixture is a main repository with the engagement acme, which holds
// one committed finding.
func cleanFixture(t *testing.T) (main *gitrepo.Repo, eng string) {
	t.Helper()
	main, err := gitrepo.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	eng = filepath.Join(main.Dir, "engagements", "acme")
	er, err := gitrepo.Init(eng)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(eng, "engagement.yaml"), "id: acme\n")
	put(t, filepath.Join(eng, "findings", "F-001-x", "finding.md"), "---\nid: F-001\n---\n\n## Description\n\nreal\n")
	if err := er.Commit([]string{"engagement.yaml", "findings"}, "start", gitrepo.Author{Name: "a", Email: "a@x"}); err != nil {
		t.Fatal(err)
	}
	return main, eng
}

// A stop between a file's write and its commit leaves files no commit
// holds, and every page would read them as real. The start removes them
// from each engagement's findings folder, also when a git ignore rule of
// the service account matches them, and nothing else: not the main
// repository's own untracked files, not what is committed.
func TestCleanLeftovers(t *testing.T) {
	main, eng := cleanFixture(t)
	excl := filepath.Join(t.TempDir(), "ignore")
	put(t, excl, "*.png\n")
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "core.excludesFile")
	t.Setenv("GIT_CONFIG_VALUE_0", excl)

	tracked := filepath.Join(eng, "findings", "F-001-x", "finding.md")
	before, _ := os.ReadFile(tracked)
	gone := []string{
		filepath.Join(eng, "findings", "F-009-y", "finding.md"),
		filepath.Join(eng, "findings", "F-001-x", "attachments", "new.png"),
	}
	kept := []string{
		filepath.Join(main.Dir, ".yars", "yars.db"),
		filepath.Join(main.Dir, "secret.key"),
		filepath.Join(main.Dir, "findings", "stray.md"), // the main repository is never cleaned
		filepath.Join(eng, "notes.txt"),                 // nor an engagement outside findings/
	}
	for _, p := range append(append([]string{}, gone...), kept...) {
		put(t, p, "x")
	}
	got, err := CleanLeftovers(main)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Eng != "acme" || got[0].N != 2 {
		t.Fatalf("cleaned %+v", got)
	}
	for _, p := range gone {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s is still there", p)
		}
	}
	for _, p := range kept {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed", p)
		}
	}
	if after, _ := os.ReadFile(tracked); string(after) != string(before) {
		t.Fatalf("the committed finding changed:\n%s", after)
	}
	if out := gitCmd(t, eng, "status", "--porcelain", "--ignored", "--", "findings"); out != "" {
		t.Fatalf("findings not clean:\n%s", out)
	}
	// nothing left: nothing reported
	if got, err := CleanLeftovers(main); err != nil || len(got) != 0 {
		t.Fatalf("second run %+v %v", got, err)
	}
}

// An empty folder is not a leftover file: a new engagement's findings
// folder (git holds no empty folder) and an empty folder inside a finding
// are not reported. Files next to them still are, and only the files count.
func TestCleanLeftoversCountsFilesOnly(t *testing.T) {
	main, eng := cleanFixture(t)
	if err := os.MkdirAll(filepath.Join(eng, "findings", "F-001-x", "attachments"), 0o700); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(main.Dir, "engagements", "fresh")
	fr, err := gitrepo.Init(fresh)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(fresh, "engagement.yaml"), "id: fresh\n")
	if err := fr.Commit([]string{"engagement.yaml"}, "start", gitrepo.Author{Name: "a", Email: "a@x"}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(fresh, "findings"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := CleanLeftovers(main); err != nil || len(got) != 0 {
		t.Fatalf("empty folders reported: %+v %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(eng, "findings", "F-001-x", "finding.md")); err != nil {
		t.Fatalf("the committed finding was removed: %v", err)
	}

	// one folder with two files and an empty folder: two files. A nested
	// repository is left, and its file is not counted.
	nested := filepath.Join(fresh, "findings", "nested")
	if _, err := gitrepo.Init(nested); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(nested, "kept.txt"), "x")
	defer func() {
		if _, err := os.Stat(filepath.Join(nested, "kept.txt")); err != nil {
			t.Errorf("the nested repository's file was removed: %v", err)
		}
	}()
	if err := os.MkdirAll(filepath.Join(fresh, "findings", "F-002-empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(fresh, "findings", "F-001-y", "finding.md"), "x")
	put(t, filepath.Join(fresh, "findings", "F-001-y", "attachments", "a.txt"), "x")
	got, err := CleanLeftovers(main)
	if err != nil || len(got) != 1 || got[0].Eng != "fresh" || got[0].N != 2 {
		t.Fatalf("cleaned %+v %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(fresh, "findings", "F-001-y")); !os.IsNotExist(err) {
		t.Fatal("the uncommitted folder is still there")
	}
}

// A changed file that no commit holds, staged or not, is put back at the
// start, in the main repository and in an engagement's.
func TestRestoreTrees(t *testing.T) {
	main, eng := cleanFixture(t)
	cfg := filepath.Join(main.Dir, ".yars", "config.yaml")
	put(t, cfg, "severities: [high]\n")
	if err := main.Commit([]string{".yars/config.yaml"}, "init", gitrepo.Author{Name: "a", Email: "a@x"}); err != nil {
		t.Fatal(err)
	}
	fd := filepath.Join(eng, "findings", "F-001-x", "finding.md")
	want, err := os.ReadFile(fd)
	if err != nil {
		t.Fatal(err)
	}
	put(t, fd, "half a save")
	put(t, cfg, "severities: [x\n")
	gitCmd(t, main.Dir, "add", ".yars/config.yaml")
	gitCmd(t, eng, "add", "findings")
	put(t, filepath.Join(eng, "engagement.yaml"), "not staged\n")
	if err := RestoreTrees(main); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{cfg: "severities: [high]\n", fd: string(want), filepath.Join(eng, "engagement.yaml"): "id: acme\n"} {
		if b, err := os.ReadFile(p); err != nil || string(b) != want {
			t.Errorf("%s: %q %v", p, b, err)
		}
	}
	for _, dir := range []string{main.Dir, eng} {
		if st := gitCmd(t, dir, "status", "--porcelain", "--untracked-files=no"); st != "" {
			t.Errorf("%s is not clean:\n%s", dir, st)
		}
	}
}

// The start removes git's old lock files from the main repository and every
// engagement's, also one without a commit, and reports each with a count;
// what it waits for is named by its engagement.
func TestRemoveStaleLocksOfEveryRepository(t *testing.T) {
	main, eng := cleanFixture(t)
	fresh := filepath.Join(main.Dir, "engagements", "fresh")
	if _, err := gitrepo.Init(fresh); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	for _, dir := range []string{main.Dir, eng, fresh} {
		lock := filepath.Join(dir, ".git", "index.lock")
		put(t, lock, "")
		if err := os.Chtimes(lock, old, old); err != nil {
			t.Fatal(err)
		}
	}
	var waited []string
	got, err := RemoveStaleLocks(main, time.Minute, func(eng string) { waited = append(waited, eng) })
	if want := []Cleaned{{"", 1}, {"acme", 1}, {"fresh", 1}}; err != nil || !slices.Equal(got, want) || len(waited) != 0 {
		t.Fatalf("removed %+v %v, waited for %q", got, err, waited)
	}

	// one made now is waited for; here its git ends meanwhile
	lock := filepath.Join(eng, ".git", "index.lock")
	put(t, lock, "")
	got, err = RemoveStaleLocks(main, time.Minute, func(eng string) {
		waited = append(waited, eng)
		os.Remove(lock)
	})
	if err != nil || len(got) != 0 || !slices.Equal(waited, []string{"acme"}) {
		t.Fatalf("removed %+v %v, waited for %q", got, err, waited)
	}
}

// A lock of one repository that cannot be looked at keeps no lock of the
// others from being removed.
func TestRemoveStaleLocksGoesOnToTheNextRepository(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("no folder is closed to this account")
	}
	main, eng := cleanFixture(t)
	closed := filepath.Join(main.Dir, ".git", "refs", "remotes", "mirror")
	if err := os.MkdirAll(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o700) })
	lock, old := filepath.Join(eng, ".git", "index.lock"), time.Now().Add(-time.Hour)
	put(t, lock, "")
	if err := os.Chtimes(lock, old, old); err != nil {
		t.Fatal(err)
	}
	got, err := RemoveStaleLocks(main, time.Minute, func(eng string) { t.Errorf("waited for %q", eng) })
	if err == nil || !strings.Contains(err.Error(), "mirror") || !slices.Equal(got, []Cleaned{{"acme", 1}}) {
		t.Fatalf("removed %+v %v", got, err)
	}
}

// An engagement repository a stop left without a commit (its files staged
// or not) does not stop the start, and nothing in it is removed: none of it
// is committed, so there is no telling the real from the leftover.
func TestStartStepsLeaveUnbornRepo(t *testing.T) {
	main, _ := cleanFixture(t)
	fresh := filepath.Join(main.Dir, "engagements", "fresh")
	if _, err := gitrepo.Init(fresh); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(fresh, "findings", "F-001-x", "finding.md")
	loose := filepath.Join(fresh, "findings", "F-002-y", "finding.md")
	put(t, filepath.Join(fresh, "engagement.yaml"), "id: fresh\n")
	put(t, staged, "x")
	put(t, loose, "x")
	gitCmd(t, fresh, "add", "engagement.yaml", "findings/F-001-x")
	if err := RestoreTrees(main); err != nil {
		t.Fatalf("the start stops at a repository without a commit: %v", err)
	}
	got, err := CleanLeftovers(main)
	if err != nil || len(got) != 0 {
		t.Fatalf("cleaned %+v %v", got, err)
	}
	for _, p := range []string{staged, loose} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s was removed", p)
		}
	}
}
