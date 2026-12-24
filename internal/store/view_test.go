package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/workflow"
)

// theirs is the engagement alice is not on: no view of hers may name it.
const theirs = "secret-client"

var uAdmin = config.User{Username: "ann", Role: "pentester", IsAdmin: true}

// viewFx is a data folder with the engagements acme (alice's) and theirs,
// and the setting on.
func viewFx(t *testing.T) (*Store, string) {
	t.Helper()
	s, dir := newStore(t)
	for _, id := range []string{"acme", theirs} {
		if err := s.CreateEngagement(Engagement{ID: id, Name: id}, System); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []config.User{uAlice, uBob, uDora, uAdmin} {
		if err := s.DB().AddUser(u); err != nil {
			t.Fatal(err)
		}
	}
	member(t, s, "acme", "alice")
	if err := s.SetHidesEngagements(true, uAdmin); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func member(t *testing.T, s *Store, eng, user string) {
	t.Helper()
	if err := s.DB().AddMembers(eng, user); err != nil {
		t.Fatal(err)
	}
}

// fetchView is what a fetch of u's does: the pointers follow, then the view.
func fetchView(t *testing.T, s *Store, u config.User) *gitrepo.Repo {
	t.Helper()
	if err := s.SyncPointers(); err != nil {
		t.Fatal(err)
	}
	v, err := s.MainView(u, true)
	if err != nil {
		t.Fatal(err)
	}
	if v == nil {
		t.Fatalf("%s gets the main repository", u.Username)
	}
	return v
}

// commitFiles commits files (path: content; a path that ends in .sh is
// executable) in the main repository by hand.
func commitFiles(t *testing.T, s *Store, dir string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := fs.FileMode(0o644)
		if strings.HasSuffix(p, ".sh") {
			mode = 0o755
		}
		if err := os.WriteFile(full, []byte(c), mode); err != nil {
			t.Fatal(err)
		}
		git(t, dir, "add", "-f", "--", p)
	}
	git(t, dir, "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-q", "-m", "settings for "+theirs)
	s.Invalidate("")
}

func addFinding(t *testing.T, s *Store, eng string) {
	t.Helper()
	if _, err := s.CreateFinding(eng, "XSS", alice); err != nil {
		t.Fatal(err)
	}
}

// treeOf is a view's files: "<mode> <id>" by path.
func treeOf(t *testing.T, v *gitrepo.Repo) map[string]string {
	t.Helper()
	es, err := v.Tree("HEAD")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range es {
		out[e.Path] = e.Mode + " " + e.ID
	}
	return out
}

func tipOf(t *testing.T, v *gitrepo.Repo) string {
	t.Helper()
	h, err := gitrepo.ReadHead(v.Dir)
	if err != nil || h == "" {
		t.Fatalf("no tip: %q %v", h, err)
	}
	return h
}

const viewRules = "- id: all\n  target: title\n  regex_forbid: 'x'\n- id: theirs\n  target: title\n  regex_forbid: 'y'\n  engagements: [" + theirs + "]\n"

func TestViewHoldsNoOtherName(t *testing.T) {
	s, dir := viewFx(t)
	commitFiles(t, s, dir, map[string]string{
		".yars/config.yaml":                "severities: [low]\n",
		".yars/rules/r.yaml":               viewRules,
		".yars/rules/upper.YML":            viewRules,
		".yars/rules/typo.yaml":            "- id: typo\n  target: title\n  regex_forbid: 'y'\n  engagement: [" + theirs + "]\n",
		".yars/rules/second.yaml":          "- id: s\n  target: title\n  regex_forbid: 'y'\n---\n" + viewRules,
		".yars/clients/" + theirs + ".md":  "notes\n",
		".yars/users.yaml":                 "alice: hash of " + theirs + "\n",
		".yars/" + theirs + ".yaml":        "x: y\n",
		"notes-" + theirs + ".txt":         "by hand\n",
		"engagements/" + theirs + ".notes": "by hand\n",
	})
	addFinding(t, s, theirs)
	if err := s.SyncPointers(); err != nil {
		t.Fatal(err)
	}
	addFinding(t, s, theirs)
	addFinding(t, s, "acme")
	v := fetchView(t, s, uAlice)
	// the main repository has the name in every one of these places
	if log := git(t, dir, "log", "--format=%s"); strings.Count(log, "engagements: update") != 2 || !strings.Contains(log, theirs) {
		t.Fatalf("the main repository's log:\n%s", log)
	}
	all := git(t, v.Dir, "cat-file", "--batch-all-objects", "--batch")
	if strings.Contains(all, theirs) {
		t.Fatalf("the view names %s:\n%s", theirs, all)
	}
	if !strings.Contains(all, "engagements/acme") || !strings.Contains(all, "id: all") {
		t.Fatalf("the view misses alice's own:\n%s", all)
	}
	tree := treeOf(t, v)
	for _, p := range []string{".yars/users.yaml", ".yars/rules/typo.yaml", ".yars/rules/second.yaml"} {
		if _, ok := tree[p]; ok {
			t.Errorf("%s is in the view", p)
		}
	}
	if _, err := os.Stat(filepath.Join(v.Dir, ".git", "objects", "info", "alternates")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the view reads another repository's objects: %v", err)
	}
}

func TestViewTree(t *testing.T) {
	s, dir := viewFx(t)
	same := []string{".yars/config.yaml", ".yars/rules/check.sh", ".yars/rules/plain.yaml", ".yars/exporters/x.yaml", ".yars/templates/t.md",
		".yars/brands/b.yaml", ".yars/languages/de.yaml", "README.md", ".gitignore", ".gitattributes", "engagements/.gitkeep"}
	files := map[string]string{}
	for _, p := range same {
		files[p] = "# " + p + "\n"
	}
	files["engagements/.gitkeep"] = ""
	commitFiles(t, s, dir, files)
	v := fetchView(t, s, uAlice)
	got := treeOf(t, v)
	main := treeOf(t, s.repo)
	for _, p := range append(same, "engagements/acme") {
		if got[p] == "" || got[p] != main[p] {
			t.Errorf("%s: %q, in the main repository %q", p, got[p], main[p])
		}
	}
	if !strings.HasPrefix(got[".yars/rules/check.sh"], "100755 ") {
		t.Errorf("the script is not executable: %s", got[".yars/rules/check.sh"])
	}
	if gm, err := v.Show("HEAD", ".gitmodules"); err != nil || string(gm) != SubmoduleEntry("acme") {
		t.Errorf(".gitmodules %v:\n%s", err, gm)
	}
	if len(got) != len(same)+2 {
		t.Errorf("%d files in the view, want %d: %v", len(got), len(same)+2, got)
	}
	if err := v.Fsck(); err != nil {
		t.Error(err)
	}
}

func TestViewSkipsOddEntries(t *testing.T) {
	s, dir := viewFx(t)
	commitFiles(t, s, dir, map[string]string{".yars/rules/ok.sh": "#!/bin/sh\n", ".yars/rules/line\nbreak.sh": "x"})
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, ".yars", "rules", "link.yaml")); err != nil {
		t.Skip("no symlinks here")
	}
	git(t, dir, "add", "-f", ".yars/rules/link.yaml")
	git(t, dir, "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-q", "-m", "a link")
	s.Invalidate("")
	tree := treeOf(t, fetchView(t, s, uAlice))
	if tree[".yars/rules/ok.sh"] == "" || tree[".yars/rules/link.yaml"] != "" || tree[".yars/rules/line\nbreak.sh"] != "" {
		t.Fatalf("the view has %v", tree)
	}
}

func TestViewMissingBlob(t *testing.T) {
	for _, p := range []string{".yars/rules/r.yaml", ".yars/rules/check.sh"} {
		s, dir := viewFx(t)
		commitFiles(t, s, dir, map[string]string{p: "# only here\n"})
		id := git(t, dir, "rev-parse", "HEAD:"+p)
		if err := os.Remove(filepath.Join(dir, ".git", "objects", id[:2], id[2:])); err != nil {
			t.Fatal(err)
		}
		v, err := s.MainView(uAlice, true)
		if err == nil || v != nil || !strings.Contains(err.Error(), id) {
			t.Fatalf("%s: %v %v", p, v, err)
		}
		if h, _ := gitrepo.ReadHead(filepath.Join(dir, filepath.FromSlash(viewsDir), viewName("alice"))); h != "" {
			t.Fatalf("%s: a commit without the file: %s", p, h)
		}
	}
}

// A view that is damaged is an error or is made anew; git never climbs up
// from it to the main repository.
func TestViewBroken(t *testing.T) {
	s, dir := viewFx(t)
	v := fetchView(t, s, uAlice)
	head := git(t, dir, "rev-parse", "HEAD")
	objects := filepath.Join(v.Dir, ".git", "objects")
	if err := os.Rename(objects, objects+".away"); err != nil {
		t.Fatal(err)
	}
	addFinding(t, s, "acme")
	for _, refresh := range []bool{true, false} {
		got, err := s.MainView(uAlice, refresh)
		if err == nil || got != nil || !strings.Contains(err.Error(), filepath.Base(v.Dir)) {
			t.Fatalf("refresh %v: %v %v", refresh, got, err)
		}
	}
	if git(t, dir, "rev-parse", "HEAD") != head || git(t, dir, "diff", "--cached", "--name-only") != "" {
		t.Fatal("the main repository changed")
	}
	if _, err := os.Stat(objects + ".away"); err != nil {
		t.Fatalf("the view's history is thrown away: %v", err)
	}

	// no HEAD, or an empty branch file (a power cut): there is no tip
	member(t, s, "acme", "bob")
	for name, damage := range map[string]func(git string) error{
		"no HEAD":         func(git string) error { return os.Remove(filepath.Join(git, "HEAD")) },
		"an empty branch": func(git string) error { return os.WriteFile(filepath.Join(git, "refs", "heads", "main"), nil, 0o600) },
	} {
		v := fetchView(t, s, uBob)
		if err := damage(filepath.Join(v.Dir, ".git")); err != nil {
			t.Fatal(err)
		}
		for _, refresh := range []bool{false, true} {
			got, err := s.MainView(uBob, refresh)
			if err != nil || got == nil || got.Dir != v.Dir {
				t.Fatalf("%s: %v %v", name, got, err)
			}
			if tree := treeOf(t, got); tree["engagements/acme"] == "" || tree["engagements/"+theirs] != "" {
				t.Fatalf("%s: %v", name, tree)
			}
		}
		if got := git(t, v.Dir, "config", "http.receivepack"); got != "false" {
			t.Errorf("%s: the new view takes pushes: %q", name, got)
		}
	}
}

func TestViewForwardOnly(t *testing.T) {
	s, _ := viewFx(t)
	v := fetchView(t, s, uAlice)
	first := tipOf(t, v)
	addFinding(t, s, "acme")
	fetchView(t, s, uAlice)
	second := tipOf(t, v)
	if parent := git(t, v.Dir, "rev-parse", "HEAD^"); second == first || parent != first {
		t.Fatalf("the parent of %s is %s, want %s", second, parent, first)
	}
	// what happens in an engagement of others does not show, not even when
	addFinding(t, s, theirs)
	fetchView(t, s, uAlice)
	if tip := tipOf(t, v); tip != second {
		t.Fatalf("a commit for a change of others: %s", git(t, v.Dir, "log", "--stat"))
	}
	if n := git(t, v.Dir, "rev-list", "--count", "HEAD"); n != "2" {
		t.Fatalf("%s commits", n)
	}
}

func TestViewFollowsTeam(t *testing.T) {
	s, _ := viewFx(t)
	if err := s.CreateEngagement(Engagement{ID: "beta", Name: "Beta"}, System); err != nil {
		t.Fatal(err)
	}
	engs := func() string {
		tree := treeOf(t, fetchView(t, s, uAlice))
		var ids []string
		for p := range tree {
			if id, ok := strings.CutPrefix(p, "engagements/"); ok {
				ids = append(ids, id)
			}
		}
		slices.Sort(ids)
		if (tree[".gitmodules"] != "") != (len(ids) > 0) {
			t.Fatalf("engagements %v, .gitmodules %q", ids, tree[".gitmodules"])
		}
		return strings.Join(ids, " ")
	}
	leave := func(eng string) {
		if err := s.DB().RemoveMember(eng, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	if got := engs(); got != "acme" {
		t.Fatalf("at first: %q", got)
	}
	member(t, s, "beta", "alice")
	if got := engs(); got != "acme beta" {
		t.Fatalf("on beta: %q", got)
	}
	leave("beta")
	if got := engs(); got != "acme" {
		t.Fatalf("off beta: %q", got)
	}
	leave("acme")
	if got := engs(); got != "" {
		t.Fatalf("on no team: %q", got)
	}
	member(t, s, "acme", "alice")
	if got := engs(); got != "acme" {
		t.Fatalf("on acme again: %q", got)
	}
	v := fetchView(t, s, uAlice)
	if n, line := git(t, v.Dir, "rev-list", "--count", "HEAD"), git(t, v.Dir, "rev-list", "--count", "--first-parent", "HEAD"); n != "5" || line != n {
		t.Fatalf("%s commits, %s in the line", n, line)
	}
	if err := v.Fsck(); err != nil {
		t.Error(err)
	}
}

func TestViewWhoGetsMain(t *testing.T) {
	s, _ := viewFx(t)
	for _, u := range []config.User{uDora, uAdmin} {
		if v, err := s.MainView(u, true); v != nil || err != nil {
			t.Errorf("%s: %v %v", u.Username, v, err)
		}
	}
	if err := s.SetHidesEngagements(false, uAdmin); err != nil {
		t.Fatal(err)
	}
	if v, err := s.MainView(uAlice, true); v != nil || err != nil {
		t.Errorf("the setting off: %v %v", v, err)
	}
	if v, err := New(s.repo, config.Default(), nil).MainView(uAlice, true); v != nil || err != nil {
		t.Errorf("without a database: %v %v", v, err)
	}
	if err := s.SetHidesEngagements(true, uAdmin); err != nil {
		t.Fatal(err)
	}
	fetchView(t, s, uAlice)
	s.DB().Close()
	for _, refresh := range []bool{true, false} {
		if v, err := s.MainView(uAlice, refresh); v != nil || err == nil {
			t.Errorf("a database that does not answer: %v %v", v, err)
		}
	}
}

func TestSetHidesEngagements(t *testing.T) {
	s, _ := newStore(t)
	if on, err := s.HidesEngagements(); on || err != nil {
		t.Fatalf("unset: %v %v", on, err)
	}
	var denied *workflow.Denied
	if err := s.SetHidesEngagements(true, uDora); !errors.As(err, &denied) {
		t.Fatalf("a director who is no admin: %v", err)
	}
	for _, on := range []bool{true, true, false, false} {
		if err := s.SetHidesEngagements(on, uAdmin); err != nil {
			t.Fatal(err)
		}
		if got, err := s.HidesEngagements(); got != on || err != nil {
			t.Fatalf("%v, want %v (%v)", got, on, err)
		}
	}
	l, err := s.DB().AuditLog(10)
	if err != nil || len(l) != 2 || l[0].Action != "setting.clones" || l[0].Actor != "ann" || l[0].Detail != "shown" || l[1].Detail != "hidden" {
		t.Fatalf("audit %+v %v", l, err)
	}
}

func TestViewNothingMoved(t *testing.T) {
	s, _ := viewFx(t)
	fetchView(t, s, uAlice)
	for _, refresh := range []bool{true, false} {
		before := gitrepo.Spawned()
		if v, err := s.MainView(uAlice, refresh); v == nil || err != nil {
			t.Fatal(v, err)
		}
		if n := gitrepo.Spawned() - before; n != 1 { // gitrepo.Open
			t.Errorf("refresh %v: %d git processes", refresh, n)
		}
	}
}

func TestViewAfterCutOff(t *testing.T) {
	for name, cut := range map[string]func(dir string) error{
		"an empty .git": func(dir string) error { return os.MkdirAll(filepath.Join(dir, ".git"), 0o700) },
		"no commit":     func(dir string) error { _, err := gitrepo.Init(dir); return err },
	} {
		s, dir := viewFx(t)
		if err := cut(filepath.Join(dir, filepath.FromSlash(viewsDir), viewName("alice"))); err != nil {
			t.Fatal(err)
		}
		v, err := s.MainView(uAlice, false)
		if err != nil || v == nil {
			t.Fatalf("%s: %v %v", name, v, err)
		}
		if treeOf(t, v)["engagements/acme"] == "" {
			t.Fatalf("%s: no acme", name)
		}
	}
}

func TestViewAtOnce(t *testing.T) {
	s, _ := viewFx(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				if _, err := s.CreateFinding("acme", "XSS", alice); err != nil {
					t.Error(err)
				}
			}
			if err := s.SyncPointers(); err != nil {
				t.Error(err)
			}
			if v, err := s.MainView(uAlice, i%3 != 0); err != nil || v == nil {
				t.Error(v, err)
			}
		}()
	}
	wg.Wait()
	v := fetchView(t, s, uAlice)
	if err := v.Fsck(); err != nil {
		t.Error(err)
	}
	if n, line := git(t, v.Dir, "rev-list", "--count", "HEAD"), git(t, v.Dir, "rev-list", "--count", "--first-parent", "HEAD"); n != line {
		t.Errorf("%s commits, %s in the line", n, line)
	}
	if got, main := treeOf(t, v)["engagements/acme"], treeOf(t, s.repo)["engagements/acme"]; got != main {
		t.Errorf("acme at %s, in the main repository at %s", got, main)
	}
}

// The later requests of a fetch do not wait for a push to the main
// repository.
func TestViewFetchDoesNotWait(t *testing.T) {
	s, _ := viewFx(t)
	fetchView(t, s, uAlice)
	unlock := s.LockMain()
	defer unlock()
	done := make(chan error, 1)
	go func() {
		v, err := s.MainView(uAlice, false)
		if err == nil && v == nil {
			err = errors.New("the main repository")
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("it waits for the main repository's lock")
	}
}

func TestViewTeamReadUnderLock(t *testing.T) {
	s, _ := viewFx(t)
	unlock := s.LockMain()
	type res struct {
		v   *gitrepo.Repo
		err error
	}
	done := make(chan res, 1)
	go func() {
		v, err := s.MainView(uAlice, true)
		done <- res{v, err}
	}()
	for s.locks.main.waiting.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	if err := s.DB().RemoveMember("acme", "alice"); err != nil {
		t.Fatal(err)
	}
	unlock()
	r := <-done
	if r.err != nil || r.v == nil {
		t.Fatal(r.v, r.err)
	}
	if tree := treeOf(t, r.v); tree["engagements/acme"] != "" || tree[".gitmodules"] != "" {
		t.Fatalf("the view has acme: %v", tree)
	}
}

func TestViewCaseOfNames(t *testing.T) {
	s, _ := viewFx(t)
	upper := uAlice
	upper.Username = "Alice"
	a, b := fetchView(t, s, uAlice), fetchView(t, s, upper)
	if strings.EqualFold(a.Dir, b.Dir) {
		t.Fatalf("alice and Alice share %s", a.Dir)
	}
	if treeOf(t, b)["engagements/acme"] != "" {
		t.Fatal("Alice has alice's engagement")
	}
}

func TestDropViews(t *testing.T) {
	s, dir := viewFx(t)
	if err := s.DropViews(); err != nil { // no view yet
		t.Fatal(err)
	}
	a, b := fetchView(t, s, uAlice), fetchView(t, s, uBob)
	root := filepath.Dir(a.Dir)
	file, notes, link := filepath.Join(root, strings.Repeat("0", 32)), filepath.Join(root, "notes"), filepath.Join(root, strings.Repeat("1", 32))
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(notes, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "engagements"), link); err != nil {
		t.Skip("no symlinks here")
	}
	if err := s.DB().DeleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.DropViews(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(a.Dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the view of the deleted account is there: %v", err)
	}
	for _, p := range []string{b.Dir, file, notes, link, filepath.Join(dir, "engagements", "acme", "engagement.yaml")} {
		if _, err := os.Lstat(p); err != nil {
			t.Error(err)
		}
	}
	// accounts that cannot be read: nothing goes
	s.DB().Close()
	if err := s.DropViews(); err == nil {
		t.Error("no error from a closed database")
	}
	if _, err := os.Lstat(b.Dir); err != nil {
		t.Error(err)
	}
}

// The loose objects of the views are packed: git counts them after each
// commit.
func TestViewIsPacked(t *testing.T) {
	s, dir := viewFx(t)
	v := fetchView(t, s, uAlice)
	git(t, v.Dir, "config", "gc.auto", "1")
	// git guesses the count from the folder 17 alone: put three files there
	files := map[string]string{}
	for i := 0; len(files) < 3; i++ {
		c := strconv.Itoa(i)
		if strings.HasPrefix(gitrepo.BlobID("sha1", []byte(c)), "17") {
			files[".yars/rules/"+c+".sh"] = c
		}
	}
	commitFiles(t, s, dir, files)
	fetchView(t, s, uAlice)
	if ps, _ := filepath.Glob(filepath.Join(v.Dir, ".git", "objects", "pack", "*.pack")); len(ps) == 0 {
		t.Fatal("nothing is packed")
	}
	if err := v.Fsck(); err != nil {
		t.Error(err)
	}
}
