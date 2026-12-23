package gitrepo

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// treeFx is a repository made for CommitTree, and what makes a file of it.
func treeFx(t *testing.T) *Repo {
	t.Helper()
	r, err := InitAs(filepath.Join(t.TempDir(), "r"), "sha1")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func data(mode, path, content string) NewFile {
	return NewFile{TreeEntry: TreeEntry{Mode: mode, Path: path}, Data: []byte(content)}
}

var (
	treeWho = Author{Name: "yars", Email: "yars@localhost"}
	treeAt  = time.Unix(1700000000, 0)
	nowhere = strings.Repeat("ab", 20) // a commit no repository has
)

func mustTree(t *testing.T, r *Repo) []TreeEntry {
	t.Helper()
	es, err := r.Tree("HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestCommitTreeRoundTrip(t *testing.T) {
	r := treeFx(t)
	files := []NewFile{
		data("100644", ".yars/config.yaml", "name: x\n"),
		data("100755", ".yars/rules/a script.sh", "#!/bin/sh\n"),
		data("100644", `.yars/rules/quote" and \ back.yaml`, "- id: q\n"),
		data("100644", "Prüfung/ä.md", "no line break at the end"),
		data("100644", "empty", ""),
		{TreeEntry: TreeEntry{Mode: Gitlink, ID: nowhere, Path: "engagements/acme"}},
	}
	if err := r.CommitTree("", files, "update", treeWho, treeAt); err != nil {
		t.Fatal(err)
	}
	var want []TreeEntry
	for _, f := range files {
		id := f.ID
		if f.Data != nil {
			id = BlobID("sha1", f.Data)
		}
		want = append(want, TreeEntry{f.Mode, id, f.Path})
	}
	got := mustTree(t, r)
	byPath := func(a, b TreeEntry) int { return strings.Compare(a.Path, b.Path) }
	slices.SortFunc(want, byPath)
	slices.SortFunc(got, byPath)
	if !slices.Equal(got, want) {
		t.Fatalf("tree\n%q\nwant\n%q", got, want)
	}
	for _, f := range files {
		if f.Data == nil {
			continue
		}
		if b, err := r.Show("HEAD", f.Path); err != nil || !bytes.Equal(b, f.Data) {
			t.Errorf("%s: %q %v", f.Path, b, err)
		}
	}
	if err := r.Fsck(); err != nil {
		t.Error(err)
	}
	head, _ := r.Head()
	if h, err := ReadHead(r.Dir); err != nil || h == "" || h != head {
		t.Errorf("ReadHead %q %v, git says %q", h, err, head)
	}
	if got := lastCommit(t, r.Dir); got != "yars|yars@localhost|update" {
		t.Errorf("commit %q", got)
	}
	// a short import is loose objects, which gc --auto counts
	if ps, _ := filepath.Glob(filepath.Join(r.Dir, ".git", "objects", "pack", "*.pack")); len(ps) > 0 {
		t.Errorf("a pack for a small commit: %v", ps)
	}
}

func TestCommitTreeNext(t *testing.T) {
	r := treeFx(t)
	if err := r.CommitTree("", []NewFile{data("100644", "a", "A"), data("100644", "b", "B")}, "1", treeWho, treeAt); err != nil {
		t.Fatal(err)
	}
	first, _ := r.Head()
	// a goes by its id only, b is gone, c is new
	a := NewFile{TreeEntry: TreeEntry{Mode: "100644", ID: BlobID("sha1", []byte("A")), Path: "a"}}
	if err := r.CommitTree(first, []NewFile{a, data("100644", "c", "C")}, "2", treeWho, treeAt); err != nil {
		t.Fatal(err)
	}
	cs, err := r.Commits("", "HEAD")
	if err != nil || len(cs) != 2 || cs[0].Hash != first || !slices.Equal(cs[1].Parents, []string{first}) {
		t.Fatalf("commits %+v %v", cs, err)
	}
	var paths []string
	for _, e := range mustTree(t, r) {
		paths = append(paths, e.Path)
	}
	if !slices.Equal(paths, []string{"a", "c"}) {
		t.Fatalf("files %v", paths)
	}
	if b, err := r.Show("HEAD", "a"); err != nil || string(b) != "A" {
		t.Fatalf("a: %q %v", b, err)
	}
	// a commit without a file is one
	second, _ := r.Head()
	if err := r.CommitTree(second, nil, "3", treeWho, treeAt); err != nil || len(mustTree(t, r)) != 0 {
		t.Fatalf("the empty tree: %v, %v", err, mustTree(t, r))
	}
}

// noCrash checks that a failed import left no report behind.
func noCrash(t *testing.T, r *Repo) {
	t.Helper()
	if fs, _ := filepath.Glob(filepath.Join(r.Dir, ".git", "fast_import_crash_*")); len(fs) > 0 {
		t.Errorf("left %v", fs)
	}
}

func TestCommitTreeWrongParent(t *testing.T) {
	r := treeFx(t)
	var tips []string
	for _, c := range []string{"1", "2"} {
		parent := ""
		if len(tips) > 0 {
			parent = tips[0]
		}
		if err := r.CommitTree(parent, []NewFile{data("100644", "a", c)}, c, treeWho, treeAt); err != nil {
			t.Fatal(err)
		}
		h, _ := r.Head()
		tips = append(tips, h)
	}
	for name, parent := range map[string]string{"the commit before the tip": tips[0], "none": "", "one that is not there": nowhere} {
		if err := r.CommitTree(parent, []NewFile{data("100644", "a", "3")}, "3", treeWho, treeAt); err == nil {
			t.Errorf("parent %s: no error", name)
		}
		if h, _ := r.Head(); h != tips[1] {
			t.Fatalf("parent %s: the branch is at %s, was at %s", name, h, tips[1])
		}
	}
	noCrash(t, r)
}

func TestCommitTreeRefuses(t *testing.T) {
	r := treeFx(t)
	missing := NewFile{TreeEntry: TreeEntry{Mode: "100644", ID: nowhere, Path: "a"}}
	bad := missing
	bad.ID = "abc"
	link := NewFile{TreeEntry: TreeEntry{Mode: Gitlink, Path: "a"}, Data: []byte("x")}
	for name, f := range map[string]NewFile{
		"a symlink":             data("120000", "a", "target"),
		"a line break":          data("100644", "a\nb", "x"),
		"a control character":   data("100644", "a\x7f", "x"),
		"no path":               data("100644", "", "x"),
		"an id that is none":    bad,
		"a blob not there":      missing,
		"a pointer with a text": link,
	} {
		if err := r.CommitTree("", []NewFile{f}, "x", treeWho, treeAt); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if err := r.CommitTree("abc", nil, "x", treeWho, treeAt); err == nil {
		t.Error("a parent that is no commit id: no error")
	}
	if err := r.CommitTree("", nil, "x", Author{Name: "a <b>", Email: "a@a"}, treeAt); err == nil {
		t.Error("a name with < and >: no error")
	}
	if h, err := r.Head(); err != nil || h != "" {
		t.Errorf("a commit is there: %q %v", h, err)
	}
	noCrash(t, r)
}

// A stream that ends early (the server stopped) moves no branch.
func TestCommitTreeCutOff(t *testing.T) {
	r := treeFx(t)
	stream, err := importStream("", []NewFile{data("100644", "a", "A")}, "1", treeWho, treeAt)
	if err != nil {
		t.Fatal(err)
	}
	cut := strings.TrimSuffix(string(stream), "done\n")
	if cut == string(stream) {
		t.Fatalf("the stream does not end in done:\n%s", stream)
	}
	if _, err := r.runIn(Timeout, nil, strings.NewReader(cut), "fast-import", "--quiet", "--date-format=raw"); err == nil {
		t.Error("a stream without its end: no error")
	}
	if h, _ := r.Head(); h != "" {
		t.Errorf("a commit is there: %s", h)
	}
}

func TestBlobID(t *testing.T) {
	for _, format := range []string{"sha1", "sha256"} {
		r, err := InitAs(filepath.Join(t.TempDir(), format), format)
		if err != nil {
			t.Fatal(err)
		}
		if f, err := r.ObjectFormat(); err != nil || f != format {
			t.Fatalf("format %q %v, want %s", f, err, format)
		}
		for _, content := range []string{"", "text\n", "\x00\xff"} {
			c := exec.Command("git", "-C", r.Dir, "hash-object", "--stdin")
			c.Stdin = strings.NewReader(content)
			out, err := c.Output()
			if err != nil {
				t.Fatal(err)
			}
			if got, want := BlobID(format, []byte(content)), strings.TrimSpace(string(out)); got != want {
				t.Errorf("%s %q: %s, git says %s", format, content, got, want)
			}
		}
		// a commit in that format
		if err := r.CommitTree("", []NewFile{data("100644", "a", "A")}, "1", treeWho, treeAt); err != nil {
			t.Fatal(err)
		}
		if es := mustTree(t, r); len(es) != 1 || es[0].ID != BlobID(format, []byte("A")) {
			t.Errorf("%s: %+v", format, es)
		}
	}
}
