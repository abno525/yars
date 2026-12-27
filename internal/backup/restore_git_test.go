package backup

import (
	"archive/zip"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/seal"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/testgit"
)

// A restore takes no program from the ZIP's git folders: every hook is left
// out, and each repository's config is written again with the few settings
// a repository needs. So a hook, a hooks path or a program named in the
// config never runs on the server's own commits.
func TestRestoreDropsHooksAndConfig(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	marks := t.TempDir()
	script := func(p, mark string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\ntouch "+filepath.Join(marks, mark)+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	outside := t.TempDir() // a hooks folder outside the data folder
	script(filepath.Join(outside, "pre-commit"), "outside-hook")
	script(filepath.Join(outside, "fsmonitor"), "fsmonitor")
	script(filepath.Join(dir, ".git", "hooks", "pre-commit"), "main-hook")
	script(filepath.Join(dir, "engagements", "acme", ".git", "hooks", "post-commit"), "eng-hook")
	for _, p := range []string{filepath.Join(dir, ".git"), filepath.Join(dir, "engagements", "acme", ".git")} {
		f, err := os.OpenFile(filepath.Join(p, "config"), os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("[core]\n\tfsmonitor = " + filepath.Join(outside, "fsmonitor") + "\n[include]\n\tpath = " + filepath.Join(outside, "more") + "\n[filter \"x\"]\n\tclean = " + filepath.Join(outside, "fsmonitor") + "\n")
		f.Close()
		for name, body := range map[string]string{"config.worktree": "[core]\n\thooksPath = " + outside + "\n", "commondir": outside + "\n", "info/attributes": "* filter=x\n"} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(p, name)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(p, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	zipPath := backupFile(t, dir, d, st)
	// set last: with it the folder's own commits would run the outside hook
	// (commondir is removed again so the source stays a repository)
	for _, p := range []string{filepath.Join(dir, ".git"), filepath.Join(dir, "engagements", "acme", ".git")} {
		os.Remove(filepath.Join(p, "commondir"))
	}

	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(zipPath, dest); err != nil {
		t.Fatal(err)
	}
	for _, repo := range []string{dest, filepath.Join(dest, "engagements", "acme")} {
		for _, gone := range []string{"hooks/pre-commit", "hooks/post-commit", "config.worktree", "commondir", "info/attributes"} {
			if _, err := os.Stat(filepath.Join(repo, ".git", gone)); !os.IsNotExist(err) {
				t.Errorf("%s/.git/%s restored (%v)", repo, gone, err)
			}
		}
		out := testgit.Run(t, repo, "config", "--local", "--list")
		for _, line := range strings.Fields(out) {
			k, _, _ := strings.Cut(line, "=")
			if !gitConfigKeys[k] {
				t.Errorf("%s: config keeps %s", repo, line)
			}
		}
		if !strings.Contains(out, "core.repositoryformatversion=0") || !strings.Contains(out, "core.bare=false") {
			t.Errorf("%s: config lost its own settings:\n%s", repo, out)
		}
		// a commit as the server makes them
		r, err := gitrepo.Open(repo)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "note.txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := r.Commit([]string{"note.txt"}, "note", gitrepo.Author{Name: "yars", Email: "yars@yars.local"}); err != nil {
			t.Fatal(err)
		}
		if err := r.Fsck(); err != nil {
			t.Fatal(err)
		}
	}
	if ents, _ := os.ReadDir(marks); len(ents) != 0 {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("programs from the ZIP ran: %v", names)
	}
}

// The backup of an older YARS holds copies of the main repository, one for each
// account that cloned it, and one can be half-copied. A restore leaves them
// out, and a backup taken before the start removed them does too.
func TestRestoreLeavesViewsOut(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	const half, whole = ".yars/views/0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a/", ".yars/views/0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b/"
	views := map[string]string{half + ".git/config": "[core]\n", half + ".git/hooks/pre-receive": "#!/bin/sh\n",
		whole + ".git/HEAD": "ref: refs/heads/main\n", whole + ".git/refs/": "", whole + ".git/objects/": ""}
	for name, body := range views {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := backupFile(t, dir, d, st)
	zr, err := zip.OpenReader(now)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, ".yars/views") {
			t.Errorf("the backup holds %s", f.Name)
		}
	}
	dest := filepath.Join(t.TempDir(), "restored")
	if rep, err := Restore(rezip(t, now, func(name string) string { return name }, views), dest); err != nil || rep.Findings != 1 {
		t.Fatalf("restore: %+v %v", rep, err)
	}
	if _, err := os.Lstat(filepath.Join(dest, ".yars", "views")); !os.IsNotExist(err) {
		t.Errorf("the views are restored (%v)", err)
	}
}

// With the ZIP's config a commit would run the hook the config points at:
// the restored config has no hooks path.
func TestRestoreDropsHooksPath(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	marks, outside := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "pre-commit"), []byte("#!/bin/sh\ntouch "+filepath.Join(marks, "ran")+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("[core]\n\thooksPath = " + outside + "\n")
	f.Close()
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(backupFile(t, dir, d, st), dest); err != nil {
		t.Fatal(err)
	}
	r, err := gitrepo.Open(dest)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dest, "note.txt"), []byte("x"), 0o644)
	if err := r.Commit([]string{"note.txt"}, "note", gitrepo.Author{Name: "yars", Email: "yars@yars.local"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(marks, "ran")); err == nil {
		t.Fatal("the hook the ZIP's config named ran on a commit")
	}
}

// A .git that is a file names another folder as the repository: refused
// before anything is written.
func TestRestoreRefusesGitFile(t *testing.T) {
	dbh := fileHeader(".yars/yars.db", 0o600)
	for _, name := range []string{".git", "engagements/acme/.git", "engagements/acme/findings/F-001-x/.git"} {
		t.Run(name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "restored")
			_, err := Restore(handZip(t, dbh, fileHeader(name, 0o644)), dest)
			if err == nil || !strings.Contains(err.Error(), name+": .git must be a folder") {
				t.Fatalf("err %v", err)
			}
			gone(t, dest)
		})
	}
}

// rezip copies the ZIP at src, giving each entry the name rename returns
// ("" leaves it out), and adds the entries of extra (a name ending in "/" is
// a folder; a file gets mode 0755).
func rezip(t *testing.T, src string, rename func(string) string, extra map[string]string) string {
	t.Helper()
	zr, err := zip.OpenReader(src)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	p := filepath.Join(t.TempDir(), "hostile.zip")
	out, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(out)
	for _, f := range zr.File {
		name := rename(f.Name)
		if name == "" {
			continue
		}
		h := f.FileHeader
		h.Name = name
		w, err := zw.CreateHeader(&h)
		if err != nil {
			t.Fatal(err)
		}
		if f.Mode().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(w, rc); err != nil {
			t.Fatal(err)
		}
		rc.Close()
	}
	for name, body := range extra {
		mode := fs.FileMode(0o755)
		if strings.HasSuffix(name, "/") {
			mode |= fs.ModeDir
		}
		w, err := zw.CreateHeader(fileHeader(name, mode))
		if err != nil {
			t.Fatal(err)
		}
		if !mode.IsDir() {
			io.WriteString(w, body)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

// macOS and Windows open a folder .GIT, .git. or GIT~1 as the .git beside
// it, so hooks and a config under such a name would be git's own there,
// never cleaned up. A ZIP that holds one is refused before anything is
// written.
func TestRestoreRefusesGitAliases(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	zipPath := backupFile(t, dir, d, st)
	for _, alias := range []string{
		"engagements/acme/.GIT", "engagements/acme/.Git", "engagements/acme/.git.", "engagements/acme/.git ",
		"engagements/acme/.git::$INDEX_ALLOCATION", "engagements/acme/GIT~1", "engagements/acme/git~2",
		"engagements/acme/.g\U00000131t",  // NTFS reads ı as I
		"engagements/acme/.g\U0000200cit", // HFS+ skips U+200C
		".GIT",
	} {
		t.Run(alias, func(t *testing.T) {
			hostile := rezip(t, zipPath, func(name string) string { return name }, map[string]string{
				alias + "/hooks/reference-transaction": "#!/bin/sh\n",
				alias + "/config":                      "[core]\n\tfsmonitor = /bin/true\n",
			})
			dest := filepath.Join(t.TempDir(), "restored")
			_, err := Restore(hostile, dest)
			if err == nil || !strings.Contains(err.Error(), ": a name macOS or Windows reads as .git") {
				t.Fatalf("err %v", err)
			}
			gone(t, dest)
		})
	}
}

// Names that only begin like .git are no git folder.
func TestGitAliasNames(t *testing.T) {
	for name, want := range map[string]bool{
		".GIT": true, ".git.": true, ".git . ": true, ".git:x": true, "GIT~1": true, "git~12": true, ".g\U00000130t": false,
		".git": false, ".gitignore": false, ".gitkeep": false, ".gitmodules": false, ".gitattributes": false,
		"git": false, "git~": false, "git~1x": false, "notes~1.txt": false, "F-001-git": false,
	} {
		if gitAlias(name) != want {
			t.Errorf("gitAlias(%q) = %v", name, !want)
		}
	}
}

// APFS and Linux casefold folders fold the ligatures and ß in full: they
// open con<U+FB01>g as config.
func TestFoldReadsFullFolds(t *testing.T) {
	for name, want := range map[string]string{
		"con\U0000FB01g": "config", "\U0000FB00\U0000FB02\U0000FB03\U0000FB04": "ffflffiffl", "\U0000FB05\U0000FB06": "stst",
		"\U000000DF\U00001E9E": "ssss", "HOO\U0000212AS.": "hooks", "caf\U000000E9": "caf",
	} {
		if got := fold(name); got != want {
			t.Errorf("fold(%q) = %q, want %q", name, got, want)
		}
	}
}

// objects/info/alternates names a folder where git looks for more objects. A
// ZIP that holds one is restored without it, so a restored repository never
// shows the objects of another one on the server.
func TestRestoreDropsAlternates(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	other := t.TempDir()
	r, err := gitrepo.Init(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "note.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.Commit([]string{"note.txt"}, "note", alice); err != nil {
		t.Fatal(err)
	}
	head, err := gitrepo.ReadHead(other)
	if err != nil {
		t.Fatal(err)
	}
	objs := filepath.Join(other, ".git", "objects") + "\n"
	zipPath := rezip(t, backupFile(t, dir, d, st), func(name string) string { return name }, map[string]string{
		".git/objects/info/alternates":                  objs,
		"engagements/acme/.git/objects/info/alternates": objs,
	})
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(zipPath, dest); err != nil {
		t.Fatal(err)
	}
	for _, repo := range []string{dest, filepath.Join(dest, "engagements", "acme")} {
		if _, err := os.Stat(filepath.Join(repo, ".git", "objects", "info", "alternates")); !os.IsNotExist(err) {
			t.Errorf("%s: alternates restored (%v)", repo, err)
		}
		if testgit.Has(t, repo, head) {
			t.Errorf("%s: reads an object of another repository", repo)
		}
	}
}

// A repository whose objects are not in the ZIP, only named by its
// alternates, is refused as any broken one.
func TestRestoreRefusesObjectsOutsideTheZip(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	in := "engagements/acme/.git/objects/"
	zipPath := rezip(t, backupFile(t, dir, d, st), func(name string) string {
		if strings.HasPrefix(name, in) && !strings.HasSuffix(name, "/") {
			return ""
		}
		return name
	}, map[string]string{in + "info/alternates": filepath.Join(dir, "engagements", "acme", ".git", "objects") + "\n"})
	dest := filepath.Join(t.TempDir(), "restored")
	_, err := Restore(zipPath, dest)
	if err == nil || !strings.Contains(err.Error(), "engagements/acme") {
		t.Fatalf("err %v", err)
	}
	gone(t, dest)
}

// The way out that docs/deploy.md gives for a data folder with a repository
// that needs another folder's objects: its backup fails, and is whole once
// the objects are copied into it and the link is gone.
func TestBackupOfBorrowedObjects(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	repo := filepath.Join(dir, "engagements", "acme")
	objects := filepath.Join(repo, ".git", "objects")
	link := filepath.Join(objects, "info", "alternates")
	shared := filepath.Join(t.TempDir(), "objects")
	if err := os.Rename(objects, shared); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(link, []byte(shared+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(backupFile(t, dir, d, st)); err == nil || !strings.Contains(err.Error(), "engagements/acme") {
		t.Fatalf("a backup without the objects: %v", err)
	}
	testgit.Run(t, repo, "repack", "-a", "-d")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if rep, err := Verify(backupFile(t, dir, d, st)); err != nil || rep.Findings != 1 {
		t.Fatalf("after the repack: %+v %v", rep, err)
	}
}

// git writes only ASCII names in a git folder and in its info/ and objects/:
// any other is left out, whatever a file system reads it as. Branch names
// under refs/ and logs/ keep theirs.
func TestGitDroppedNames(t *testing.T) {
	for name, want := range map[string]bool{
		"HOOKS/x": true, "Config.Worktree": true, "info/Attributes": true, "commondir": true, "modules/m/config": true,
		"conf\U00000130g": true, "\U00000430bc/x": true, "info/\U00000430ttributes": true, "Info/exclud\U000000E9": true,
		"objects/info/alternates": true, "Objects/Info/Alternates": true, "objects/info/alternate\U0000017F": true, "objects/\U00000430b/x": true,
		"config": false, "Config": false, "HEAD": false, "description": false, "info/exclude": false, "objects/info/packs": false, "objects/pack/pack-1.idx": false,
		"refs/heads/caf\U000000E9": false, "logs/refs/heads/caf\U000000E9": false, "refs/tags/\U0000FB01x": false,
	} {
		if got := gitDropped(strings.Split(name, "/")); got != want {
			t.Errorf("gitDropped(%q) = %v", name, got)
		}
	}
}

// Within a git folder macOS and Windows open HOOKS as hooks and Config as
// config, also with a dot or a space after the name: a restore leaves such
// hooks out and writes such a config again, as it does git's own. A name
// outside ASCII there, which git never writes, is left out: APFS opens
// con<U+FB01>g, with the ligature fi, as config.
func TestRestoreReadsGitNamesInAnyCase(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	in := "engagements/acme/.git/"
	zipPath := rezip(t, backupFile(t, dir, d, st), func(name string) string { return name }, map[string]string{
		in + "HOOKS/post-checkout":          "#!/bin/sh\n",
		in + "Hooks./reference-transaction": "#!/bin/sh\n",
		in + "hooks /post-index-change":     "#!/bin/sh\n",
		in + "hoo\U0000212As/post-merge":    "#!/bin/sh\n", // APFS folds the Kelvin sign to k
		in + "CONFIG.WORKTREE":              "[core]\n\thooksPath = /tmp\n",
		in + "Info/Attributes":              "* filter=x\n",
		in + "Config":                       "[core]\n\tbare = false\n\tfsmonitor = /bin/true\n",
		in + "con\U0000FB01g":               "[core]\n\tfsmonitor = /bin/true\n", // APFS folds the ligature to fi
		in + "con\U0000FB01g.worktree":      "[core]\n\thooksPath = /tmp\n",
	})
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(zipPath, dest); err != nil {
		t.Fatal(err)
	}
	git := filepath.Join(dest, "engagements", "acme", ".git")
	for _, left := range []string{"HOOKS", "Hooks.", "hooks ", "hoo\U0000212As", "CONFIG.WORKTREE", "Info", "con\U0000FB01g", "con\U0000FB01g.worktree"} {
		if _, err := os.Stat(filepath.Join(git, left)); !os.IsNotExist(err) {
			t.Errorf(".git/%s restored (%v)", left, err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(git, "Config")); err != nil || string(b) != "[core]\n\trepositoryformatversion = 0\n\tbare = false\n" {
		t.Errorf(".git/Config is not written again: %q %v", b, err)
	}
}

// A repository laid out as a git folder itself (HEAD, objects and refs
// directly in the folder) beside an empty .git: git finds no repository in
// .git and takes the folder, with its config and hooks, which no clean-up of
// .git touched. Such a ZIP is refused before anything is written, in an
// engagement and in the data folder itself, also with the three names in
// another case, which macOS and Windows read as git's.
func TestRestoreRefusesGitFolderOutsideDotGit(t *testing.T) {
	for _, c := range []struct {
		repo  string
		spell map[string]string
	}{
		{"engagements/acme/", nil},
		{"", nil},
		{"engagements/acme/", map[string]string{"HEAD": "head", "objects": "Objects", "refs": "REFS"}},
	} {
		repo, name := c.repo, "in "+c.repo
		if c.spell != nil {
			name += " in another case"
		}
		t.Run(name, func(t *testing.T) {
			dir, d, st := dataFolder(t, "acme")
			marks := t.TempDir()
			hook := "#!/bin/sh\ntouch " + filepath.Join(marks, "ran") + "\n"
			in := repo + ".git/"
			zipPath := rezip(t, backupFile(t, dir, d, st), func(name string) string {
				rest, ok := strings.CutPrefix(name, in)
				switch {
				case !ok:
					return name
				case rest == "" || rest == "config" || strings.HasPrefix(rest, "hooks/"):
					return ""
				}
				if first, after, cut := strings.Cut(rest, "/"); c.spell[first] != "" {
					rest = c.spell[first]
					if cut {
						rest += "/" + after
					}
				}
				return repo + rest
			}, map[string]string{
				in:                        "",
				in + "HEAD":               "no ref\n", // a HEAD git does not read as one
				repo + "config":           "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n",
				repo + "hooks/pre-commit": hook,
			})
			dest := filepath.Join(t.TempDir(), "restored")
			_, err := Restore(zipPath, dest)
			if err == nil {
				// what the server's first commit there does with it
				where := filepath.Join(dest, filepath.FromSlash(repo))
				r, oerr := gitrepo.Open(where)
				if oerr == nil {
					os.WriteFile(filepath.Join(where, "note.txt"), []byte("x"), 0o644)
					oerr = r.Commit([]string{"note.txt"}, "note", gitrepo.Author{Name: "yars", Email: "yars@yars.local"})
				}
				_, serr := os.Stat(filepath.Join(marks, "ran"))
				t.Fatalf("restored a git folder outside .git (commit: %v; the ZIP's hook ran: %v)", oerr, serr == nil)
			}
			want := strings.TrimSuffix(repo, "/")
			if want == "" {
				want = "the data folder"
			}
			if !strings.Contains(err.Error(), want+": a git folder outside .git") {
				t.Fatalf("err %v", err)
			}
			gone(t, dest)
		})
	}
}

// git looks in the folder of the engagements too, and takes executable files
// for objects and refs: refused as well. A name in the form of an NTFS short
// name counts as the folder it can stand for, engagements or an engagement.
func TestRestoreRefusesGitFolderWhereGitLooks(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	good := backupFile(t, dir, d, st)
	for name, c := range map[string]struct {
		where string
		more  map[string]string // rezip gives a file mode 0755
	}{
		"in the folder of the engagements": {"engagements", map[string]string{"engagements/HEAD": "", "engagements/objects/": "", "engagements/refs/": ""}},
		"the same in another case":         {"engagements", map[string]string{"Engagements/Head": "", "Engagements/OBJECTS/x": "", "Engagements/Refs/x": ""}},
		"the same under its short name":    {"engagements", map[string]string{"ENGAGE~1/HEAD": "", "ENGAGE~1/objects/": "", "ENGAGE~1/refs/": ""}},
		"objects and refs are files":       {"engagements/acme", map[string]string{"engagements/acme/HEAD": "", "engagements/acme/objects": "", "engagements/acme/refs": ""}},
		"under the short name":             {"engagements/acme", map[string]string{"ENGAGE~1/acme/HEAD": "", "ENGAGE~1/acme/objects/": "", "ENGAGE~1/acme/refs/": ""}},
		"split over the names":             {"engagements/acme", map[string]string{"engagements/acme/HEAD": "", "ENGAGE~1/acme/objects/": "", "en1a2b~1/acme/refs/": ""}},
		"split over an engagement's names": {"engagements/acme-2026", map[string]string{"engagements/acme-2026/HEAD": "", "engagements/ACME-2~1/objects/": "", "ENGAGE~1/ACME-2~1/refs/": ""}},
	} {
		t.Run(name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "restored")
			_, err := Restore(rezip(t, good, func(name string) string { return name }, c.more), dest)
			if err == nil || !strings.Contains(err.Error(), c.where+": a git folder outside .git") {
				t.Fatalf("err %v", err)
			}
			gone(t, dest)
		})
	}
}

// A folder somebody named like a short name stays data as long as it does not
// hold the three names where git would look.
func TestRestoreTakesFoldersNamedLikeShortNames(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	more := map[string]string{"notes~1/HEAD": "x", "notes~1/objects/a": "x", "notes~1/acme/refs": "x",
		"notes~1/a/b/HEAD": "x", "notes~1/a/b/objects/a": "x", "notes~1/a/b/refs": "x"}
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := Restore(rezip(t, backupFile(t, dir, d, st), func(name string) string { return name }, more), dest); err != nil {
		t.Fatal(err)
	}
	for name := range more {
		if _, err := os.Stat(filepath.Join(dest, filepath.FromSlash(name))); err != nil {
			t.Error(err)
		}
	}
}

// Files and folders named HEAD, objects and refs are data like any other where
// git does not look for a repository: the attachments of a finding, scripts,
// evidence. So are engagements with these IDs, whose HEAD is a folder. A backup
// with them restores, encrypted or not.
func TestRestoreTakesDataWithGitsNames(t *testing.T) {
	names := []string{"HEAD", "objects", "refs"}
	attach := func(body string, names ...string) func(*testing.T, *store.Store) {
		return func(t *testing.T, st *store.Store) {
			for _, n := range names {
				if got, err := st.AddFile("acme", "F-001", n, strings.NewReader(body), alice); err != nil || got.Name != n {
					t.Fatalf("%s: %+v %v", n, got, err)
				}
			}
		}
	}
	scripts := func(folder string) func(*testing.T, *store.Store) {
		boss := config.User{Username: "boss", Role: "director", IsAdmin: true}
		return func(t *testing.T, st *store.Store) {
			for _, n := range names {
				if err := st.EditSettings("add "+n, boss, func(func(string) ([]byte, error)) ([]store.SettingsFile, error) {
					return []store.SettingsFile{{Path: folder + n, Data: []byte("#!/bin/sh\necho '[]'\n"), Exec: true}}, nil
				}, nil); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for name, add := range map[string]func(*testing.T, *store.Store){
		"attachments":                 attach("a text\n", names...),
		"attachments in another case": attach("a text\n", "head", "Objects", "REFS"),
		"evidence of a finding":       attach("%PDF-1.7\nx\n", names...),
		"rule scripts":                scripts(".yars/rules/"),
		"scripts of a destination":    scripts(".yars/exporters/"),
		"engagements with evidence": func(t *testing.T, st *store.Store) {
			for _, id := range names {
				if err := st.CreateEngagement(store.Engagement{ID: id, Name: id}, alice); err != nil {
					t.Fatal(err)
				}
				if _, err := st.CreateFinding(id, "SQL injection", alice); err != nil {
					t.Fatal(err)
				}
				attachPcap(t, st, id, 5000)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, d, st := dataFolder(t, "acme")
			add(t, st)
			// what is there under these names, outside git's own folders
			var want []string
			if err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
				if err == nil && e.Name() == ".git" {
					return fs.SkipDir
				}
				switch strings.ToLower(e.Name()) {
				case "head", "objects", "refs":
					rel, _ := filepath.Rel(dir, p)
					want = append(want, rel)
				}
				return err
			}); err != nil || len(want) < 3 {
				t.Fatalf("made %v %v", want, err)
			}
			k := newKey(t)
			plain := backupFile(t, dir, d, st)
			for form, p := range map[string]string{"plain": plain, "encrypted": sealFile(t, plain, k)} {
				dest := filepath.Join(t.TempDir(), "restored")
				if rep, err := RestoreSealed(p, dest, []seal.Identity{k}); err != nil || !rep.PointInTime {
					t.Errorf("%s: %+v %v", form, rep, err)
					continue
				}
				for _, rel := range want {
					if _, err := os.Lstat(filepath.Join(dest, rel)); err != nil {
						t.Errorf("%s: %v", form, err)
					}
				}
			}
		})
	}
}

// No backup is made that a restore refuses for a name in it: Write says what
// the restore would say, plain and encrypted.
func TestWriteRefusesWhatRestoreRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		put  []string // files, by their path in the data folder
		drop string
		want string
	}{
		"a repository without HEAD":      {nil, "engagements/acme/.git/HEAD", "engagements/acme/.git: holds no HEAD"},
		"a .git that is a file":          {[]string{"notes/.git"}, "", "notes/.git: .git must be a folder"},
		"a git folder in an engagement":  {[]string{"engagements/acme/HEAD", "engagements/acme/objects", "engagements/acme/refs"}, "", "engagements/acme: a git folder outside .git"},
		"a name Windows reads as .git":   {[]string{"notes/GIT~1/x"}, "", "notes/GIT~1/: a name macOS or Windows reads as .git"},
		"a name that is a path of parts": {[]string{`notes/a\b`}, "", `notes/a\b: not a plain file inside the data folder`},
	} {
		t.Run(name, func(t *testing.T) {
			dir, d, st := dataFolder(t, "acme")
			for _, rel := range c.put {
				p := filepath.Join(dir, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if c.drop != "" {
				if err := os.Remove(filepath.Join(dir, filepath.FromSlash(c.drop))); err != nil {
					t.Fatal(err)
				}
			}
			for form, o := range map[string]Options{"plain": {}, "encrypted": {Recipients: []seal.Recipient{newKey(t).Recipient()}}} {
				if _, err := Write(io.Discard, dir, d, st, o); !errors.Is(err, ErrNotRestorable) || !strings.Contains(err.Error(), c.want) {
					t.Errorf("%s: %v", form, err)
				}
			}
		})
	}
}

// A .git folder without HEAD is no repository: git would look for one in
// the folders around it. Refused before anything is written.
func TestRestoreRefusesGitFolderWithoutHead(t *testing.T) {
	dir, d, st := dataFolder(t, "acme")
	zipPath := rezip(t, backupFile(t, dir, d, st), func(name string) string {
		if name == "engagements/acme/.git/HEAD" {
			return ""
		}
		return name
	}, nil)
	dest := filepath.Join(t.TempDir(), "restored")
	_, err := Restore(zipPath, dest)
	if err == nil || !strings.Contains(err.Error(), "engagements/acme/.git: holds no HEAD") {
		t.Fatalf("err %v", err)
	}
	gone(t, dest)
}

// The config written at a restore keeps what makes the repository readable
// (a SHA-256 or reftable one too) and nothing else.
func TestGitConfigAllowList(t *testing.T) {
	in := "# a comment\n[core]\n\trepositoryformatversion = 1\n\tfilemode = false\n\tbare = false\n\tlogallrefupdates = true\n" +
		"\tfsmonitor = /tmp/x\n\thooksPath = /tmp/h\n\tsshCommand = \"/tmp/y\"\n\teditor = vi \\\n\tpager = less\n" +
		"[extensions]\n\tobjectFormat = sha256\n\trefStorage = reftable\n\tworktreeConfig = true\n" +
		"[include]\n\tpath = /tmp/z\n[core \"sub\"]\n\tbare = true\n[filter \"x\"]\n\tclean = /tmp/c\n[alias] bare = true\n"
	want := "[core]\n\trepositoryformatversion = 1\n\tfilemode = false\n\tbare = false\n\tlogallrefupdates = true\n[extensions]\n\tobjectformat = sha256\n\trefstorage = reftable\n"
	if got := cleanGitConfig([]byte(in)); string(got) != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// values that are not the plain ones are left out; nothing given is the default
	if got := cleanGitConfig([]byte("[core]\n\tbare = !sh\n\trepositoryformatversion = 7\n[extensions]\n\tobjectformat = md5\n")); string(got) != "[core]\n\trepositoryformatversion = 0\n" {
		t.Fatalf("got %q", got)
	}
	// git reads the result
	dir := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", "--object-format=sha256", dir).CombinedOutput(); err != nil {
		t.Skipf("git init --object-format=sha256: %v: %s", err, out)
	}
	p := filepath.Join(dir, ".git", "config")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, cleanGitConfig(b), fs.FileMode(0o644)); err != nil {
		t.Fatal(err)
	}
	if got := testgit.Run(t, dir, "rev-parse", "--show-object-format"); got != "sha256" {
		t.Fatalf("after the rewrite: %s", got)
	}
}
