package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/db"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/secret"
)

// kept is a file as it was: its content, or that it was not there.
type kept struct {
	path  string
	body  []byte
	there bool
}

// notThere reports whether err says that a file does not exist, also when its
// folder is a file.
func notThere(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// keep reads path as it is now.
func keep(path string) (kept, error) {
	b, err := os.ReadFile(path)
	if notThere(err) {
		return kept{path: path}, nil
	}
	return kept{path, b, true}, err
}

// putBack makes the file what it was.
func (k kept) putBack() error {
	if !k.there {
		return removed(k.path)
	}
	if b, err := os.ReadFile(k.path); err == nil && bytes.Equal(b, k.body) {
		return nil
	}
	return os.WriteFile(k.path, k.body, 0o600) // a file that is there keeps its mode
}

// removed removes a file or an empty folder; one that is not there is no error.
func removed(path string) error {
	if err := os.Remove(path); err != nil && !notThere(err) {
		return err
	}
	return nil
}

// initUndo is what a folder held before yars init wrote into it. Half an init
// must not stay: it would read as a whole one, and the next start would put
// the project's uncommitted work back to its last commit.
type initUndo struct {
	r     *gitrepo.Repo
	head  string   // the last commit
	files []kept   // what init writes, and git's index with what is staged in it
	dirs  []string // folders init makes, the inner ones first
	made  bool     // the repository itself is init's
	newDB bool     // so is the database
	dbOld []string // files beside a new database that were there: copies an upgrade kept
}

// dbFiles are the names in .yars that begin with the database's: its -wal and
// -shm, and the copies of it.
func dbFiles(dir string) []string {
	var names []string
	yars, name := filepath.Split(db.Path(dir))
	ents, _ := os.ReadDir(yars)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), name) {
			names = append(names, e.Name())
		}
	}
	return names
}

// beforeInit notes what the folder of r holds; made says that init has just
// made the repository. It changes nothing.
func beforeInit(r *gitrepo.Repo, made bool) (*initUndo, error) {
	gd, err := r.GitDir()
	if err != nil {
		return nil, err
	}
	u := &initUndo{r: r, made: made, newDB: !exists(db.Path(r.Dir)), dbOld: dbFiles(r.Dir)}
	if u.head, err = r.Head(); err != nil {
		return nil, err
	}
	paths := []string{filepath.Join(gd, "index"), config.ConfigPath(r.Dir), filepath.Join(r.Dir, "engagements", ".gitkeep"),
		filepath.Join(r.Dir, ".gitignore"), secret.KeyPath(r.Dir)}
	exporters := filepath.Join(r.Dir, ".yars", "exporters")
	for name := range exampleExporters {
		paths = append(paths, filepath.Join(exporters, name))
	}
	for _, p := range paths {
		k, err := keep(p)
		if err != nil {
			return nil, err
		}
		u.files = append(u.files, k)
	}
	for _, d := range []string{exporters, filepath.Join(r.Dir, ".yars"), filepath.Join(r.Dir, "engagements")} {
		if !exists(d) {
			u.dirs = append(u.dirs, d)
		}
	}
	return u, nil
}

// takeBack puts the folder back as it was. A commit that landed all the same
// stays, with what it holds. The error names what is left.
func (u *initUndo) takeBack() error {
	if h, err := u.r.Head(); err != nil || h != u.head {
		return err
	}
	var left []error
	for _, k := range u.files {
		left = append(left, k.putBack())
	}
	if u.newDB {
		for _, name := range dbFiles(u.r.Dir) {
			if !slices.Contains(u.dbOld, name) {
				left = append(left, removed(filepath.Join(u.r.Dir, ".yars", name)))
			}
		}
	}
	for _, d := range u.dirs {
		left = append(left, removed(d))
	}
	if u.made {
		left = append(left, os.RemoveAll(filepath.Join(u.r.Dir, ".git")))
	}
	return errors.Join(left...)
}
