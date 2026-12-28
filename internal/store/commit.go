package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/abno525/yars/internal/gitrepo"
)

// commit commits paths (data-dir relative, all in one engagement) in that
// engagement's repo; on failure it restores each path's previous content
// (nil = file did not exist) so the tree is left clean.
func (s *Store) commit(prev map[string][]byte, msg string, a gitrepo.Author, cleanupDir string) error {
	var paths []string
	for p := range prev {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	restore := func(err error) error {
		var made []string
		if cleanupDir != "" {
			made = append(made, cleanupDir)
		}
		s.restore(prev, made)
		return err
	}
	// one commit, one repository: an engagement's (engagements/<id>/…) or
	// the main one
	repoOf := func(p string) string {
		if seg := strings.SplitN(p, "/", 3); len(seg) == 3 && seg[0] == "engagements" {
			return seg[1]
		}
		return ""
	}
	for _, p := range paths[1:] {
		if repoOf(p) != repoOf(paths[0]) {
			return restore(fmt.Errorf("commit %q spans two repositories (%s, %s)", msg, paths[0], p))
		}
	}
	repo, rel, key := s.repo, paths, ""
	if seg := strings.SplitN(paths[0], "/", 3); len(seg) == 3 && seg[0] == "engagements" {
		r, err := s.EngRepo(seg[1])
		if err != nil {
			return restore(err)
		}
		repo, rel, key = r, nil, seg[1]
		for _, p := range paths {
			rel = append(rel, strings.TrimPrefix(p, "engagements/"+seg[1]+"/"))
		}
	}
	err := repo.Commit(rel, msg, a)
	s.Invalidate(key)
	if err == nil {
		return nil
	}
	repo.Unstage(rel)
	return restore(err)
}

// inHead reports whether the file p (a data-dir path) is in the last commit of
// its repository.
func (s *Store) inHead(p string) (bool, error) {
	repo, rel := s.repo, p
	if seg := strings.SplitN(p, "/", 3); len(seg) == 3 && seg[0] == "engagements" {
		r, err := s.EngRepo(seg[1])
		if err != nil {
			return false, err
		}
		repo, rel = r, seg[2]
	}
	// not as an argument: git's error would name the file, and it can be logged
	is, err := repo.Objects([]string{"HEAD:" + rel})
	return err == nil && is[0].ID != "", err
}

// restore puts back files written before a failure (nil = did not exist), all of
// one repository, and removes the folders made for them.
func (s *Store) restore(prev map[string][]byte, made []string) {
	var errs []error
	at := ""
	for p, b := range prev {
		at = p
		errs = append(errs, s.undoFile(p, b))
	}
	for _, d := range made {
		at = d
		errs = append(errs, s.root.RemoveAll(d))
	}
	err := errors.Join(errs...)
	if err == nil {
		return
	}
	var ids []any
	if seg := strings.Split(at, "/"); len(seg) > 2 && seg[0] == "engagements" {
		ids = append(ids, "eng", seg[1])
		if seg[2] == "findings" && len(seg) > 3 {
			ids = append(ids, "finding", LogID(seg[3]))
		}
	}
	s.notTakenBack(err, ids...)
}

// notTakenBack logs that a save failed and a file could not be made what it was
// either, as on a full disk: the page shows what is in no commit until the next
// start puts the file back. A new file of the report or of the settings has no
// text to go back to: it stays until somebody saves or deletes it.
func (s *Store) notTakenBack(err error, ids ...any) {
	s.Log().Error("a save failed and what it wrote could not be taken back", append(ids, "err", pathless(err))...)
}

// undoFile makes the file p what it was, b (nil = did not exist).
func (s *Store) undoFile(p string, b []byte) error {
	if b != nil {
		if now, err := s.readFile(p); err == nil && bytes.Equal(now, b) {
			return nil // the save did not get as far as this file
		}
		return s.writeFile(p, b)
	}
	if err := s.root.Remove(p); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
