package store

import (
	"fmt"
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
		for _, p := range paths {
			if prev[p] == nil {
				s.root.Remove(p)
			} else {
				s.writeFile(p, prev[p])
			}
		}
		if cleanupDir != "" {
			s.root.RemoveAll(cleanupDir)
		}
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
