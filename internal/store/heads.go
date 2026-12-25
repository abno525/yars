package store

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/abno525/yars/internal/gitrepo"
)

// errMoved is returned when HEAD moved (e.g. a git push landed) between
// reading a finding and writing it; the caller should reload and retry.
var errMoved = fmt.Errorf("%w: the repository changed meanwhile (a push arrived); reload and try again", ErrConflict)

// unmoved reports whether the engagement repo's HEAD is still head0.
func (s *Store) unmoved(engID, head0 string) error {
	if s.beforeWrite != nil {
		s.beforeWrite()
	}
	if h, err := s.freshHead(engID); err != nil || h != head0 {
		return errMoved
	}
	return nil
}

// System is the author of commits YARS makes on its own (pointer updates).
var System = gitrepo.Author{Name: "yars", Email: "yars@yars.local"}

// EngRepo opens an engagement's own repository (engagements/<id>). Opened
// repos are remembered while their .git exists.
func (s *Store) EngRepo(id string) (*gitrepo.Repo, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	dir := filepath.Join(s.repo.Dir, "engagements", id)
	_, gerr := os.Lstat(filepath.Join(dir, ".git"))
	return s.repos.open(id, dir, gerr == nil)
}

// repoCache is the engagement repositories opened, kept while their .git
// exists. mu is held across gitrepo.Open (one git process).
type repoCache struct {
	mu sync.Mutex
	m  map[string]*gitrepo.Repo
	// deleting counts the deletions in progress by engagement
	deleting map[string]int
}

// open returns the repository of engagement id in dir; gitThere says whether
// its .git exists, without which a kept one is opened again.
func (c *repoCache) open(id, dir string, gitThere bool) (*gitrepo.Repo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.m[id]; ok && gitThere {
		return r, nil
	}
	delete(c.m, id)
	r, err := gitrepo.Open(dir)
	if err != nil {
		return nil, err
	}
	if c.m == nil {
		c.m = map[string]*gitrepo.Repo{}
	}
	c.m[id] = r
	return r, nil
}

func (c *repoCache) forget(id string) {
	c.mu.Lock()
	delete(c.m, id)
	c.mu.Unlock()
}

// startDelete counts id among the deletions in progress until the result is
// called.
func (c *repoCache) startDelete(id string) (done func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deleting == nil {
		c.deleting = map[string]int{}
	}
	c.deleting[id]++
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.deleting[id]--; c.deleting[id] == 0 {
			delete(c.deleting, id)
		}
	}
}

// inDeletion is a copy of the deletions in progress, by engagement.
func (c *repoCache) inDeletion() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.deleting)
}

// headCache is each repository's HEAD as last read ("" key = the main repo),
// from the files under .git (no git process). Our own commits and pushes
// (Invalidate) drop entries; a HEAD read before a drop is not stored (gen).
type headCache struct {
	mu  sync.RWMutex
	m   map[string]string
	gen uint64
}

func (h *headCache) get(key string) (string, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	head, ok := h.m[key]
	return head, ok
}

// generation is asked before a HEAD is read from disk, for put.
func (h *headCache) generation() uint64 {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.gen
}

// put stores head, read since generation returned gen, unless something was
// dropped in between.
func (h *headCache) put(key, head string, gen uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.gen != gen {
		return
	}
	if h.m == nil {
		h.m = map[string]string{}
	}
	h.m[key] = head
}

func (h *headCache) drop(key string) {
	h.mu.Lock()
	delete(h.m, key)
	h.gen++
	h.mu.Unlock()
}

// repoDir is the work tree of a repo by cache key ("" = main repo).
func (s *Store) repoDir(key string) string {
	if key == "" {
		return s.repo.Dir
	}
	return filepath.Join(s.repo.Dir, "engagements", key)
}

// freshHead reads a repo's HEAD from disk, bypassing the cache, and
// refreshes the cache with it.
func (s *Store) freshHead(key string) (string, error) {
	if key != "" && !ValidID(key) {
		return "", ErrNotFound
	}
	gen := s.heads.generation()
	h, err := gitrepo.ReadHead(s.repoDir(key))
	if err != nil {
		return "", err
	}
	s.heads.put(key, h, gen)
	return h, nil
}

// head is a repo's HEAD from the cache ("" key = main repo).
func (s *Store) head(key string) (string, error) {
	if h, ok := s.heads.get(key); ok {
		return h, nil
	}
	return s.freshHead(key)
}

// EngHead is an engagement repo's HEAD ("" before its first commit), from
// the cache: no git process.
func (s *Store) EngHead(id string) (string, error) {
	if !ValidID(id) {
		return "", ErrNotFound
	}
	return s.head(id)
}

// Invalidate drops the cached HEAD of an engagement repo ("" = the main
// repo), after a commit YARS did not make itself (a push).
func (s *Store) Invalidate(eng string) { s.heads.drop(eng) }

// Version identifies the content of all repositories (main and every
// engagement); it changes with any commit by YARS, and with a push once
// the git server called Invalidate. It starts no git process.
func (s *Store) Version() (string, error) {
	v, err := s.head("")
	if err != nil {
		return "", err
	}
	ents, _ := s.readDir("engagements")
	var b strings.Builder
	b.WriteString(v)
	for _, e := range ents {
		if e.IsDir() && ValidID(e.Name()) {
			h, _ := s.head(e.Name())
			b.WriteString("|" + e.Name() + "=" + h)
		}
	}
	return b.String(), nil
}

// SyncPointers moves the main repo's submodule pointers to every
// engagement's current HEAD, in one commit (none when nothing moved). It
// reads the cached HEADs and takes only the main repo's lock; with nothing
// to move it starts no git process.
func (s *Store) SyncPointers() error {
	s.locks.main.Lock()
	defer s.locks.main.Unlock()
	ents, err := s.readDir("engagements")
	if errors.Is(err, fs.ErrNotExist) {
		return nil // no engagement yet
	}
	if err != nil {
		return err
	}
	mainHead, err := s.head("")
	if err != nil {
		return err
	}
	if s.locks.links == nil || s.locks.linksAt != mainHead {
		links, err := s.repo.Gitlinks("HEAD", "engagements")
		if err != nil {
			return err
		}
		s.locks.links, s.locks.linksAt = links, mainHead
	}
	moved := map[string]string{} // path -> new pointer
	var ids []string
	for _, e := range ents {
		if !e.IsDir() || !ValidID(e.Name()) {
			continue
		}
		h, err := s.head(e.Name())
		if err != nil || h == "" {
			continue
		}
		if s.locks.links[e.Name()] != h {
			moved["engagements/"+e.Name()], ids = h, append(ids, e.Name())
		}
	}
	if len(ids) == 0 {
		return nil
	}
	// record exactly these HEADs (an engagement may commit meanwhile: it is
	// not locked here; the next sync catches up)
	err = s.repo.CommitGitlinks(moved, "engagements: update "+strings.Join(ids, ", "), System)
	s.Invalidate("")
	if err != nil {
		s.locks.links = nil
		return err
	}
	next := maps.Clone(s.locks.links)
	for _, id := range ids {
		next[id] = moved["engagements/"+id]
	}
	s.locks.links = next
	if h, herr := s.head(""); herr == nil {
		s.locks.linksAt = h
	} else {
		s.locks.links = nil
	}
	return nil
}

// addSubmodule records a new engagement repo in the main repo: a
// .gitmodules entry and the pointer, in one commit.
func (s *Store) addSubmodule(id, msg string, a gitrepo.Author) error {
	b, err := s.readFile(".gitmodules")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	gm := string(b)
	if !strings.Contains(gm, `[submodule "engagements/`+id+`"]`) {
		if gm != "" && !strings.HasSuffix(gm, "\n") {
			gm += "\n"
		}
		gm += SubmoduleEntry(id)
		if err := s.writeFile(".gitmodules", []byte(gm)); err != nil {
			return err
		}
	}
	paths := []string{".gitmodules", "engagements/" + id}
	err = s.repo.Commit(paths, msg, a)
	s.Invalidate("")
	if err != nil {
		// leave the main repo exactly as it was
		s.repo.Unstage(paths)
		if b == nil {
			s.root.Remove(".gitmodules")
		} else {
			s.writeFile(".gitmodules", b)
		}
		return err
	}
	return nil
}

// removeSubmodule takes engagement id out of the main repo: its .gitmodules
// section and its pointer, in one commit (none when both are out already).
// On a failure the main repo is as it was. The caller holds locks.main.
func (s *Store) removeSubmodule(id, msg string, a gitrepo.Author) error {
	b, err := s.readFile(".gitmodules")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	gm := withoutSubmodule(string(b), id)
	if gm != string(b) {
		// an empty one stays: addSubmodule writes into it
		if err := s.writeFile(".gitmodules", []byte(gm)); err != nil {
			return err
		}
	}
	err = s.repo.RemoveGitlink("engagements/"+id, ".gitmodules", msg, a)
	s.Invalidate("")
	s.locks.links = nil
	if err != nil && gm != string(b) {
		return errors.Join(err, s.writeFile(".gitmodules", b))
	}
	return err
}

// withoutSubmodule is a .gitmodules text without engagement id's section:
// from its head to the next line that starts with "[", whatever keys a hand
// added. Every other byte stays.
func withoutSubmodule(text, id string) string {
	head := `[submodule "engagements/` + id + `"]`
	var out strings.Builder
	in := false
	for line := range strings.Lines(text) {
		if l := strings.TrimSpace(line); strings.HasPrefix(l, "[") {
			in = l == head
		}
		if !in {
			out.WriteString(line)
		}
	}
	return out.String()
}

// SubmoduleEntry is the .gitmodules section for an engagement. ignore = all
// keeps local commits in the main repo from picking up pointer changes the
// server would refuse (the server moves pointers itself).
func SubmoduleEntry(id string) string {
	return fmt.Sprintf("[submodule \"engagements/%s\"]\n\tpath = engagements/%s\n\turl = ../e/%s\n\tbranch = main\n\tignore = all\n", id, id, id)
}

// newEngagementRepo turns engagements/<id> (already holding files) into its
// own repository with one commit of files, and adds it to the main repo.
// On failure the folder is removed.
func (s *Store) newEngagementRepo(id string, files []string, msg string, a gitrepo.Author) error {
	dir := engDir(id)
	r, err := gitrepo.Init(filepath.Join(s.repo.Dir, "engagements", id))
	if err == nil {
		err = r.Commit(files, msg, a)
	}
	s.Invalidate(id)
	if err == nil {
		err = s.addSubmodule(id, "engagement "+id+": add", a)
	}
	if err != nil {
		s.root.RemoveAll(dir)
		s.Invalidate(id)
		return err
	}
	return nil
}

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
