package store

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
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
