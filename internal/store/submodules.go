package store

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"strings"

	"github.com/abno525/yars/internal/gitrepo"
)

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
