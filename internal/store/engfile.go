package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"

	"github.com/abno525/yars/internal/gitrepo"
)

// editEngFile is editFile for a file of eng, by who: an account has to be on the
// team (actorNow). It takes the engagement's lock, and edit runs once eng is
// known not to be archived, so the base a page was shown is compared in it.
func (s *Store) editEngFile(eng, rel, msg string, who Actor, edit func(prev []byte) (next []byte, err error)) error {
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if _, _, err := s.actorNow(who, eng); err != nil {
		return err
	}
	if err := s.writable(eng); err != nil { // under the lock, as Archive
		return err
	}
	return s.editFile(rel, msg, who.GitAuthor(), edit)
}

// editFile changes one file, rel, with one commit. edit turns what the file
// holds (nil: there is none) into what it is to hold (nil: none). What stays
// the same is no commit, unless the file is in none yet (a stop came before it).
// Such a file that goes is no commit either: git has nothing to remove. A commit
// that fails puts the file back and removes the folders made for it. The caller
// holds the lock of rel's repository.
func (s *Store) editFile(rel, msg string, a gitrepo.Author, edit func(prev []byte) (next []byte, err error)) error {
	prev, err := s.readFile(rel)
	if errors.Is(err, fs.ErrNotExist) {
		prev = nil
	} else if err != nil {
		return err
	}
	next, err := edit(prev)
	if err != nil {
		return err
	}
	same := (next == nil) == (prev == nil) && bytes.Equal(next, prev)
	if same && prev != nil {
		if same, err = s.inHead(rel); err != nil {
			return err
		}
	}
	var made []string // the inner one first
	switch {
	case same:
		return nil
	case next == nil:
		err = s.root.Remove(rel)
	default:
		for d := path.Dir(rel); d != "."; d = path.Dir(d) {
			if _, err := s.root.Lstat(d); !errors.Is(err, fs.ErrNotExist) {
				break
			}
			made = append(made, d)
		}
		if err = s.root.MkdirAll(path.Dir(rel), 0o700); err == nil {
			err = s.writeFile(rel, next)
		}
	}
	if err == nil {
		err = s.commit(map[string][]byte{rel: prev}, msg, a, "")
	}
	if err != nil {
		for _, d := range made {
			s.root.Remove(d) // empty again
		}
	}
	return err
}

// editEngagement is editEngFile for eng's engagement.yaml; cur is what prev
// says. There is always one: a missing file is an error.
func (s *Store) editEngagement(eng, msg string, who Actor, edit func(prev string, cur Engagement) (next string, err error)) error {
	return s.editEngFile(eng, path.Join(engDir(eng), "engagement.yaml"), msg, who, func(prev []byte) ([]byte, error) {
		if prev == nil {
			return nil, fmt.Errorf("engagement %s: engagement.yaml: %w", eng, fs.ErrNotExist)
		}
		cur, err := ParseEngagement(prev)
		if err != nil {
			return nil, fmt.Errorf("engagement %s: %w", eng, err)
		}
		next, err := edit(string(prev), cur)
		return []byte(next), err
	})
}
