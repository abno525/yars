package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"

	"github.com/abno525/yars/internal/gitrepo"
)

// editEngFile changes one file of eng, rel, with one commit. edit turns what
// the file holds (nil: there is none) into what it is to hold (nil: none). It
// runs under the engagement's lock, once eng is known not to be archived, so
// the base a page was shown is compared in it. What stays the same is no
// commit, and a commit that fails puts the file back.
func (s *Store) editEngFile(eng, rel, msg string, a gitrepo.Author, edit func(prev []byte) (next []byte, err error)) error {
	if _, err := s.Engagement(eng); err != nil {
		return err
	}
	l := s.engLock(eng)
	l.Lock()
	defer l.Unlock()
	if err := s.writable(eng); err != nil { // under the lock, as Archive
		return err
	}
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
	switch {
	case (next == nil) == (prev == nil) && bytes.Equal(next, prev):
		return nil
	case next == nil:
		err = s.root.Remove(rel)
	default:
		if err = s.root.MkdirAll(path.Dir(rel), 0o700); err == nil {
			err = s.writeFile(rel, next)
		}
	}
	if err != nil {
		return err
	}
	return s.commit(map[string][]byte{rel: prev}, msg, a, "")
}

// editEngagement is editEngFile for eng's engagement.yaml; cur is what prev
// says. There is always one: a missing file is an error.
func (s *Store) editEngagement(eng, msg string, a gitrepo.Author, edit func(prev string, cur Engagement) (next string, err error)) error {
	return s.editEngFile(eng, path.Join(engDir(eng), "engagement.yaml"), msg, a, func(prev []byte) ([]byte, error) {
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
