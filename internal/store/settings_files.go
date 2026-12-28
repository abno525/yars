package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/workflow"
)

// SettingsFile is a file under .yars in the main repo (rules, exporters,
// templates, config). Data nil removes it; Exec makes it executable.
type SettingsFile struct {
	Path string
	Data []byte
	Exec bool
}

// settingsPath accepts clean paths under .yars, except the server's own files
// (config.ServerFiles), which never go into git.
func settingsPath(p string) bool {
	return p == path.Clean(p) && strings.HasPrefix(p, ".yars/") && config.ServerFile(p) == ""
}

// maySet asks whether who may write the settings file p. Templates are every
// account's. Destinations, brands and languages are a director's, by the
// account's own role: they serve every engagement, not the one a lead leads.
// The rest is an admin's: a rule can run a script, and the configuration sets
// what everybody works with. A git author is asked nothing (Actor).
func maySet(who Actor, p string) error {
	u, ok := who.(config.User)
	if !ok {
		return nil
	}
	folder, _, _ := strings.Cut(strings.TrimPrefix(p, ".yars/"), "/")
	switch {
	case folder == "templates":
		return nil
	case folder == "exporters", folder == "brands", folder == "languages":
		if u.Role != "director" {
			return &workflow.Denied{Reason: "only a director can change " + folder}
		}
	case !u.IsAdmin:
		return &workflow.Denied{Reason: "only an admin can change the rules and the configuration"}
	}
	return nil
}

// maySetNow is maySet of the account as it is now, for a write that has the lock
// it waited for.
func (s *Store) maySetNow(who Actor, p string) error {
	if u, ok := who.(config.User); ok {
		u, err := s.inNow(u, "")
		if err != nil {
			return err
		}
		who = u
	}
	return maySet(who, p)
}

// AccountNow is u with the role and the admin flag its account has now, or
// ErrAccount. fn of EditSettings calls it when the right goes by what is in the
// file: maySet knows the path only.
func (s *Store) AccountNow(u config.User) (config.User, error) { return s.inNow(u, "") }

// Uncommitted is the settings file p as it is on disk, for the save of a rule, a
// brand or an exporter that names it and brings no new one: a stop can leave both
// in no commit, and what names a file goes into git with it. exec is what the
// file would have been saved with. It is none when p is in the last commit, and
// for a path that is no settings file or no regular file. fn of EditSettings
// calls it.
func (s *Store) Uncommitted(p string, exec bool) ([]SettingsFile, error) {
	if !settingsPath(p) {
		return nil, nil
	}
	if info, err := s.root.Lstat(p); err != nil || !info.Mode().IsRegular() {
		return nil, nil // the check of what names it says so
	}
	if in, err := s.inHead(p); err != nil || in {
		return nil, err
	}
	b, err := s.readFile(p)
	if err != nil {
		return nil, err
	}
	if b == nil {
		b = []byte{} // nil would remove it
	}
	return []SettingsFile{{Path: p, Data: b, Exec: exec}}, nil
}

// EditSettings changes settings in the main repo with one commit as who (maySet,
// of the account as it is under the main repo's lock). fn reads the current files
// (read returns an fs.ErrNotExist error for a missing one) and returns the files
// to write. check, when not nil, runs once they are written and before the
// commit; if it or the commit fails, every file is restored and nothing is
// committed. Files that are already as fn returns them (bytes, being there, exec
// bit) and in git are no commit and no error; check still runs. fn's and check's
// errors are returned unchanged. The audit log gets msg's first line.
func (s *Store) EditSettings(msg string, who Actor, fn func(read func(p string) ([]byte, error)) ([]SettingsFile, error), check func() error) error {
	a := who.GitAuthor()
	if s.rootErr != nil {
		return s.rootErr
	}
	s.locks.main.Lock()
	defer s.locks.main.Unlock()
	if u, ok := who.(config.User); ok {
		u, err := s.inNow(u, "")
		if err != nil {
			return err
		}
		who = u
	}
	read := func(p string) ([]byte, error) {
		if !settingsPath(p) {
			return nil, fmt.Errorf("%w: %s is not a settings file", ErrInvalidValue, p)
		}
		return s.readFile(p)
	}
	files, err := fn(read)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}
	type before struct {
		data []byte // nil = did not exist
		mode fs.FileMode
	}
	prev := map[string]before{}
	var paths []string
	for _, f := range files {
		if !settingsPath(f.Path) {
			return fmt.Errorf("%w: %s is not a settings file", ErrInvalidValue, f.Path)
		}
		if err := maySet(who, f.Path); err != nil {
			return err
		}
		if _, dup := prev[f.Path]; dup {
			continue
		}
		var b before
		if info, err := s.root.Stat(f.Path); err == nil {
			if b.data, err = s.readFile(f.Path); err != nil {
				return err
			}
			if b.data == nil {
				b.data = []byte{}
			}
			b.mode = info.Mode().Perm()
		}
		prev[f.Path] = b
		paths = append(paths, f.Path)
	}
	changed := false
	for _, f := range files {
		b := prev[f.Path]
		switch {
		case f.Data == nil:
			changed = changed || b.data != nil
		case b.data == nil, !bytes.Equal(f.Data, b.data), f.Exec != (b.mode&0o100 != 0):
			// written, a file loses an exec bit that f does not ask for
			changed = true
		case !changed: // unless a stop left it before its commit, or somebody put it there
			in, err := s.inHead(f.Path)
			if err != nil {
				return err
			}
			changed = !in
		}
	}
	if !changed {
		// git refuses an empty commit: a Save with nothing changed writes,
		// commits and audits nothing, and check sees the files as they are
		if check != nil {
			return check()
		}
		return nil
	}
	restore := func() {
		s.repo.Unstage(paths)
		var errs []error
		for _, p := range paths {
			b := prev[p]
			err := s.undoFile(p, b.data)
			if err == nil && b.data != nil {
				err = s.root.Chmod(p, b.mode)
			}
			errs = append(errs, err)
		}
		if err := errors.Join(errs...); err != nil {
			s.notTakenBack(err)
		}
	}
	err = func() error {
		for _, f := range files {
			if f.Data == nil {
				if err := s.root.Remove(f.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return err
				}
				continue
			}
			if err := s.root.MkdirAll(path.Dir(f.Path), 0o700); err != nil {
				return err
			}
			if err := s.writeFile(f.Path, f.Data); err != nil {
				return err
			}
			if f.Exec {
				if err := s.root.Chmod(f.Path, 0o700); err != nil {
					return err
				}
			}
		}
		if check != nil {
			if err := check(); err != nil {
				return err
			}
		}
		err := s.repo.Commit(paths, msg, a)
		s.Invalidate("")
		return err
	}()
	if err != nil {
		restore()
		return err
	}
	if s.db != nil {
		subject, _, _ := strings.Cut(msg, "\n")
		s.audit(a.Name, "settings", "", subject)
	}
	return nil
}
