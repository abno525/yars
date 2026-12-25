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

// settingsPath accepts clean paths under .yars, except the server's own
// files (database, accounts, tokens, keys, evidence, issued reports, clone
// views, a backup's working copies), which never go into git.
func settingsPath(p string) bool {
	if p != path.Clean(p) || !strings.HasPrefix(p, ".yars/") {
		return false
	}
	switch name := strings.TrimPrefix(p, ".yars/"); {
	case strings.HasPrefix(name, "yars.db"), name == "users.yaml", name == "tokens.yaml", name == "secret.key",
		name == "evidence", strings.HasPrefix(name, "evidence/"), name == "issued", strings.HasPrefix(name, "issued/"),
		name == "views", strings.HasPrefix(name, "views/"), name == "work", strings.HasPrefix(name, "work/"):
		return false
	}
	return true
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

// EditSettings changes settings in the main repo with one commit as who
// (maySet), under the main repo's lock. fn reads the current files (read returns an
// fs.ErrNotExist error for a missing one) and returns the files to write.
// check, when not nil, runs once they are written and before the commit; if
// it or the commit fails, every file is restored and nothing is committed.
// Files that are already as fn returns them (bytes, being there, exec bit)
// are no commit and no error; check still runs. fn's and check's errors are
// returned unchanged.
func (s *Store) EditSettings(msg string, who Actor, fn func(read func(p string) ([]byte, error)) ([]SettingsFile, error), check func() error) error {
	a := who.GitAuthor()
	if s.rootErr != nil {
		return s.rootErr
	}
	s.locks.main.Lock()
	defer s.locks.main.Unlock()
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
		for _, p := range paths {
			b := prev[p]
			if b.data == nil {
				s.root.Remove(p)
				continue
			}
			s.writeFile(p, b.data)
			s.root.Chmod(p, b.mode)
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
		s.audit(a.Name, "settings", "", msg)
	}
	return nil
}
