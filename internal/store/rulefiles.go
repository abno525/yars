package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/rules"
)

// RuleError is a problem with one field of a rule that is saved ("form" for
// the rule as a whole).
type RuleError struct{ Field, Msg string }

func (e *RuleError) Error() string { return e.Msg }

// RuleChanged refuses the save of a rule that somebody saved meanwhile. Base is
// the rule's as it is now.
type RuleChanged struct{ Base string }

func (e *RuleChanged) Error() string { return "The rule changed since you read it" }

// RuleBase is what the editor of the rule r starts from: a hash of all it can
// change, the script too. Whether the rule is on is not in it, since a save
// leaves that as it is.
func (s *Store) RuleBase(r rules.Rule) string { return ruleBase(r, s.readFile) }

func ruleBase(r rules.Rule, read func(string) ([]byte, error)) string {
	r.Enabled, r.File = nil, ""
	b, _ := json.Marshal(r) // strings, a bool and a list of strings
	if rel, ok := scriptRel(r.Script); ok {
		script, _ := read(rel) // none there is no script
		b = append(b, script...)
	}
	return BodyHash(string(b))
}

// editRules changes rule files with one commit as who (maySet): fn gets the
// rules as they are on disk and the reader of current files. The change is
// refused when loading the folder afterwards shows a problem it did not have
// before (rules.NewProblems).
func (s *Store) editRules(msg string, who Actor, fn func(cur *rules.Set, read func(string) ([]byte, error)) ([]SettingsFile, error)) error {
	dir := rules.DirFor(s.repo.Dir)
	var before *rules.Set
	return s.EditSettings(msg, who, func(read func(string) ([]byte, error)) ([]SettingsFile, error) {
		before = rules.Load(dir)
		return fn(before, read)
	}, func() error {
		if ps := rules.NewProblems(before, rules.Load(dir)); len(ps) > 0 {
			return &RuleError{"form", ps[0].Message}
		}
		return nil
	})
}

// readRuleFile reads a rule file (nil when it does not exist).
func readRuleFile(read func(string) ([]byte, error), file string) ([]byte, error) {
	b, err := read(rulesDir + file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// scriptRel is where a rule's script is in the main repository: its path
// under .yars/rules, cleaned. ok is false for a path that leaves the rules
// folder (a rule file written by hand can name one; it never runs).
func scriptRel(script string) (rel string, ok bool) {
	if script == "" || path.IsAbs(script) {
		return "", false
	}
	rel = path.Join(rulesDir, script)
	return rel, strings.HasPrefix(rel, rulesDir)
}

// HasRuleScript reports whether script is a regular file in the rules folder.
func (s *Store) HasRuleScript(script string) bool {
	rel, ok := scriptRel(script)
	if !ok {
		return false
	}
	info, err := os.Lstat(filepath.Join(s.repo.Dir, filepath.FromSlash(rel)))
	return err == nil && info.Mode().IsRegular()
}

// dropScript returns the file change that removes script, which rule id
// named until this edit, or nothing when the script stays: another rule of
// cur (on or off) names it, or the edit writes it (written: a path under
// .yars/rules). Only a regular file inside .yars/rules that is no rule file
// is ever removed; any other path is left alone without an error, so the
// rule's own change still goes through.
func (s *Store) dropScript(cur *rules.Set, id, script, written string) []SettingsFile {
	rel, ok := scriptRel(script)
	if !ok || rel == written || strings.HasSuffix(rel, ".yaml") || strings.HasSuffix(rel, ".yml") {
		return nil
	}
	for _, x := range cur.Rules {
		if other, ok := scriptRel(x.Script); ok && other == rel && x.ID != id {
			return nil
		}
	}
	if !s.HasRuleScript(script) {
		return nil
	}
	return []SettingsFile{{Path: rel}}
}

// scriptTaken is why an uploaded script cannot have the name script, which
// another file of the rules folder has (rel): a rule of cur names it, or a
// script calls it.
func scriptTaken(cur *rules.Set, script, rel string) string {
	for _, x := range cur.Rules {
		if other, ok := scriptRel(x.Script); ok && other == rel {
			return script + " is the script of the rule " + x.ID
		}
	}
	return script + " is in the rules folder already"
}

// SaveRule writes rule in place of the rule old, or as a new one ("") into a
// file of its own, with its script when one was uploaded (nil: none). The
// upload replaces the script the rule had, no other file of the rules folder.
// A script that no rule names any more goes in the same commit, and a renamed
// rule keeps its dismissals. base is the RuleBase the edit of old started from:
// when old is another rule by now, a *RuleChanged refuses the save ("" asks for
// no such look). A *RuleError names the field that is refused.
func (s *Store) SaveRule(old, base string, rule rules.Rule, script []byte, who Actor) error {
	err := s.editRules("rules: save "+rule.ID, who, func(cur *rules.Set, read func(string) ([]byte, error)) ([]SettingsFile, error) {
		file := rule.ID + ".yaml"
		var was rules.Rule
		if old != "" {
			var ok bool
			if was, ok = cur.Find(old); !ok {
				return nil, &RuleError{"form", "rule " + old + " not found"}
			}
			if now := ruleBase(was, read); base != "" && base != now {
				return nil, &RuleChanged{now}
			}
			file = was.File
		}
		if _, taken := cur.Find(rule.ID); taken && rule.ID != old {
			return nil, &RuleError{"id", "id already used"}
		}
		b, err := readRuleFile(read, file)
		if err != nil {
			return nil, err
		}
		nb, err := rules.SetRule(b, old, &rule)
		if err != nil {
			return nil, &RuleError{"form", file + ": " + err.Error()}
		}
		// a file the save leaves as it is is not written: a save that
		// changes nothing is no commit (git refuses an empty one)
		var files []SettingsFile
		if !bytes.Equal(nb, b) || b == nil {
			files = append(files, SettingsFile{Path: rulesDir + file, Data: nb})
		}
		now, _ := scriptRel(rule.Script)
		written := ""
		if script != nil {
			written = now
			on, err := read(written)
			own, _ := scriptRel(was.Script)
			if err == nil && !bytes.Equal(on, script) && own != written {
				return nil, &RuleError{"script", scriptTaken(cur, rule.Script, written)}
			}
			info, serr := os.Stat(filepath.Join(s.repo.Dir, filepath.FromSlash(written)))
			if err != nil || serr != nil || !bytes.Equal(on, script) || info.Mode()&0o100 == 0 {
				files = append(files, SettingsFile{Path: written, Data: script, Exec: true})
			}
		}
		// the script the rule had and no longer names (another upload,
		// another kind) goes with this commit
		if was.Script != "" {
			if before, _ := scriptRel(was.Script); before != now {
				files = append(files, s.dropScript(cur, old, was.Script, written)...)
			}
		}
		return files, nil
	})
	if err != nil || old == "" || old == rule.ID {
		return err
	}
	// the rename is committed: a failure here leaves the old ID's dismissals
	// where they were
	if err := s.RuleRenamed(old, rule.ID, who.GitAuthor().Name); err != nil {
		s.Log().Error("rules: a renamed rule's dismissals are not moved", "user", who.GitAuthor().Name, "err", err)
	}
	return nil
}

// SwitchRule turns the rule id on or off.
func (s *Store) SwitchRule(id string, on bool, who Actor) error {
	verb := "disable"
	if on {
		verb = "enable"
	}
	return s.editRules("rules: "+verb+" "+id, who, func(cur *rules.Set, read func(string) ([]byte, error)) ([]SettingsFile, error) {
		x, ok := cur.Find(id)
		if !ok {
			return nil, ErrNotFound
		}
		if x.On() == on {
			return nil, nil
		}
		x.Enabled = nil
		if !on {
			x.Enabled = &on
		}
		b, err := readRuleFile(read, x.File)
		if err != nil {
			return nil, err
		}
		nb, err := rules.SetRule(b, id, &x)
		if err != nil {
			return nil, err
		}
		return []SettingsFile{{Path: rulesDir + x.File, Data: nb}}, nil
	})
}

// DeleteRule removes the rule id, and its script unless another rule names it.
func (s *Store) DeleteRule(id string, who Actor) error {
	return s.editRules("rules: delete "+id, who, func(cur *rules.Set, read func(string) ([]byte, error)) ([]SettingsFile, error) {
		x, ok := cur.Find(id)
		if !ok {
			return nil, ErrNotFound
		}
		b, err := readRuleFile(read, x.File)
		if err != nil {
			return nil, err
		}
		nb, err := rules.SetRule(b, id, nil)
		if err != nil {
			return nil, err
		}
		return append([]SettingsFile{{Path: rulesDir + x.File, Data: nb}}, s.dropScript(cur, id, x.Script, "")...), nil
	})
}

// AddRules appends the rules of rs whose ID no loaded rule has to the rule
// file named file, each turned off, in one commit (verb names it). A rule
// that exists is never changed. With nothing to add there is no commit. The
// counts are in the commit's message, which is taken before the lock: a
// rules change in that instant refuses the press instead of committing
// under a wrong message.
func (s *Store) AddRules(verb, file string, rs []rules.Rule, who Actor) (added, skipped int, err error) {
	missing := func(cur *rules.Set) []rules.Rule {
		var out []rules.Rule
		for _, x := range rs {
			if _, has := cur.Find(x.ID); !has {
				out = append(out, x)
			}
		}
		return out
	}
	plan := missing(rules.Load(rules.DirFor(s.repo.Dir)))
	added, skipped = len(plan), len(rs)-len(plan)
	if added == 0 {
		return added, skipped, nil
	}
	msg := fmt.Sprintf("rules: %s (added %d, skipped %d)", verb, added, skipped)
	err = s.editRules(msg, who, func(cur *rules.Set, read func(string) ([]byte, error)) ([]SettingsFile, error) {
		now := missing(cur)
		if !slices.EqualFunc(now, plan, func(a, b rules.Rule) bool { return a.ID == b.ID }) {
			return nil, &RuleError{"form", "the rules changed meanwhile: press again"}
		}
		b, err := readRuleFile(read, file)
		if err != nil {
			return nil, err
		}
		for _, x := range now {
			off := false
			x.Enabled = &off // read before it acts, whatever the pack says
			if b, err = rules.SetRule(b, "", &x); err != nil {
				return nil, &RuleError{"form", file + ": " + err.Error()}
			}
		}
		return []SettingsFile{{Path: rulesDir + file, Data: b}}, nil
	})
	return added, skipped, err
}

// SetMaxRunning writes checks.max_running into config.yaml, in place as
// SaveStructure changes it, and the server takes it at once: a raised number
// starts waiting checks. Audited as setting.max_running, old → new.
func (s *Store) SetMaxRunning(n int, who Actor) error {
	was, changed := s.Config().Checks.MaxRunning, false
	err := s.EditSettings("config: checks.max_running", who, func(read func(string) ([]byte, error)) ([]SettingsFile, error) {
		raw, err := read(configFile)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		b, err := config.SetMaxRunning(raw, n)
		if err != nil {
			return nil, err
		}
		if cur, err := config.Load(s.repo.Dir); err == nil && cur.Checks.MaxRunning == n && len(raw) > 0 {
			return nil, nil // the number it has: no commit
		}
		changed = true
		return []SettingsFile{{Path: configFile, Data: b}}, nil
	}, func() error {
		_, err := config.Load(s.repo.Dir)
		return err
	})
	if err != nil || !changed {
		return err
	}
	name := who.GitAuthor().Name
	// read again as it is on disk now, in order with other saves; applying it
	// starts the waiting checks a raised number lets run
	if _, err := s.ReloadConfig(); err != nil {
		s.Log().Error("rules: config.yaml is not read again after its save", "user", name, "err", err)
	}
	s.audit(name, "setting.max_running", "", fmt.Sprintf("%d → %d", was, n))
	return nil
}
