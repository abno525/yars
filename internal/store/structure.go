package store

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/gitrepo"
	"github.com/abno525/yars/internal/rules"
)

const (
	configFile = ".yars/config.yaml"
	rulesDir   = ".yars/rules/"
)

// StructureNames are the names a save of the structure changes (old → new), by
// list.
type StructureNames struct {
	Sections, Details, Severities, Reports map[string]string
}

// StructureChange is a save of Admin › Structure.
type StructureChange struct {
	Was, Now config.Config // the structure as it was read and as it is to be
	Base     string        // BodyHash of the config.yaml Was is of
	Renames  StructureNames
}

// StructureSaved is what a save of the structure did.
type StructureSaved struct {
	Head     string // the main repo's commit
	Findings int    // the findings and templates a rename changed
}

// NameInUse refuses a structure without a name that findings, engagements or
// templates still use.
type NameInUse struct{ Use NameUse }

func (e *NameInUse) Error() string { return e.Use.String() }

// RenameStopped is a saved structure whose renames stopped at a finding, a
// template or the report of an engagement.
type RenameStopped struct{ Err error }

func (e *RenameStopped) Error() string { return e.Err.Error() }
func (e *RenameStopped) Unwrap() error { return e.Err }

// nameList is one list of a structure whose names findings and templates have.
type nameList struct {
	list    string // as RenameNames and NameUse call it
	renames map[string]string
	of      func(*config.Config) *[]string
}

func (n StructureNames) lists() []nameList {
	return []nameList{
		{"section", n.Sections, func(c *config.Config) *[]string { return &c.Sections }},
		{"details row", n.Details, func(c *config.Config) *[]string { return &c.DetailsRows }},
		{"severity", n.Severities, func(c *config.Config) *[]string { return &c.Severities }},
	}
}

// nameOfAnother refuses a structure in which a row takes a name that another
// row gives up in the same save, by a rename or by leaving the list. The text
// under that name is still the other row's: it would be printed under the new
// one, and the row's own would be left out. Report sections have one name when
// they have one file.
func nameOfAnother(ch StructureChange) error {
	same := func(a, b string) bool { return a == b }
	sameFile := func(a, b string) bool { return ReportFile(a) == ReportFile(b) }
	for _, l := range []struct {
		title    string
		was, now []string
		renames  map[string]string
		same     func(a, b string) bool
	}{
		{"Sections", ch.Was.Sections, ch.Now.Sections, ch.Renames.Sections, same},
		{"Details rows", ch.Was.DetailsRows, ch.Now.DetailsRows, ch.Renames.Details, same},
		{"Severities", ch.Was.Severities, ch.Now.Severities, ch.Renames.Severities, same},
		{"Report sections", ch.Was.ReportSections, ch.Now.ReportSections, ch.Renames.Reports, sameFile},
	} {
		for _, o := range renamedOlds(l.renames) {
			n := l.renames[o]
			taken := func(x string) error {
				return fmt.Errorf("%s: %q is still another row's name; save that change first", l.title, x)
			}
			if slices.ContainsFunc(l.was, func(x string) bool { return x != o && l.same(x, n) }) {
				return taken(n)
			}
			if i := slices.IndexFunc(l.now, func(x string) bool { return x != n && l.same(x, o) }); i >= 0 {
				return taken(l.now[i])
			}
		}
	}
	return nil
}

// SaveStructure writes the structure into config.yaml, with the targets of the
// rules that name a renamed section or details row in the same commit, and then
// renames in every report, finding and template. Nothing is saved when a name
// goes from one row to another (nameOfAnother), when one that is gone is still
// used (NameInUse), when a rename would stop at a finding, a template or a text
// of the report (PlaceError), or when config.yaml is another than Base
// (ErrConflict). A rename that stops all the same leaves the structure saved
// (RenameStopped).
func (s *Store) SaveStructure(ch StructureChange, who Actor) (saved StructureSaved, err error) {
	if err := maySet(who, configFile); err != nil {
		return saved, err
	}
	if err := CheckStructure(ch.Now); err != nil {
		return saved, err
	}
	a := who.GitAuthor()
	loaded, n, err := s.writeStructure(ch, who)
	if err != nil {
		return saved, err
	}
	if n > 0 {
		// counts only: a rule's ID and a section's name are the admin's text
		s.Log().Info("structure: rule targets follow the rename", "user", a.Name, "rules", n)
	}
	// read again as it is on disk now, in order with other saves: never a
	// stale copy applied after a newer one
	if now, err := s.ReloadConfig(); err == nil {
		loaded = now
	} else {
		s.SetConfig(loaded)
	}
	saved.Head, _ = gitrepo.ReadHead(s.repo.Dir)
	var stopped error // of the reports: the findings are renamed all the same
	if rn := stillRenamed(ch.Renames.Reports, loaded.ReportSections); len(rn) > 0 {
		if stopped = s.RenameReportSections(rn, a); stopped != nil {
			s.Log().Error("structure: report sections are not renamed", "user", a.Name, "err", stopped)
		}
	}
	for _, l := range ch.Renames.lists() {
		changed, err := s.RenameNames(l.list, stillRenamed(l.renames, *l.of(&loaded)), a)
		saved.Findings += len(changed)
		if err != nil {
			return saved, &RenameStopped{errors.Join(stopped, err)}
		}
	}
	if stopped != nil {
		return saved, &RenameStopped{stopped}
	}
	return saved, nil
}

// stillRenamed is renames less any that names, the list as it is saved now, no
// longer shows (another save came in between): the old name gone and the new
// one there.
func stillRenamed(renames map[string]string, names []string) map[string]string {
	out := maps.Clone(renames)
	maps.DeleteFunc(out, func(o, n string) bool { return slices.Contains(names, o) || !slices.Contains(names, n) })
	return out
}

// writeStructure is SaveStructure's commit; n is how many rules follow a rename.
// The structure and the rules change together or not at all.
func (s *Store) writeStructure(ch StructureChange, who Actor) (loaded config.Config, n int, err error) {
	targets := map[string]string{} // as rules name them, old → new
	for _, l := range ch.Renames.lists() {
		prefix, ok := resultPlace[l.list]
		if !ok {
			continue // no rule's target
		}
		for o, to := range l.renames {
			targets[prefix+o] = prefix + to
		}
	}
	msg := "config: report structure"
	if rec := reportRecord(ch); rec != "" {
		msg += "\n\n" + rec
	}
	dir := rules.DirFor(s.repo.Dir)
	var before *rules.Set
	err = s.EditSettings(msg, who, func(read func(string) ([]byte, error)) ([]SettingsFile, error) {
		raw, err := read(configFile)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if BodyHash(string(raw)) != ch.Base {
			return nil, ErrConflict
		}
		// here and not before the wait for the lock: what is written meanwhile
		// counts, and a page that is out of date is told so first
		if err := s.structureFits(ch); err != nil {
			return nil, err
		}
		b, err := config.SetStructure(raw, ch.Now)
		if err != nil {
			return nil, err
		}
		files := []SettingsFile{{Path: configFile, Data: b}}
		if len(targets) > 0 {
			before = rules.Load(dir)
			var rf []SettingsFile
			if rf, n, err = retargetRules(dir, read, targets); err != nil {
				return nil, err
			}
			files = append(files, rf...)
		}
		return files, nil
	}, func() error {
		var err error
		if loaded, err = config.Load(s.repo.Dir); err != nil {
			return err
		}
		// as the rule editor: no change that breaks a rule file
		if before != nil {
			if ps := rules.NewProblems(before, rules.Load(dir)); len(ps) > 0 {
				return errors.New(ps[0].Message)
			}
		}
		return nil
	})
	return loaded, n, err
}

// retargetRules gives every rule file of the rules folder dir whose rules
// name a target of targets its new content (rules.Retarget), read through
// read; n is how many rules changed. A file that does not read as a list of
// rules is left as it is: it reports its own problem on every check.
func retargetRules(dir string, read func(string) ([]byte, error), targets map[string]string) (files []SettingsFile, n int, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !(strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) {
			continue
		}
		b, err := read(rulesDir + name)
		if err != nil {
			return nil, 0, err
		}
		nb, changed, err := rules.Retarget(b, targets)
		if err != nil || changed == 0 {
			continue
		}
		files = append(files, SettingsFile{Path: rulesDir + name, Data: nb})
		n += changed
	}
	return files, n, nil
}

// structureFits refuses a structure in which a name goes from one row to another,
// one without a name that is in use, and one whose renames would stop at a
// finding, a template or a text of the report: none is left half done.
func (s *Store) structureFits(ch StructureChange) error {
	if err := nameOfAnother(ch); err != nil {
		return err
	}
	if err := s.removedInUse(ch); err != nil {
		return err
	}
	for _, l := range ch.Renames.lists() {
		if err := s.RenameConflict(l.list, l.renames); err != nil {
			return err
		}
	}
	return s.reportNamesFree(ch)
}

// removedInUse refuses a structure that removes a name findings, engagements or
// templates still use (NameInUse, the first of them). A renamed name does not
// count: it is renamed in place.
func (s *Store) removedInUse(ch StructureChange) error {
	now := ch.Now
	for _, l := range ch.Renames.lists() {
		names := l.of(&now)
		*names = slices.AppendSeq(slices.Clone(*names), maps.Keys(l.renames))
	}
	now.ReportSections = slices.AppendSeq(slices.Clone(now.ReportSections), maps.Keys(ch.Renames.Reports))
	tpls, err := s.Templates()
	if err != nil {
		return err
	}
	extra := map[string]*finding.Finding{}
	for _, t := range tpls {
		extra["template "+t.Slug+".md"] = t.F
	}
	uses, err := s.DroppedInUse(ch.Was, now, extra)
	if err != nil || len(uses) == 0 {
		return err
	}
	return &NameInUse{uses[0]}
}
