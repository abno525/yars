package export

import (
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// The folders of the brands, their languages and the exporters in the main
// repository.
const (
	brandsRel    = ".yars/brands/"
	languagesRel = ".yars/languages/"
	exportersRel = ".yars/exporters/"
)

// Refused is why a brand, a language or an exporter is not saved or deleted, in
// words for whoever edits it.
type Refused struct{ Msg string }

func (e *Refused) Error() string { return e.Msg }

// BrandChanged refuses a save of a brand that somebody saved or deleted
// meanwhile. Hash is the brand's as it is now.
type BrandChanged struct {
	Gone bool
	Hash string
}

func (e *BrandChanged) Error() string { return "The brand changed since you read it" }

// BrandHash is the hash of a brand as it was read: its file and its logo (nil:
// none).
func BrandHash(file, logo []byte) string { return store.BodyHash(string(file) + string(logo)) }

// BrandSave is a brand to be saved. Its Logo replaces the one it has; nil keeps
// that, unless NoLogo is set.
type BrandSave struct {
	Brand
	New    bool
	NoLogo bool
	Base   string // BrandHash of the brand that was edited; none for a new one
}

// SaveBrand writes a brand and its logo in one commit as who, a director
// (Store.EditSettings asks). It answers a *Refused or a *BrandChanged when the
// brand cannot be saved as it is.
func SaveBrand(st *store.Store, sv BrandSave, who store.Actor) error {
	if !IDRe.MatchString(sv.ID) {
		return &Refused{"id: lowercase letters, digits, - and _"}
	}
	data, err := yaml.Marshal(sv.Brand)
	if err != nil {
		return err
	}
	b, err := ParseBrand(sv.ID+".yaml", data)
	if err == nil && sv.Logo != nil {
		err = CheckLogo(sv.Logo)
	}
	if err != nil {
		return &Refused{err.Error()}
	}
	if data, err = yaml.Marshal(b); err != nil { // the colours as a brand keeps them
		return err
	}
	file, logoFile := brandsRel+sv.ID+".yaml", brandsRel+sv.ID+".png"
	return st.EditSettings("brands: save "+sv.ID, who, func(read func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		was, err := read(file)
		gone := errors.Is(err, fs.ErrNotExist)
		if err != nil && !gone {
			return nil, err
		}
		if sv.New && !gone {
			return nil, &Refused{"id already used"}
		}
		logoWas, err := read(logoFile)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if hash := BrandHash(was, logoWas); !sv.New && (gone || hash != sv.Base) {
			return nil, &BrandChanged{Gone: gone, Hash: hash}
		}
		files := []store.SettingsFile{{Path: file, Data: data}}
		switch {
		case sv.Logo != nil:
			return append(files, store.SettingsFile{Path: logoFile, Data: sv.Logo}), nil
		case sv.NoLogo, sv.New: // a new brand has no logo somebody left there
			return dropLogo(files, logoFile, read)
		}
		left, err := st.Uncommitted(logoFile, false)
		return append(files, left...), err
	}, func() error {
		if _, err := OpenBrand(BrandsDir(st.Repo().Dir), sv.ID); err != nil { // the logo it keeps is broken, or its language
			return &Refused{err.Error()}
		}
		return nil
	})
}

// dropLogo is files and the removal of logoFile when it is there: git
// refuses to remove a file it never had.
func dropLogo(files []store.SettingsFile, logoFile string, read func(string) ([]byte, error)) ([]store.SettingsFile, error) {
	if _, err := read(logoFile); errors.Is(err, fs.ErrNotExist) {
		return files, nil
	} else if err != nil {
		return nil, err
	}
	return append(files, store.SettingsFile{Path: logoFile}), nil
}

// DeleteBrand removes a brand and its logo as who, a director. An engagement
// that names it refuses that (a *Refused); so does one whose engagement.yaml
// does not read, which might.
func DeleteBrand(st *store.Store, id string, who store.Actor) error {
	return st.EditSettings("brands: delete "+id, who, func(read func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		file := brandsRel + id + ".yaml"
		if _, err := read(file); errors.Is(err, fs.ErrNotExist) { // deleted meanwhile
			return nil, store.ErrNotFound
		}
		users, err := st.BrandUse(id)
		switch {
		case errors.Is(err, store.ErrInvalidValue):
			return nil, &Refused{err.Error()}
		case err != nil:
			return nil, err
		case len(users) > 0:
			return nil, &Refused{"still used by: " + store.FirstUses(users)}
		}
		return dropLogo([]store.SettingsFile{{Path: file}}, brandsRel+id+".png", read)
	}, nil)
}

// SaveLanguage writes the file of a language, <code>.yaml, as who, a director,
// over the one it has. A *Refused says why a report could not use it.
func SaveLanguage(st *store.Store, file string, data []byte, who store.Actor) error {
	if _, err := ParseLanguage(file, data); err != nil {
		return &Refused{err.Error()}
	}
	if data == nil {
		data = []byte{} // no word is a language too; nil would remove the file
	}
	return st.EditSettings("languages: save "+strings.TrimSuffix(file, ".yaml"), who, func(func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		return []store.SettingsFile{{Path: languagesRel + file, Data: data}}, nil
	}, nil)
}

// DeleteLanguage removes the language code as who, a director. A brand that is
// in it refuses that (a *Refused); so does one that does not read, which might
// be.
func DeleteLanguage(st *store.Store, code string, who store.Actor) error {
	return st.EditSettings("languages: delete "+code, who, func(read func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		if !languageRe.MatchString(code) {
			return nil, store.ErrNotFound
		}
		file := languagesRel + code + ".yaml"
		if _, err := read(file); errors.Is(err, fs.ErrNotExist) {
			return nil, store.ErrNotFound
		} else if err != nil {
			return nil, err
		}
		brands, errs := LoadBrands(BrandsDir(st.Repo().Dir))
		if len(errs) > 0 {
			return nil, &Refused{errs[0].Error()}
		}
		var used []string
		for _, b := range brands {
			if b.Language == code {
				used = append(used, b.ID)
			}
		}
		if len(used) > 0 {
			return nil, &Refused{"still used by: " + store.FirstUses(used)}
		}
		return []store.SettingsFile{{Path: file}}, nil
	}, nil)
}

// ownFile is the name of the file an exporter brings along in the exporters
// folder: the script it runs, or the template of a document. "" for none.
func (e Exporter) ownFile() string {
	switch e.Type {
	case "script":
		return e.Script
	case "pandoc":
		return e.Template
	}
	return ""
}

// SaveExporter writes ex as u, a director, in place of prev or as a new
// exporter (nil), and own, when it is not nil, as the script or the template ex
// names: over the file the exporter has, but over no other exporter's. A file it
// had and no exporter names any more goes in the same commit. What it has is read
// under the main repo's lock: prev, as the page read it, can be an older one.
// Where a service sends the keys and the findings is an admin's (NeedsAdmin): that
// is asked before the lock, and again under it. A *Refused says why ex cannot be
// saved.
func SaveExporter(st *store.Store, prev *Exporter, ex Exporter, own []byte, u config.User) error {
	name := ex.ownFile()
	inFolder := store.ValidID(name) && !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml")
	switch {
	case !IDRe.MatchString(ex.ID):
		return &Refused{"id: lowercase letters, digits, - and _"}
	case ex.Name == "":
		return &Refused{"name is required"}
	case NeedsAdmin(prev, ex) && !u.IsAdmin:
		return &Refused{AdminOnly}
	case own != nil && !inFolder:
		return &Refused{"invalid file name"}
	}
	data, err := yaml.Marshal(ex)
	if err != nil {
		return err
	}
	file := exportersRel + ex.ID + ".yaml"
	return st.EditSettings("exporters: save "+ex.ID, u, func(read func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		b, err := read(file)
		if prev == nil && err == nil {
			return nil, &Refused{"id already used"}
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		// asked again, of the account and over the exporter as they are now
		var saved *Exporter
		if e, err := Parse(ex.ID+".yaml", b); err == nil {
			saved = &e
		}
		if now, err := st.AccountNow(u); err != nil {
			return nil, err
		} else if NeedsAdmin(saved, ex) && !now.IsAdmin {
			return nil, &Refused{AdminOnly}
		}
		files := []store.SettingsFile{{Path: file, Data: data}}
		if own != nil {
			if saved == nil || saved.ownFile() != name { // its own file is its to renew, also a shared one
				if err := freeFile(st, ex, read); err != nil {
					return nil, err
				}
			}
			files = append(files, store.SettingsFile{Path: exportersRel + name, Data: own, Exec: ex.Type == "script"})
		} else if inFolder {
			left, err := st.Uncommitted(exportersRel+name, ex.Type == "script")
			if err != nil {
				return nil, err
			}
			files = append(files, left...)
		}
		if saved != nil && saved.ownFile() != name {
			files = dropOwnFile(st, *saved, files)
		}
		return files, nil
	}, func() error {
		_, errs := Load(filepath.Join(st.Repo().Dir, filepath.FromSlash(exportersRel)))
		for _, e := range errs {
			if strings.HasPrefix(e.Error(), ex.ID+".yaml:") {
				return &Refused{e.Error()}
			}
		}
		return nil
	})
}

// DeleteExporter removes the exporter id as who, a director, and its script or
// template unless another one names that.
func DeleteExporter(st *store.Store, id string, who store.Actor) error {
	return st.EditSettings("exporters: delete "+id, who, func(read func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		file := id + ".yaml"
		files := []store.SettingsFile{{Path: exportersRel + file}}
		if b, err := read(exportersRel + file); err == nil {
			if ex, err := Parse(file, b); err == nil {
				files = dropOwnFile(st, ex, files)
			}
		}
		return files, nil
	}, nil)
}

// fileUsers are the other exporters that name the file ex brings along. errs is
// not empty when one does not read, which may name it too.
func fileUsers(st *store.Store, ex Exporter) (ids []string, errs []error) {
	all, errs := Load(filepath.Join(st.Repo().Dir, filepath.FromSlash(exportersRel)))
	for _, o := range all {
		if o.ID != ex.ID && path.Clean(o.ownFile()) == ex.ownFile() {
			ids = append(ids, o.ID)
		}
	}
	return ids, errs
}

// freeFile refuses (a *Refused) the file ex brings along when its name is that
// of another exporter's file, or may be because one does not read.
func freeFile(st *store.Store, ex Exporter, read func(string) ([]byte, error)) error {
	users, errs := fileUsers(st, ex)
	if len(users) > 0 {
		return &Refused{ex.ownFile() + " is used by: " + store.FirstUses(users)}
	}
	if len(errs) == 0 {
		return nil
	}
	if _, err := read(exportersRel + ex.ownFile()); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return &Refused{errs[0].Error()}
}

// dropOwnFile adds the removal of the file ex brought along to files. It stays
// when another exporter names it, or may name it because it does not read, and
// when it is in no commit: git refuses to remove a file it never had.
func dropOwnFile(st *store.Store, ex Exporter, files []store.SettingsFile) []store.SettingsFile {
	name := ex.ownFile()
	if !store.ValidID(name) || strings.HasSuffix(name, ".yaml") {
		return files // also a path that leaves the folder
	}
	if users, errs := fileUsers(st, ex); len(errs) > 0 || len(users) > 0 {
		return files
	}
	if _, err := st.Repo().Show("HEAD", exportersRel+name); err != nil {
		return files
	}
	return append(files, store.SettingsFile{Path: exportersRel + name})
}
