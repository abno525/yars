package export

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// The folders of the brands and of the exporters in the main repository.
const (
	brandsRel    = ".yars/brands/"
	exportersRel = ".yars/exporters/"
)

// Refused is why a brand or an exporter is not saved or deleted, in words for
// whoever edits it.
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
		return files, nil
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

// SaveExporter writes ex as u, a director, in place of prev or as a new
// exporter (nil). Where a service sends the keys and the findings is an
// admin's (NeedsAdmin). A *Refused says why ex cannot be saved.
func SaveExporter(st *store.Store, prev *Exporter, ex Exporter, u config.User) error {
	switch {
	case !IDRe.MatchString(ex.ID):
		return &Refused{"id: lowercase letters, digits, - and _"}
	case ex.Name == "":
		return &Refused{"name is required"}
	case NeedsAdmin(prev, ex) && !u.IsAdmin:
		return &Refused{AdminOnly}
	}
	data, err := yaml.Marshal(ex)
	if err != nil {
		return err
	}
	file := exportersRel + ex.ID + ".yaml"
	return st.EditSettings("exporters: save "+ex.ID, u, func(read func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		if _, err := read(file); prev == nil && err == nil {
			return nil, &Refused{"id already used"}
		} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return []store.SettingsFile{{Path: file, Data: data}}, nil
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

// DeleteExporter removes the exporter id as who, a director.
func DeleteExporter(st *store.Store, id string, who store.Actor) error {
	return st.EditSettings("exporters: delete "+id, who, func(func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		return []store.SettingsFile{{Path: exportersRel + id + ".yaml"}}, nil
	}, nil)
}
