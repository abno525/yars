package web

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/store"
)

// brandRow is a brand in the editor's table.
type brandRow struct {
	ID, Name, Cover, Accent, Classification string
	Language                                string
	Missing                                 int // words its language does not have: printed in English
	Engagements                             int // that print with it
	Editing                                 bool
}

// brandForm is the brand editor.
type brandForm struct {
	New, HasLogo, NoLogo                    bool
	Base                                    string // brandHash of the brand as shown ("" for a new one)
	ID, Name, Cover, Accent, Classification string
	Language, DateFormat                    string   // as export.Brand has them: "" is the first of each list
	Languages, DateFormats                  []option // what a brand can have
	Ask                                     string   // what Delete asks
	Error                                   string
}

// english is the language of a brand that names none.
const english = "en"

type brandSetup struct {
	Rows   []brandRow
	Form   brandForm
	Errors []string
}

const brandsRel = ".yars/brands/"

// staleBrand is the answer (409) to a save of a brand that somebody saved or
// deleted meanwhile.
const staleBrand = "The brand changed since you read it"

func (s *Server) routesBrands(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/export/brands", s.brandPage)
	mux.HandleFunc("POST /e/{eng}/export/brands", s.brandSave)
	mux.HandleFunc("POST /e/{eng}/export/brands/delete", s.brandDelete)
}

// brandBase is the Brands page for a director; ok false: answered. The
// brands are the server's: an archived engagement's page edits them too.
func (s *Server) brandBase(w http.ResponseWriter, r *http.Request) (*page, bool) {
	if s.Export == nil {
		http.NotFound(w, r)
		return nil, false
	}
	p, err := s.base(r, r.PathValue("eng"))
	if err == nil {
		err = p.engsErr // the table counts the engagements
	}
	if err != nil {
		s.fail(w, err)
		return nil, false
	}
	if !p.Director { // a brand is every engagement's
		http.Error(w, "only a director can edit brands", http.StatusForbidden)
		return nil, false
	}
	return p, true
}

// renderBrands answers the page: the brands as they are now and the editor f.
func (s *Server) renderBrands(w http.ResponseWriter, p *page, status int, f brandForm) {
	v := &p.ExportV.Brands
	brands, errs := export.LoadBrands(s.brandsDir())
	for _, err := range errs {
		v.Errors = append(v.Errors, err.Error())
	}
	langs, errs := export.LoadLanguages(export.LanguagesDir(s.Store.Repo().Dir))
	for _, err := range errs {
		v.Errors = append(v.Errors, "languages/"+err.Error())
	}
	missing := map[string]int{}
	f.Languages = []option{{Label: english}}
	for _, l := range langs {
		missing[l.Code] = len(l.Words.Missing())
		f.Languages = append(f.Languages, option{Value: l.Code, Label: l.Code})
	}
	if _, ok := missing[f.Language]; !ok && f.Language != "" { // it stays what was picked
		f.Languages = append(f.Languages, option{Value: f.Language, Label: f.Language})
	}
	for _, d := range export.DateFormats {
		f.DateFormats = append(f.DateFormats, option{Value: d, Label: d})
	}
	for _, b := range brands {
		if err := s.languageGone(b); err != nil {
			v.Errors = append(v.Errors, err.Error())
		}
		row := brandRow{ID: b.ID, Name: b.Name, Cover: b.Cover, Accent: b.Accent, Classification: b.Classification,
			Language: cmp.Or(b.Language, english), Missing: missing[b.Language], Editing: !f.New && b.ID == f.ID}
		for _, eng := range p.Engagements { // a director sees them all
			if eng.Brand == b.ID || eng.Brand == "" && b.ID == export.DefaultBrand {
				row.Engagements++
			}
		}
		if row.Editing {
			f.Ask = askDelete(row)
		}
		v.Rows = append(v.Rows, row)
	}
	v.Form = f
	s.renderStatus(w, status, "brands.html", p)
}

// languageGone is why the brand b does not open when the file of its language is
// not there. One that does not read has an error of its own.
func (s *Server) languageGone(b export.Brand) error {
	if b.Language == "" {
		return nil
	}
	file := b.Language + ".yaml"
	if _, err := os.Stat(filepath.Join(export.LanguagesDir(s.Store.Repo().Dir), file)); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s.yaml: language: there is no .yars/languages/%s", b.ID, file)
	}
	return nil
}

// askDelete is what Delete asks. Engagements that name no brand print the
// brand "default" and do not keep it from being deleted: it says how many.
func askDelete(b brandRow) string {
	ask := "Delete the brand " + b.ID + "?"
	switch {
	case b.ID != export.DefaultBrand || b.Engagements == 0:
		return ask
	case b.Engagements == 1:
		return ask + " 1 engagement prints it"
	}
	return fmt.Sprintf("%s %d engagements print it", ask, b.Engagements)
}

// brandHash is the hash of a brand as it was read: its file and its logo (nil:
// none).
func brandHash(file, logo []byte) string { return store.BodyHash(string(file) + string(logo)) }

// formOfBrand fills the editor from brand id; false when there is none that
// reads. One whose language is gone does: it is put right here. The values and
// their hash are of one read of the file.
func (s *Server) formOfBrand(id string) (brandForm, bool) {
	if id == "" {
		return brandForm{}, false
	}
	open, err := export.ReadBrand(s.brandsDir(), id) // checks the ID before a path is made of it
	if err != nil {
		return brandForm{}, false
	}
	data, err := os.ReadFile(filepath.Join(s.brandsDir(), id+".yaml"))
	if err != nil {
		return brandForm{}, false
	}
	b, err := export.ParseBrand(id+".yaml", data)
	if err != nil {
		return brandForm{}, false
	}
	return brandForm{ID: id, Name: b.Name, Cover: b.Cover, Accent: b.Accent, Classification: b.Classification,
		Language: b.Language, DateFormat: b.DateFormat, Base: brandHash(data, open.Logo), HasLogo: open.Logo != nil}, true
}

// hasLogo reports whether brand id has a logo.
func (s *Server) hasLogo(id string) bool {
	_, err := os.Stat(filepath.Join(s.brandsDir(), id+".png"))
	return err == nil
}

func (s *Server) brandPage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.brandBase(w, r)
	if !ok {
		return
	}
	f, ok := s.formOfBrand(r.URL.Query().Get("edit"))
	if !ok { // a new brand, in YARS's own colours; the first is every engagement's
		f = brandForm{New: true, Cover: "#13233F", Accent: "#F26B1D", Classification: "CONFIDENTIAL"}
		if ents, _ := os.ReadDir(s.brandsDir()); len(ents) == 0 {
			f.ID = export.DefaultBrand
		}
	}
	s.renderBrands(w, p, http.StatusOK, f)
}

// brandFromForm reads the editor and the logo sent with it (nil: none).
func brandFromForm(r *http.Request) (brandForm, []byte, error) {
	v := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	f := brandForm{New: v("new") == "1", NoLogo: v("nologo") == "1", Base: v("base"),
		ID: v("id"), Name: v("name"), Cover: v("cover"), Accent: v("accent"), Classification: v("classification"),
		Language: v("language"), DateFormat: v("date_format")}
	file, _, err := r.FormFile("logo")
	if errors.Is(err, http.ErrMissingFile) || errors.Is(err, http.ErrNotMultipart) {
		return f, nil, nil
	}
	if err != nil {
		return f, nil, err
	}
	defer file.Close()
	logo, err := io.ReadAll(file) // the whole form is at most formMax; an empty file is not nil
	return f, logo, err
}

func (s *Server) brandSave(w http.ResponseWriter, r *http.Request) {
	p, ok := s.brandBase(w, r)
	if !ok {
		return
	}
	if err := r.ParseMultipartForm(formMax); !errors.Is(err, http.ErrNotMultipart) && badForm(w, r, err) {
		return
	}
	f, logo, err := brandFromForm(r)
	if err == nil {
		err = s.saveBrand(p, &f, logo)
	}
	var de *destErr
	switch {
	case err == nil:
		http.Redirect(w, r, "/e/"+p.Eng.ID+"/export/brands?edit="+f.ID, http.StatusSeeOther)
	case errors.As(err, &de):
		status := http.StatusBadRequest
		if de.msg == staleBrand {
			status = http.StatusConflict
		}
		f.Error = de.msg
		f.HasLogo = !f.New && export.IDRe.MatchString(f.ID) && s.hasLogo(f.ID)
		s.renderBrands(w, p, status, f)
	default:
		s.fail(w, err)
	}
}

// saveBrand writes the brand of the editor f and its logo in one commit. A
// *destErr is for the editor's error slot. After staleBrand f is on top of
// the brand as it is now, or a new one when it is gone: the next save writes.
func (s *Server) saveBrand(p *page, f *brandForm, logo []byte) error {
	if !export.IDRe.MatchString(f.ID) {
		return &destErr{"id: lowercase letters, digits, - and _"}
	}
	data, err := yaml.Marshal(export.Brand{Name: f.Name, Cover: f.Cover, Accent: f.Accent, Classification: f.Classification,
		Language: f.Language, DateFormat: f.DateFormat})
	if err != nil {
		return err
	}
	b, err := export.ParseBrand(f.ID+".yaml", data)
	if err == nil && logo != nil {
		err = export.CheckLogo(logo)
	}
	if err != nil {
		return &destErr{err.Error()}
	}
	if data, err = yaml.Marshal(b); err != nil { // the colours as a brand keeps them
		return err
	}
	file, logoFile := brandsRel+f.ID+".yaml", brandsRel+f.ID+".png"
	return s.Store.EditSettings("brands: save "+f.ID, author(p.User), func(read func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		was, err := read(file)
		gone := errors.Is(err, fs.ErrNotExist)
		if err != nil && !gone {
			return nil, err
		}
		if f.New && !gone {
			return nil, &destErr{"id already used"}
		}
		logoWas, err := read(logoFile)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if hash := brandHash(was, logoWas); !f.New && (gone || hash != f.Base) {
			f.New, f.Base = gone, hash
			return nil, &destErr{staleBrand}
		}
		files := []store.SettingsFile{{Path: file, Data: data}}
		switch {
		case logo != nil:
			return append(files, store.SettingsFile{Path: logoFile, Data: logo}), nil
		case f.NoLogo, f.New: // a new brand has no logo somebody left there
			return dropLogo(files, logoFile, read)
		}
		return files, nil
	}, func() error {
		if _, err := export.OpenBrand(s.brandsDir(), f.ID); err != nil { // the logo it keeps is broken, or its language
			return &destErr{err.Error()}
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

// brandDelete removes a brand and its logo. An engagement that names it
// refuses that; so does one whose engagement.yaml does not read, which might.
func (s *Server) brandDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := s.brandBase(w, r)
	if !ok {
		return
	}
	id := r.PostFormValue("id")
	f, ok := s.formOfBrand(id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	err := s.Store.EditSettings("brands: delete "+id, author(p.User), func(read func(string) ([]byte, error)) ([]store.SettingsFile, error) {
		file := brandsRel + id + ".yaml"
		if _, err := read(file); errors.Is(err, fs.ErrNotExist) { // deleted meanwhile
			return nil, store.ErrNotFound
		}
		users, err := s.Store.BrandUse(id)
		switch {
		case errors.Is(err, store.ErrInvalidValue):
			return nil, &destErr{err.Error()}
		case err != nil:
			return nil, err
		case len(users) > 0:
			return nil, &destErr{"still used by: " + store.FirstUses(users)}
		}
		return dropLogo([]store.SettingsFile{{Path: file}}, brandsRel+id+".png", read)
	}, nil)
	var de *destErr
	switch {
	case err == nil:
		http.Redirect(w, r, "/e/"+p.Eng.ID+"/export/brands", http.StatusSeeOther)
	case errors.As(err, &de):
		f.Error = de.msg
		s.renderBrands(w, p, http.StatusBadRequest, f)
	default:
		s.fail(w, err)
	}
}
