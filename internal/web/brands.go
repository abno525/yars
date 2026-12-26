package web

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/abno525/yars/internal/export"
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
	Base                                    string // export.BrandHash of the brand as shown ("" for a new one)
	ID, Name, Cover, Accent, Classification string
	Language, DateFormat                    string   // as export.Brand has them: "" is the first of each list
	Languages, DateFormats                  []option // what a brand can have
	PagePerFinding                          bool
	Ask                                     string // what Delete asks
	Error                                   string
}

// english is the language of a brand that names none.
const english = "en"

// languageRow is a language in the panel under the brands.
type languageRow struct {
	Code    string
	Missing int  // words it does not have: printed in English
	Brands  int  // that are in it
	BuiltIn bool // English
}

type brandSetup struct {
	Rows      []brandRow
	Form      brandForm
	Errors    []string
	Languages []languageRow
	LangError string // why an upload or a deletion of a language was refused
}

func (s *Server) routesBrands(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/export/brands", s.brandPage)
	mux.HandleFunc("POST /e/{eng}/export/brands", s.brandSave)
	mux.HandleFunc("POST /e/{eng}/export/brands/delete", s.brandDelete)
	mux.HandleFunc("GET /e/{eng}/export/brands/languages/{file}", s.languageDownload)
	mux.HandleFunc("POST /e/{eng}/export/brands/languages", s.languageSave)
	mux.HandleFunc("POST /e/{eng}/export/brands/languages/delete", s.languageDelete)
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
	missing, in := map[string]int{}, map[string]int{}
	for _, b := range brands {
		in[b.Language]++
	}
	f.Languages = []option{{Label: english}}
	v.Languages = []languageRow{{Code: english, Brands: in[""], BuiltIn: true}}
	for _, l := range langs {
		missing[l.Code] = len(l.Words.Missing())
		f.Languages = append(f.Languages, option{Value: l.Code, Label: l.Code})
		v.Languages = append(v.Languages, languageRow{Code: l.Code, Missing: missing[l.Code], Brands: in[l.Code]})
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
		Language: b.Language, DateFormat: b.DateFormat, PagePerFinding: b.OwnPages(), Base: export.BrandHash(data, open.Logo), HasLogo: open.Logo != nil}, true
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
	if !ok {
		f = s.newBrand()
	}
	s.renderBrands(w, p, http.StatusOK, f)
}

// newBrand is the editor of a new brand, in YARS's own colours; the first is
// every engagement's.
func (s *Server) newBrand() brandForm {
	f := brandForm{New: true, Cover: "#13233F", Accent: "#F26B1D", Classification: "CONFIDENTIAL", PagePerFinding: true}
	if ents, _ := os.ReadDir(s.brandsDir()); len(ents) == 0 {
		f.ID = export.DefaultBrand
	}
	return f
}

// brandFromForm reads the editor and the logo sent with it (nil: none).
func brandFromForm(r *http.Request) (brandForm, []byte, error) {
	v := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	f := brandForm{New: v("new") == "1", NoLogo: v("nologo") == "1", Base: v("base"),
		ID: v("id"), Name: v("name"), Cover: v("cover"), Accent: v("accent"), Classification: v("classification"),
		Language: v("language"), DateFormat: v("date_format"), PagePerFinding: v("page_per_finding") == "1"}
	_, logo, err := formFile(r, "logo")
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
		err = export.SaveBrand(s.Store, export.BrandSave{Brand: export.Brand{ID: f.ID, Name: f.Name, Cover: f.Cover, Accent: f.Accent,
			Classification: f.Classification, Language: f.Language, DateFormat: f.DateFormat, PagePerFinding: &f.PagePerFinding, Logo: logo}, New: f.New, NoLogo: f.NoLogo, Base: f.Base}, p.User)
	}
	var no *export.Refused
	var changed *export.BrandChanged
	status := http.StatusBadRequest
	switch {
	case err == nil:
		http.Redirect(w, r, "/e/"+p.Eng.ID+"/export/brands?edit="+f.ID, http.StatusSeeOther)
		return
	case errors.As(err, &changed):
		// f is on top of the brand as it is now, or a new one when it is
		// gone: the next save writes
		status, f.New, f.Base = http.StatusConflict, changed.Gone, changed.Hash
	case !errors.As(err, &no):
		s.fail(w, err)
		return
	}
	f.Error = err.Error()
	f.HasLogo = !f.New && export.IDRe.MatchString(f.ID) && s.hasLogo(f.ID)
	s.renderBrands(w, p, status, f)
}

// languageDownload answers the file of a language, en.yaml with every word in
// English: what a translation starts from.
func (s *Server) languageDownload(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.brandBase(w, r); !ok {
		return
	}
	code, ok := strings.CutSuffix(r.PathValue("file"), ".yaml")
	if !ok {
		http.NotFound(w, r)
		return
	}
	b, err := export.LanguageFile(s.Store.Repo().Dir, code)
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+code+`.yaml"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(b)
}

// languageSave takes the file of a language; its name is the language's code.
func (s *Server) languageSave(w http.ResponseWriter, r *http.Request) {
	p, ok := s.brandBase(w, r)
	if !ok {
		return
	}
	if err := r.ParseMultipartForm(formMax); !errors.Is(err, http.ErrNotMultipart) && badForm(w, r, err) {
		return
	}
	name, data, err := formFile(r, "file")
	switch {
	case err != nil:
	case data == nil:
		err = &export.Refused{Msg: "choose a file"}
	default:
		err = export.SaveLanguage(s.Store, name, data, p.User)
	}
	s.languageDone(w, r, p, err)
}

func (s *Server) languageDelete(w http.ResponseWriter, r *http.Request) {
	if p, ok := s.brandBase(w, r); ok {
		s.languageDone(w, r, p, export.DeleteLanguage(s.Store, r.PostFormValue("code"), p.User))
	}
}

// languageDone answers an upload or a deletion of a language that ended with
// err: the page again, with the reason in the panel when it was refused.
func (s *Server) languageDone(w http.ResponseWriter, r *http.Request, p *page, err error) {
	var no *export.Refused
	switch {
	case err == nil:
		http.Redirect(w, r, "/e/"+p.Eng.ID+"/export/brands#languages", http.StatusSeeOther)
	case errors.As(err, &no):
		p.ExportV.Brands.LangError = no.Msg
		s.renderBrands(w, p, http.StatusBadRequest, s.newBrand())
	default:
		s.fail(w, err)
	}
}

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
	err := export.DeleteBrand(s.Store, id, p.User)
	var no *export.Refused
	switch {
	case err == nil:
		http.Redirect(w, r, "/e/"+p.Eng.ID+"/export/brands", http.StatusSeeOther)
	case errors.As(err, &no):
		f.Error = no.Msg
		s.renderBrands(w, p, http.StatusBadRequest, f)
	default:
		s.fail(w, err)
	}
}
