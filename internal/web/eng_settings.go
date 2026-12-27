package web

import (
	"cmp"
	"errors"
	"net/http"
	"slices"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// engSettingsView is the Settings tab.
type engSettingsView struct {
	CanEdit bool // the General details (directors, leads of the engagement)
	CanTeam bool // the team (they, and admins)
	CanLead bool // … and who leads it (directors and admins)
	Error   string
	Saved   bool // a save of the General panel led here
	// AIOn: the engagement's AI switch (engagement.yaml's ai key), read from
	// the file now; a director flips it, everyone else sees it
	AIOn    bool
	Form    store.Engagement
	Was     store.Engagement // the name, client and dates the form was made with
	Members []member
	Others  []option
	// Brands are what a director picks the report's brand from (Value = ID,
	// "" first), BrandWas the one the form was made with; everyone else reads
	// BrandName
	Brands              []option
	BrandWas, BrandName string
	// Risks are what a director picks the overall risk from ("" first),
	// RiskWas the one the form was made with; everyone else reads RiskName
	Risks             []option
	RiskWas, RiskName string
	// Testers is the line of names on the report's cover as a director typed
	// it, TestersWas the one the form was made with ("" for one that cannot
	// print), TestersAuto what prints when none is typed
	Testers, TestersWas, TestersAuto string
	// TeamCols is the team table's column count: User, Role (not in the simple
	// workflow) and Action (with CanTeam)
	TeamCols int
}

// refusedSettings is a save of the General panel that was refused: what its
// form sent, with the values that form was made with, and why.
type refusedSettings struct {
	form, was                     store.Engagement
	brandWas, riskWas, testersWas string
	msg                           string
}

// renderEngSettings answers the Settings tab: with ref, what a refused save
// sent; nil: the engagement as it is.
func (s *Server) renderEngSettings(w http.ResponseWriter, r *http.Request, status int, ref *refusedSettings) {
	p, err := s.tabPage(r, "settings")
	if err != nil {
		s.fail(w, err)
		return
	}
	v := engSettingsView{CanEdit: p.CanManage && !p.Archive.On, CanTeam: (canEngs(p.User) || p.CanManage) && !p.Archive.On, CanLead: canEngs(p.User), Form: p.Eng, Was: p.Eng, BrandWas: p.Eng.Brand, RiskWas: string(p.Eng.Risk), Testers: p.Eng.TypedTesters(), TestersWas: p.Eng.TypedTesters(), TeamCols: 1}
	if !s.flow().Simple {
		v.TeamCols++
	}
	if v.CanTeam {
		v.TeamCols++
	}
	if ref != nil {
		v.Error, v.Form, v.Was, v.BrandWas, v.RiskWas = ref.msg, ref.form, ref.was, ref.brandWas, ref.riskWas
		if r.PostForm.Has("testers") { // as it was sent: a line that is refused is typed again from there
			v.Testers, v.TestersWas = r.PostForm.Get("testers"), ref.testersWas
		}
	}
	auto := p.Eng
	auto.Testers = ""
	if v.TestersAuto, err = s.testersOf(auto); err != nil {
		s.fail(w, err)
		return
	}
	v.TestersAuto = cmp.Or(v.TestersAuto, noTesters)
	if v.CanEdit {
		v.Brands = s.brandOptions(v.Form.Brand)
		v.Risks = riskOptions(s.conf(), string(v.Form.Risk))
	} else {
		v.BrandName = s.brandName(p.Eng.Brand)
		v.RiskName = cmp.Or(string(p.Eng.Risk), noRisk)
	}
	if e, err := s.Store.Engagement(p.Eng.ID); err == nil {
		v.AIOn = !e.AIOff() // a file that does not read shows as off
	}
	if err := s.teamLists(&v, p.Eng.ID); err != nil {
		s.fail(w, err)
		return
	}
	v.Saved = s.justSaved(r) != ""
	p.EngSettings = v
	s.renderStatus(w, status, "eng_settings.html", p)
}

// noBrand is the label of an engagement that names no brand: its reports
// print the brand "default", or YARS's own cover without one.
const noBrand = "Default"

// brandOptions are the brands an engagement can have, by name, with their IDs:
// two may have one name. now is the one it has, which stays, as its ID, when
// it does not open.
func (s *Server) brandOptions(now string) []option {
	brands, _ := export.LoadBrands(s.brandsDir()) // Export › Brands says what is broken
	out := []option{{Label: noBrand}}
	if now != "" && !slices.ContainsFunc(brands, func(b export.Brand) bool { return b.ID == now }) {
		out = append(out, option{Value: now, Label: now})
	}
	for _, b := range brands {
		out = append(out, option{Value: b.ID, Label: b.Name + " · " + b.ID})
	}
	return out
}

// brandName is the name of an engagement's brand id, its ID when it does not
// read.
func (s *Server) brandName(id string) string {
	if id == "" {
		return noBrand
	}
	b, err := export.ReadBrand(s.brandsDir(), id)
	if err != nil {
		return id
	}
	return b.Name
}

// noRisk is the label of an engagement without an overall risk: its reports
// print none.
const noRisk = "—"

// riskOptions are the overall risks an engagement can have: none, and the
// severities in config order. now is the one it has, which stays when it is no
// severity.
func riskOptions(cfg config.Config, now string) []option {
	out := []option{{Label: noRisk}}
	for _, sev := range cfg.Severities {
		out = append(out, option{Value: sev, Label: sev})
	}
	if now != "" && !slices.Contains(cfg.Severities, now) {
		out = append(out, option{Value: now, Label: now})
	}
	return out
}

// noTesters is the Testers line of an engagement with nobody to name, as the
// cover prints it.
const noTesters = "—"

// engAuthors are the authors, finders and co-authors of eng's findings that are
// not withdrawn.
func (s *Server) engAuthors(eng string) (authors, finders, coAuthors []string, err error) {
	rows, err := s.Index.Rows(index.Query{EngID: eng})
	if err != nil {
		return nil, nil, nil, err
	}
	for _, row := range rows {
		if workflow.Active(row.Status) {
			authors, coAuthors = append(authors, row.Author), append(coAuthors, row.CoAuthors...)
			if !row.IsRetest { // who found it tested its source, not this retest
				finders = append(finders, row.Finders...)
			}
		}
	}
	return authors, finders, coAuthors, nil
}

// testersOf is the line of testers a report of eng prints now ("" for nobody).
func (s *Server) testersOf(eng store.Engagement) (string, error) {
	authors, finders, coAuthors, err := s.engAuthors(eng.ID)
	if err != nil {
		return "", err
	}
	return s.Store.Testers(eng, authors, finders, coAuthors...)
}

func (s *Server) engSettings(w http.ResponseWriter, r *http.Request) {
	s.renderEngSettings(w, r, http.StatusOK, nil)
}

func (s *Server) engSettingsSave(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	e, err := s.Store.Engagement(eng)
	if err != nil {
		s.fail(w, err)
		return
	}
	u := auth.UserFrom(r.Context())
	// only what was changed on the form is saved: a page opened before somebody
	// else changed a field does not put the older value back, nor does a save
	// at the same moment (ChangeEngagement)
	read, was := e, e
	for name, f := range map[string]struct{ now, was *string }{"name": {&e.Name, &was.Name}, "client": {&e.Client, &was.Client}, "start": {&e.Start, &was.Start}, "end": {&e.End, &was.End}} {
		v, before := r.FormValue(name), r.FormValue(name+"_was")
		if !r.PostForm.Has(name + "_was") {
			*f.now = v
		} else if v != before {
			*f.now, *f.was = v, before
		}
	}
	brandWas, riskWas, testersWas := e.Brand, string(e.Risk), r.FormValue("testers_was")
	refuse := func(msg string) {
		s.renderEngSettings(w, r, http.StatusBadRequest, &refusedSettings{e, was, brandWas, riskWas, testersWas, msg})
	}
	if line := r.FormValue("testers"); r.PostForm.Has("testers") && line != testersWas {
		e.Testers = store.NameLine(line)
	}
	if pick, was := r.FormValue("risk"), r.FormValue("risk_was"); r.PostForm.Has("risk") && pick != was {
		e.Risk, riskWas = store.RiskName(pick), was
	}
	if pick, was := r.FormValue("brand"), r.FormValue("brand_was"); r.PostForm.Has("brand") && pick != was {
		e.Brand, brandWas = pick, was
		if _, err := export.OpenBrand(s.brandsDir(), pick); err != nil && canManage(s.in(r, eng)) { // the store refuses anybody else
			refuse(err.Error())
			return
		}
	}
	err = s.Store.ChangeEngagement(read, e, u)
	if errors.Is(err, store.ErrInvalidValue) {
		refuse(store.Refusal(err))
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.backSaved(w, r, "/e/"+eng+"/settings", "general")
}

// engAIToggle turns the engagement's AI on or off (a director; the store
// checks it, commits engagement.yaml and audits the change).
func (s *Server) engAIToggle(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	if err := s.Store.SetEngagementAI(eng, r.FormValue("on") == "1", auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/e/"+eng+"/settings", http.StatusSeeOther)
}
