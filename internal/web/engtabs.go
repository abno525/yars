package web

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// engTabs is the tab bar under an engagement's title; On is the open tab.
type engTabs struct {
	Items []link
	On    string
}

// overviewView is the Overview tab: its numbers as tiles and bars only,
// and the client's contacts and the test accounts (nil without a database).
type overviewView struct {
	Contacts     *contactsView
	TestAccounts *testAccountsView
	Tiles        []tile
	SevTiles     []tile // one per configured severity with its count, then Not Defined for unscored drafts (an empty slot when there are none)
	Bars         boardBars
	OpenTotal    int
}

type tile struct {
	Label, Value string
	Slot         bool // an empty place kept for a tile
}

// chartRow is one bar of a chart: W is its share in percent of the
// largest row (the bar's length).
type chartRow struct {
	Key  string
	N    int
	W    string
	Pct  int
	Zero bool
}

// reportView is the Report tab: the report-level sections, the scope lists, the
// sections' pictures, the totals and the order of the findings.
type reportView struct {
	Panels   []panel
	Targets  []targetsView
	Attach   *attachView
	Severity []chartRow
	Total    int
	Order    orderView
}

// member is a row of the Team panel: an account, its own role, and the one it
// has on the team as it is stored ("" none) and as it is called.
type member struct {
	Name, Account, Role, RoleName string
	CanSet                        bool // the viewer may change its role and remove it
}

// engSettingsView is the Settings tab.
type engSettingsView struct {
	CanEdit bool // the General details (directors, leads of the engagement)
	CanTeam bool // the team (they, and admins)
	CanLead bool // … and who leads it (directors and admins)
	Error   string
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
	// TeamCols is the team table's column count: User, Role, Action; the
	// simple workflow has no Role column
	TeamCols int
}

func (s *Server) routesEngTabs(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/overview", s.engOverview)
	s.routesContacts(mux)
	s.routesTestAccounts(mux)
	mux.HandleFunc("GET /e/{eng}/report", s.engReport)
	mux.HandleFunc("GET /e/{eng}/report/s/{section}", s.reportSection)
	mux.HandleFunc("GET /e/{eng}/report/s/{section}/edit", s.reportSectionEdit)
	mux.HandleFunc("POST /e/{eng}/report/s/{section}", s.reportSectionSave)
	mux.HandleFunc("POST /e/{eng}/report/order", s.reportOrder)
	s.routesTargets(mux)
	s.routesReportAttach(mux)
	s.routesCoverage(mux)
	mux.HandleFunc("GET /e/{eng}/settings", s.engSettings)
	mux.HandleFunc("POST /e/{eng}/settings", s.engSettingsSave)
	mux.HandleFunc("POST /e/{eng}/settings/ai", s.engAIToggle)
	mux.HandleFunc("POST /e/{eng}/settings/team", s.engTeamAdd)
	mux.HandleFunc("POST /e/{eng}/settings/team/remove", s.engTeamRemove)
	mux.HandleFunc("POST /e/{eng}/settings/team/role", s.engTeamRole)
}

// tabsFor fills the tab bar with tab ("findings", "board", "scans",
// "overview", "report", "coverage", "settings") on. Team board counts the notes
// with something new to the user; it and Scans need the database (not on a
// local clone).
func (s *Server) tabsFor(p *page, tab string) error {
	sum, err := s.Index.Summary(p.Eng.ID)
	if err != nil {
		return err
	}
	base := "/e/" + p.Eng.ID
	p.ETab.On = tab
	p.ETab.Items = append(p.ETab.Items, link{Key: "findings", Label: "Findings · " + strconv.Itoa(sum.Total), URL: base, Active: tab == "findings"})
	if s.Store.DB() != nil {
		n, err := s.Store.UnseenCount(p.User, p.Eng.ID)
		if err != nil {
			return err
		}
		p.ETab.Items = append(p.ETab.Items, link{Key: "board", Label: "Team board", URL: base + "/board", Active: tab == "board", Count: n, Keys: "T B"},
			link{Key: "scans", Label: "Scans", URL: base + "/scans", Active: tab == "scans", Keys: "Z"})
	}
	// the keys open the tabs (keys.js yarsFire); e is Export's, in the head, s is
	// Settings' and c copies the clone command: Scans has z and Coverage v
	for _, t := range []struct{ key, label, url, keys string }{
		{"overview", "Overview", base + "/overview", "O"}, {"report", "Report", base + "/report", "R"},
		{"coverage", "Coverage", base + "/coverage", "V"}, {"settings", "Settings", base + "/settings", "S"},
	} {
		p.ETab.Items = append(p.ETab.Items, link{Key: t.key, Label: t.label, URL: t.url, Active: t.key == tab, Keys: t.keys})
	}
	return nil
}

// tabPage is the common data of an engagement tab.
func (s *Server) tabPage(r *http.Request, tab string) (*page, error) {
	p, err := s.base(r, r.PathValue("eng"))
	if err != nil {
		return nil, err
	}
	if err := s.tabsFor(p, tab); err != nil {
		return nil, err
	}
	if p.Eng.Type == "retest" {
		p.IsRetest = true
		p.Source = s.sourceOf(p)
	}
	return p, nil
}

// sourceOf is the engagement p's retest was made of, for the page's head: empty
// when it is gone or its user cannot open it. The head then has the ID alone,
// which the retest's own engagement.yaml says.
func (s *Server) sourceOf(p *page) store.Engagement {
	if !s.Store.CanSee(p.User, p.Eng.Source) {
		return store.Engagement{}
	}
	e, _ := s.Store.Engagement(p.Eng.Source)
	return e
}

// chartOf turns counts into chart rows scaled to the largest.
func chartOf(cs []index.Count) []chartRow {
	top := 0
	for _, c := range cs {
		top = max(top, c.N)
	}
	out := make([]chartRow, 0, len(cs))
	for _, c := range cs {
		r := chartRow{Key: c.Key, N: c.N, Pct: c.Pct, Zero: c.N == 0, W: "0"}
		if top > 0 {
			r.W = pctStr(c.N, top)
		}
		out = append(out, r)
	}
	return out
}

func (s *Server) engOverview(w http.ResponseWriter, r *http.Request) {
	p, err := s.tabPage(r, "overview")
	if err != nil {
		s.fail(w, err)
		return
	}
	sum, err := s.Index.Summary(p.Eng.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	rows, err := s.Index.Rows(index.Query{EngID: p.Eng.ID})
	if err != nil {
		s.fail(w, err)
		return
	}
	v := overviewView{Bars: overviewBars(sum)}
	for _, row := range rows {
		v.OpenTotal += row.OpenThreads
	}
	v.Tiles = []tile{
		{Label: "Findings", Value: strconv.Itoa(sum.Total)}, {Label: "Complete or reported", Value: strconv.Itoa(sum.Done)},
		{Label: "Progress", Value: strconv.Itoa(sum.Progress) + " %"}, {Label: "Open threads", Value: strconv.Itoa(v.OpenTotal)},
	}
	for _, c := range sum.Severities {
		v.SevTiles = append(v.SevTiles, tile{Label: workflow.StatusTitle(c.Key), Value: strconv.Itoa(c.N)})
	}
	if sum.Unscored > 0 {
		v.SevTiles = append(v.SevTiles, tile{Label: "Not Defined", Value: strconv.Itoa(sum.Unscored)})
	} else {
		v.SevTiles = append(v.SevTiles, tile{Slot: true}) // its place kept: nothing moves when one comes
	}
	if s.Store.DB() != nil {
		c, err := s.contactsOf(w, r)
		if err != nil {
			s.fail(w, err)
			return
		}
		a, err := s.testAccountsOf(w, r)
		if err != nil {
			s.fail(w, err)
			return
		}
		v.Contacts, v.TestAccounts = &c, &a
	}
	p.Overview = v
	s.render(w, "eng_overview.html", p)
}

// reportPanel is one report-level section as a panel (no Comment; no Edit
// while archived). as are the pictures of the report sections.
func (s *Server) reportPanel(eng, name string, as []store.Attachment) (panel, error) {
	body, err := s.Store.ReportSection(eng, name)
	if err != nil {
		return panel{}, err
	}
	p := panel{Name: name, Anchor: anchor(name), Raw: strings.Trim(body, "\n"), Base: store.BodyHash(body), ReadOnly: true}
	if s.conf().Appendix(name) {
		p.Tag = "Appendix"
	}
	if strings.TrimSpace(body) != "" {
		p.HTML = linkReportAttachments(s.renderMD(body), eng, as)
	}
	base := "/e/" + eng + "/report/s/" + url.PathEscape(name)
	p.SaveURL, p.PreviewURL = base, "/e/"+eng+"/preview?report=1"
	if !s.Store.Archived(eng) {
		p.EditURL = base + "/edit"
	}
	return p, nil
}

// reportEditor is reportPanel for the section's editor, or for an answer with
// that section alone: with the pictures it can insert.
func (s *Server) reportEditor(r *http.Request, eng, name string) (panel, error) {
	as, err := s.Store.ReportAttachments(eng)
	if err != nil {
		return panel{}, err
	}
	p, err := s.reportPanel(eng, name, as)
	p.Attach = s.reportAttachFor(r, eng, as)
	return p, err
}

func (s *Server) engReport(w http.ResponseWriter, r *http.Request) {
	p, err := s.tabPage(r, "report")
	if err != nil {
		s.fail(w, err)
		return
	}
	as, err := s.Store.ReportAttachments(p.Eng.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Report.Attach = s.reportAttachFor(r, p.Eng.ID, as)
	for _, n := range s.conf().ReportSections {
		pn, err := s.reportPanel(p.Eng.ID, n, as)
		if err != nil {
			s.fail(w, err)
			return
		}
		p.Report.Panels = append(p.Report.Panels, pn)
	}
	if p.Report.Targets, err = s.targetsPanels(p.Eng.ID); err != nil {
		s.fail(w, err)
		return
	}
	sum, err := s.Index.Summary(p.Eng.ID)
	if err != nil {
		s.fail(w, err)
		return
	}
	// the total is the sum of the rows; findings without a severity are the last
	counts := sum.Severities
	if sum.Unscored > 0 {
		counts = append(slices.Clone(counts), index.Count{Key: "none", N: sum.Unscored})
	}
	p.Report.Severity = chartOf(counts)
	for _, c := range counts {
		p.Report.Total += c.N
	}
	if p.Report.Order, err = s.orderPanel(p.Eng.ID); err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, "eng_report.html", p)
}

// reportName checks the {section} is a configured report section.
func (s *Server) reportName(w http.ResponseWriter, r *http.Request) (string, bool) {
	eng, name := r.PathValue("eng"), r.PathValue("section")
	if _, err := s.Store.Engagement(eng); err != nil {
		s.fail(w, err)
		return "", false
	}
	if !slices.Contains(s.conf().ReportSections, name) {
		http.NotFound(w, r)
		return "", false
	}
	return name, true
}

func (s *Server) reportSection(w http.ResponseWriter, r *http.Request) {
	name, ok := s.reportName(w, r)
	if !ok {
		return
	}
	pn, err := s.reportEditor(r, r.PathValue("eng"), name)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "eng_report.html", "panel", pn)
}

func (s *Server) reportSectionEdit(w http.ResponseWriter, r *http.Request) {
	name, ok := s.reportName(w, r)
	if !ok {
		return
	}
	eng := r.PathValue("eng")
	if s.Store.Archived(eng) {
		s.fail(w, store.ErrArchived)
		return
	}
	pn, err := s.reportEditor(r, eng, name)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "eng_report.html", "editor", pn)
}

func (s *Server) reportSectionSave(w http.ResponseWriter, r *http.Request) {
	name, ok := s.reportName(w, r)
	if !ok {
		return
	}
	eng, body := r.PathValue("eng"), r.FormValue("body")
	err := s.Store.UpdateReportSection(eng, name, body, r.FormValue("base"), author(auth.UserFrom(r.Context())))
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrInvalidBody) {
		pn, perr := s.reportEditor(r, eng, name)
		if perr != nil {
			s.fail(w, perr)
			return
		}
		pn.Raw, pn.Error = body, err.Error()
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrConflict) {
			status, pn.Error = http.StatusConflict, "The section changed since you read it"
			pn.Current, pn.Conflict = pn.HTML, true
		}
		s.execStatus(w, status, "eng_report.html", "editor", pn)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	pn, err := s.reportEditor(r, eng, name)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.exec(w, "eng_report.html", "panel", pn)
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
	v := engSettingsView{CanEdit: p.CanManage && !p.Archive.On, CanTeam: (canEngs(p.User) || p.CanManage) && !p.Archive.On, CanLead: canEngs(p.User), Form: p.Eng, Was: p.Eng, BrandWas: p.Eng.Brand, RiskWas: string(p.Eng.Risk), Testers: p.Eng.TypedTesters(), TestersWas: p.Eng.TypedTesters(), TeamCols: 3}
	if s.flow().Simple {
		v.TeamCols = 2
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

// teamLists fills the Team panel's lists: the engagement's team, and, only
// for a viewer who can change the team (v.CanTeam), the accounts that could
// join it. Everyone else gets no account from outside the team.
func (s *Server) teamLists(v *engSettingsView, eng string) error {
	members, err := s.Store.Members(eng)
	if err != nil {
		return err
	}
	users, err := s.Store.DB().Users()
	if err != nil {
		return err
	}
	roles, err := s.Store.DB().TeamRoles(eng)
	if err != nil {
		return err
	}
	for _, u := range users {
		if slices.Contains(members, u.Username) {
			role := roles[u.Username]
			v.Members = append(v.Members, member{Name: u.Username, Account: u.Role, Role: role, RoleName: cmp.Or(memberRoles[role], u.Role),
				CanSet: v.CanTeam && (v.CanLead || role != store.MemberLead)})
		} else if v.CanTeam && !u.Disabled {
			v.Others = append(v.Others, option{Value: u.Username, Label: u.Role})
		}
	}
	return nil
}

// memberRoles are the names of the roles on a team.
var memberRoles = map[string]string{store.MemberReviewer: "Reviewer", store.MemberLead: "Lead"}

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
	// else changed a field does not put the older value back
	was := e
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
	err = s.Store.UpdateEngagement(e, u)
	if errors.Is(err, store.ErrInvalidValue) {
		refuse(strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": "))
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/e/"+eng+"/settings", http.StatusSeeOther)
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

func (s *Server) engTeamAdd(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	u, ok := s.Auth.Lookup(r.FormValue("user"))
	if !ok {
		http.Error(w, "unknown user", http.StatusBadRequest)
		return
	}
	if err := s.Store.AddMembers(eng, []string{u.Username}, auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/e/"+eng+"/settings", http.StatusSeeOther)
}

// engTeamRole gives a member of the team a role in the engagement, or takes it
// away (""); the store says who may.
func (s *Server) engTeamRole(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	err := s.Store.SetMemberRole(eng, r.FormValue("user"), r.FormValue("role"), auth.UserFrom(r.Context()))
	if errors.Is(err, store.ErrInvalidValue) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/e/"+eng+"/settings", http.StatusSeeOther)
}

func (s *Server) engTeamRemove(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	if _, err := s.Store.Engagement(eng); err != nil {
		s.fail(w, err)
		return
	}
	u := auth.UserFrom(r.Context())
	if err := s.Store.RemoveMember(eng, r.FormValue("user"), u); err != nil {
		s.fail(w, err)
		return
	}
	if !s.Store.CanSee(u, eng) { // an admin who took themselves off
		http.Redirect(w, r, "/engagements", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/e/"+eng+"/settings", http.StatusSeeOther)
}
