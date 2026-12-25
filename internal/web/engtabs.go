package web

import (
	"net/http"
	"strconv"

	"github.com/abno525/yars/internal/store"
)

// engTabs is the tab bar under an engagement's title; On is the open tab.
type engTabs struct {
	Items []link
	On    string
}

func (s *Server) routesEngTabs(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/overview", s.engOverview)
	s.routesTeamLists(mux)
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

// tabsFor fills the tab bar with tab ("findings", "board", "overview",
// "report", "coverage", "settings") on. Team board counts the notes with
// something new to the user; it needs the database (not on a local clone).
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
		p.ETab.Items = append(p.ETab.Items, link{Key: "board", Label: "Team board", URL: base + "/board", Active: tab == "board", Count: n, Keys: "T B"})
	}
	// the keys open the tabs (keys.js yarsFire); e is Export's, in the head, and
	// c copies the clone command: Coverage has v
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
