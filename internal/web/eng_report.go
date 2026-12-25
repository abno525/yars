package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/index"
	"github.com/abno525/yars/internal/store"
)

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
	err := s.Store.UpdateReportSection(eng, name, body, r.FormValue("base"), auth.UserFrom(r.Context()))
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
