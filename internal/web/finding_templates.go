package web

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/cvss"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// tplRow is one template in a list.
type tplRow struct {
	Slug, Title, Severity, Score string
	CVSSVersion                  string // the vector's, while it is not the team's
	Used                         int
	On                           bool // picked on the new finding page
	tplOwner
}

// tplOwner is what git says about a template: its version (number of
// saves), who made it and the last edit ("2026-11-04 · rev1").
type tplOwner struct {
	Version         int
	Owner, EditedBy string
	EditedOn        template.HTML // the last edit's day (timeEl; "" without a version)
	History         []tplVersion  // newest first (the history page)
}

// tplVersion is one saved version of a template.
type tplVersion struct {
	N               int
	Date            template.HTML
	Author, Subject string
	Hash            string // the first digits, as shown
	Commit          string // all of them
	Used            int    // the findings made from it (the history page)
}

// ownerOf describes a template's versions.
func ownerOf(vs []store.TemplateVersion, all bool) tplOwner {
	o := tplOwner{Version: len(vs), Owner: "—"}
	if len(vs) == 0 {
		return o
	}
	last := vs[0]
	o.Owner = vs[len(vs)-1].Author
	o.EditedBy, o.EditedOn = last.Author, timeEl(last.Time, shapeDay)
	if all {
		for _, v := range vs {
			o.History = append(o.History, tplVersion{N: v.N, Date: timeEl(v.Time, shapeFull), Author: v.Author, Subject: v.Subject, Hash: v.Hash[:min(8, len(v.Hash))], Commit: v.Hash})
		}
	}
	return o
}

// tplSection is one section of a template preview.
type tplSection struct {
	Name string
	HTML template.HTML
}

// tplPreview is the read-only preview of one template.
type tplPreview struct {
	Title, Vector string
	Sections      []tplSection
	OOB           bool // sent along with a search result (hx-swap-oob)
}

// tplStrip is one part of a finding that "Save as template" may leave out.
type tplStrip struct {
	Key, Label, Value string
	On                bool
}

// tplView feeds the template pages and the template picker of a new
// finding.
type tplView struct {
	CanEdit bool
	Rows    []tplRow
	Total   int // templates before the search
	Q       string
	// the picker
	Eng, Mode string
	Preview   tplPreview
	// one template (edit page; its severity and CVSS are the page's CVSS)
	Slug, Title, Error string
	TitleWas           string // the title the Template panel was drawn with
	Used               int
	Own                tplOwner
	OOB                bool // the head sent along with a saved panel (execSaved)
	Panels             []panel
	// Save as template
	Strip []tplStrip
	Back  string
}

// canEditTemplates is the one place that decides who writes templates on
// the website (create, change, delete, Save as template): every signed-in
// account.
func canEditTemplates(u config.User) bool { return u.Username != "" }

func (s *Server) routesTemplates(mux *http.ServeMux) {
	mux.HandleFunc("GET /templates", s.templatesPage)
	mux.HandleFunc("POST /templates/new", s.templateCreate)
	mux.HandleFunc("GET /templates/{slug}", s.templatePage)
	mux.HandleFunc("GET /templates/{slug}/history", s.templateHistory)
	mux.HandleFunc("POST /templates/{slug}", s.templateSaveMeta)
	mux.HandleFunc("POST /templates/{slug}/delete", s.templateDelete)
	mux.HandleFunc("GET /templates/{slug}/s/{section}", s.templateSection)
	mux.HandleFunc("GET /templates/{slug}/s/{section}/edit", s.templateSectionEdit)
	mux.HandleFunc("POST /templates/{slug}/s/{section}", s.templateSectionSave)
	mux.HandleFunc("POST /preview", s.previewPlain)
	mux.HandleFunc("GET /e/{eng}/f/{fid}/template", s.saveAsTemplateForm)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/template", s.saveAsTemplate)
	mux.HandleFunc("GET /e/{eng}/findings/new/templates", s.newFindingList)
	mux.HandleFunc("GET /e/{eng}/findings/new/preview", s.newFindingPreview)
}

// denyTemplates answers 403 unless u may write templates.
func (s *Server) denyTemplates(w http.ResponseWriter, u config.User) bool {
	if canEditTemplates(u) {
		return false
	}
	s.fail(w, &workflow.Denied{Reason: "you may not change templates"})
	return true
}

// tplRows lists the templates whose title contains q (any case), with
// their use counts; total counts them all.
func (s *Server) tplRows(q string) (rows []tplRow, total int, err error) {
	ts, err := s.Store.Templates()
	if err != nil {
		return nil, 0, err
	}
	use, err := s.Index.TemplateUse()
	if err != nil {
		return nil, 0, err
	}
	hist, err := s.Store.TemplateHistories()
	if err != nil {
		return nil, 0, err
	}
	q = strings.ToLower(strings.TrimSpace(q))
	team := s.conf().CVSS.Version
	for _, t := range ts {
		if q != "" && !strings.Contains(strings.ToLower(t.F.Meta.Title), q) && !strings.Contains(t.Slug, q) {
			continue
		}
		m := t.F.Meta
		sc, other := "", ""
		if v, err := cvss.Parse(m.CVSS); err == nil {
			n, _ := cvss.Score(v)
			sc = cvss.FormatScore(n)
			if v.Version() != team {
				other = v.Version()
			}
		}
		rows = append(rows, tplRow{Slug: t.Slug, Title: m.Title, Severity: cvss.Derive(m.CVSS, m.Severity), Score: sc, CVSSVersion: other, Used: use[t.Slug],
			tplOwner: ownerOf(hist[t.Slug], false)})
	}
	return rows, len(ts), nil
}

func (s *Server) templatesPage(w http.ResponseWriter, r *http.Request) {
	p, err := s.base(r, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	v := tplView{CanEdit: canEditTemplates(p.User), Q: r.URL.Query().Get("q")}
	if v.Rows, v.Total, err = s.tplRows(v.Q); err != nil {
		s.fail(w, err)
		return
	}
	p.Tpl, p.Nav = v, "templates"
	s.render(w, "templates.html", p)
}

func (s *Server) templateCreate(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	if s.denyTemplates(w, u) {
		return
	}
	title := r.FormValue("title")
	slug, err := s.Store.CreateTemplate(title, s.Store.NewTemplate(title), u)
	if errors.Is(err, store.ErrInvalidValue) {
		http.Error(w, store.Refusal(err), http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/templates/"+slug, http.StatusSeeOther)
}

// tplPanel is one section of a template as a page panel (no Comment).
func (s *Server) tplPanel(t store.Template, name string, edit bool) panel {
	body, _ := t.F.Section(name)
	p := s.sectionPanel("/templates/"+t.Slug, name, body)
	p.NoChat, p.PreviewURL = true, "/preview"
	if !edit {
		p.EditURL = ""
	}
	return p
}

// templateHead is what the head of slug's page says: its versions, who made and
// last edited it, and how often it is used.
func (s *Server) templateHead(slug string) (tplView, error) {
	v := tplView{Slug: slug}
	use, err := s.Index.TemplateUse()
	if err != nil {
		return v, err
	}
	v.Used = use[slug]
	hist, err := s.Store.TemplateHistories()
	if err != nil {
		return v, err
	}
	v.Own = ownerOf(hist[slug], true)
	return v, nil
}

func (s *Server) templateView(t store.Template, u config.User) (tplView, error) {
	v, err := s.templateHead(t.Slug)
	v.CanEdit, v.Title, v.TitleWas = canEditTemplates(u), t.F.Meta.Title, t.F.Meta.Title
	if err != nil {
		return v, err
	}
	for _, n := range s.sectionNames(t.F) {
		v.Panels = append(v.Panels, s.tplPanel(t, n, v.CanEdit))
	}
	return v, nil
}

// execSaved answers the read panel tmpl after a save of x. A template's save
// is a new version, so the two parts of its page's head that name it go along,
// out of band.
func (s *Server) execSaved(w http.ResponseWriter, x subject, tmpl string, data any) {
	all := []drawn{{tmpl, data}}
	if x.Tpl != "" {
		head, err := s.templateHead(x.Tpl)
		if err != nil {
			s.fail(w, err)
			return
		}
		head.OOB = true
		all = append(all, drawn{"tpl_ver", head}, drawn{"tpl_used", head})
	}
	s.execAll(w, http.StatusOK, "finding.html", all...)
}

// renderTemplate draws a template's page: the Template panel, then the
// Details, CVSS and Classification panels of a finding, then its sections. fill (may be
// nil) changes the page before it is drawn.
func (s *Server) renderTemplate(w http.ResponseWriter, r *http.Request, status int, slug string, fill func(*page)) {
	p, err := s.base(r, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Nav = "templates"
	t, err := s.Store.Template(slug)
	if err != nil {
		s.fail(w, err)
		return
	}
	if p.Tpl, err = s.templateView(t, p.User); err != nil {
		s.fail(w, err)
		return
	}
	x := ofTemplate(t)
	p.Details, p.CVSS, p.Refs = s.detailsFor(x, nil), s.cvssPanel(x), s.refsFor(x)
	p.Details.Locked, p.CVSS.Locked, p.Refs.Locked = !p.Tpl.CanEdit, !p.Tpl.CanEdit, !p.Tpl.CanEdit
	if fill != nil {
		fill(p)
	}
	s.renderStatus(w, status, "template.html", p)
}

func (s *Server) templatePage(w http.ResponseWriter, r *http.Request) {
	s.renderTemplate(w, r, http.StatusOK, r.PathValue("slug"), nil)
}

// templateHistory lists a template's versions from git, newest first.
func (s *Server) templateHistory(w http.ResponseWriter, r *http.Request) {
	p, err := s.base(r, "")
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Nav = "templates"
	t, err := s.Store.Template(r.PathValue("slug"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if p.Tpl, err = s.templateView(t, p.User); err != nil {
		s.fail(w, err)
		return
	}
	use, err := s.Index.TemplateUseByVersion()
	if err != nil {
		s.fail(w, err)
		return
	}
	for i, v := range p.Tpl.Own.History {
		p.Tpl.Own.History[i].Used = use[t.Slug][v.Commit]
	}
	s.render(w, "template_history.html", p)
}

// templateSaveMeta saves the Template panel: the title and the severity.
// A valid vector sets the severity to its rating, as on a finding; the
// vector is the CVSS panel's (a posted cvss field changes nothing).
func (s *Server) templateSaveMeta(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	if s.denyTemplates(w, u) {
		return
	}
	slug := r.PathValue("slug")
	// only what was changed on the form is saved (nil: it stays): a page opened
	// before somebody else changed the title or the severity does not put the
	// older one back. A form without a severity shows none to pick.
	changed := func(name string) *string {
		v := r.FormValue(name)
		if !r.Form.Has(name) || r.Form.Has(name+"_was") && v == r.FormValue(name+"_was") {
			return nil
		}
		return &v
	}
	title, sev := changed("title"), changed("severity")
	refuse := func(why string) {
		s.renderTemplate(w, r, http.StatusBadRequest, slug, func(p *page) {
			keep := func(name string, now, was *string) {
				if *now = r.FormValue(name); r.Form.Has(name + "_was") {
					*was = r.FormValue(name + "_was")
				}
			}
			p.Tpl.Error = why
			keep("title", &p.Tpl.Title, &p.Tpl.TitleWas)
			if r.Form.Has("severity") && !p.CVSS.HasStored {
				keep("severity", &p.CVSS.Severity, &p.CVSS.SevWas)
			}
		})
	}
	if sev != nil && *sev != "" && !slices.Contains(s.conf().Severities, *sev) {
		refuse("Severity: unknown " + *sev)
		return
	}
	err := s.Store.UpdateTemplateHead(slug, title, sev, u)
	if errors.Is(err, store.ErrInvalidValue) {
		refuse(store.Refusal(err))
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/templates/"+slug, http.StatusSeeOther)
}

func (s *Server) templateDelete(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	if s.denyTemplates(w, u) {
		return
	}
	if err := s.Store.DeleteTemplate(r.PathValue("slug"), u); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/templates", http.StatusSeeOther)
}

// tplSectionRef loads the template and checks the section is one it shows.
func (s *Server) tplSectionRef(w http.ResponseWriter, r *http.Request) (store.Template, string, bool) {
	t, err := s.Store.Template(r.PathValue("slug"))
	if err != nil {
		s.fail(w, err)
		return t, "", false
	}
	name := r.PathValue("section")
	if !slices.Contains(s.sectionNames(t.F), name) {
		http.NotFound(w, r)
		return t, "", false
	}
	return t, name, true
}

func (s *Server) templateSection(w http.ResponseWriter, r *http.Request) {
	if t, name, ok := s.tplSectionRef(w, r); ok {
		s.exec(w, "template.html", "panel", s.tplPanel(t, name, canEditTemplates(auth.UserFrom(r.Context()))))
	}
}

func (s *Server) templateSectionEdit(w http.ResponseWriter, r *http.Request) {
	if s.denyTemplates(w, auth.UserFrom(r.Context())) {
		return
	}
	if t, name, ok := s.tplSectionRef(w, r); ok {
		s.exec(w, "template.html", "editor", s.tplPanel(t, name, true))
	}
}

func (s *Server) templateSectionSave(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	if s.denyTemplates(w, u) {
		return
	}
	t, name, ok := s.tplSectionRef(w, r)
	if !ok {
		return
	}
	body := r.FormValue("body")
	err := s.Store.UpdateTemplateSection(t.Slug, name, body, r.FormValue("base"), u)
	if sectionKept(err) {
		p := s.tplPanel(t, name, true)
		status := p.refuse(body, err, "The template changed since you read it")
		s.execStatus(w, status, "template.html", "editor", p)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	if t, err = s.Store.Template(t.Slug); err != nil {
		s.fail(w, err)
		return
	}
	s.execSaved(w, ofTemplate(t), "panel", s.tplPanel(t, name, true))
}

// previewPlain renders Markdown for editors outside an engagement.
func (s *Server) previewPlain(w http.ResponseWriter, r *http.Request) {
	h, _ := s.previewMD(r.FormValue("body"))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(h))
}

// stripOf lists what Save as template can leave out of ref, picked as on.
func stripOf(ref store.FindingRef, on map[string]bool) []tplStrip {
	m := ref.F.Meta
	var out []tplStrip
	if len(m.Details) > 0 {
		val := fmt.Sprintf("%d rows", len(m.Details))
		for _, k := range []string{"Location"} {
			if x := m.Details[k]; x != "" {
				val = x
			}
		}
		out = append(out, tplStrip{Key: "details", Label: "Details", Value: val, On: on["details"]})
	}
	if m.CVSS != "" {
		out = append(out, tplStrip{Key: "cvss", Label: "CVSS vector", Value: m.CVSS, On: on["cvss"]})
	}
	if ids := m.References.Items(); len(ids) > 0 {
		out = append(out, tplStrip{Key: "refs", Label: "Classification", Value: strings.Join(ids, ", "), On: on["refs"]})
	}
	if names := store.LinkedAttachments(ref.F); len(names) > 0 {
		out = append(out, tplStrip{Key: "attachments", Label: "Attachments", Value: strings.Join(names, ", "), On: on["attachments"]})
	}
	return out
}

func (s *Server) saveAsTemplatePage(w http.ResponseWriter, r *http.Request, status int, ref store.FindingRef, title string, on map[string]bool, errMsg string) {
	p, err := s.base(r, ref.EngID)
	if err != nil {
		s.fail(w, err)
		return
	}
	p.Finding = ref
	p.Tpl = tplView{CanEdit: true, Title: title, Strip: stripOf(ref, on), Error: errMsg, Back: findingURL(ref.EngID, ref.Dir)}
	s.renderStatus(w, status, "template_save.html", p)
}

func (s *Server) saveAsTemplateForm(w http.ResponseWriter, r *http.Request) {
	if s.denyTemplates(w, auth.UserFrom(r.Context())) {
		return
	}
	ref, ok := s.findingRef(w, r)
	if !ok {
		return
	}
	s.saveAsTemplatePage(w, r, http.StatusOK, ref, ref.F.Meta.Title, map[string]bool{"details": true, "attachments": true}, "")
}

// saveAsTemplate makes a new template from a finding: its sections,
// severity and (unless left out) details, CVSS and references; never its id,
// author or template link.
func (s *Server) saveAsTemplate(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	if s.denyTemplates(w, u) {
		return
	}
	ref, ok := s.findingRef(w, r)
	if !ok {
		return
	}
	r.ParseForm()
	title := store.CleanTitle(r.FormValue("title"))
	on := map[string]bool{}
	for _, k := range r.PostForm["strip"] {
		on[k] = true
	}
	all, err := s.Store.Templates()
	if err != nil {
		s.fail(w, err)
		return
	}
	for _, t := range all {
		if strings.EqualFold(strings.TrimSpace(t.F.Meta.Title), title) {
			s.saveAsTemplatePage(w, r, http.StatusBadRequest, ref, title, on, "Template "+t.Slug+" exists")
			return
		}
	}
	f, err := templateOf(ref, on)
	if err != nil {
		s.fail(w, err)
		return
	}
	slug, err := s.Store.CreateTemplate(title, f, u)
	if errors.Is(err, store.ErrInvalidValue) {
		s.saveAsTemplatePage(w, r, http.StatusBadRequest, ref, title, on, store.Refusal(err))
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, "/templates/"+slug, http.StatusSeeOther)
}

// templateOf is the finding ref as a new template, without what strip names
// (stripOf).
func templateOf(ref store.FindingRef, strip map[string]bool) (*finding.Finding, error) {
	f, err := finding.Parse(ref.F.Bytes())
	if err != nil {
		return nil, err
	}
	drop := []string{"id", "author", "co_authors", "found_by", store.TemplateKey, store.TemplateCommitKey, store.TemplateFieldsKey, "assets", "severity_reason", "retest_result"}
	if strip["details"] {
		drop = append(drop, "details")
	}
	if strip["refs"] {
		drop = append(drop, "references")
	}
	if strip["attachments"] {
		store.UnlinkAttachments(f)
	}
	// a template takes no override: its vector sets its severity, and
	// without one it keeps the severity the finding shows
	sev := cvss.Derive(f.Meta.CVSS, f.Meta.Severity)
	if strip["cvss"] {
		drop = append(drop, "cvss", "cvss_reasons")
		sev = store.SeverityOf(f.Meta)
	}
	if sev != f.Meta.Severity {
		if err := f.SetMeta("severity", sev); err != nil {
			return nil, err
		}
	}
	for _, k := range drop {
		if err := f.SetMeta(k, nil); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// pickerView is the template picker of the new finding page: the rows
// matching q, with pick chosen and previewed while it is among them, else
// the first row (none when nothing matches). Without a mode the page starts
// Blank, or from Template when a template is named (pick).
func (s *Server) pickerView(eng, q, pick, mode string) (tplView, error) {
	v := tplView{Eng: eng, Q: q, Mode: mode}
	var err error
	if v.Rows, v.Total, err = s.tplRows(q); err != nil {
		return v, err
	}
	if v.Mode != "blank" && v.Mode != "template" {
		v.Mode = "blank"
		if pick != "" && v.Total > 0 {
			v.Mode = "template"
		}
	}
	if !slices.ContainsFunc(v.Rows, func(r tplRow) bool { return r.Slug == pick }) {
		pick = ""
		if len(v.Rows) > 0 {
			pick = v.Rows[0].Slug
		}
	}
	for i := range v.Rows {
		v.Rows[i].On = v.Rows[i].Slug == pick
	}
	v.Preview = s.previewOf(pick)
	return v, nil
}

// previewOf renders a template's sections for the picker (empty when
// there is no such template).
func (s *Server) previewOf(slug string) tplPreview {
	t, err := s.Store.Template(slug)
	if err != nil {
		return tplPreview{}
	}
	pv := tplPreview{Title: t.F.Meta.Title, Vector: t.F.Meta.CVSS}
	for _, n := range s.sectionNames(t.F) {
		body, _ := t.F.Section(n)
		sec := tplSection{Name: n}
		if strings.TrimSpace(body) != "" {
			sec.HTML = s.renderMD(body)
		}
		pv.Sections = append(pv.Sections, sec)
	}
	return pv
}

func (s *Server) newFindingList(w http.ResponseWriter, r *http.Request) {
	eng := r.PathValue("eng")
	if _, err := s.Store.Engagement(eng); err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	t := q.Get("t")
	if t == "" {
		t = q.Get("template") // the picked radio, sent along with the search
	}
	v, err := s.pickerView(eng, q.Get("q"), t, "template")
	if err != nil {
		s.fail(w, err)
		return
	}
	v.Preview.OOB = true // the preview follows the pick
	s.exec(w, "new_finding.html", "tpl_search", v)
}

func (s *Server) newFindingPreview(w http.ResponseWriter, r *http.Request) {
	if _, err := s.Store.Engagement(r.PathValue("eng")); err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	t := q.Get("t")
	if t == "" {
		t = q.Get("template")
	}
	s.exec(w, "new_finding.html", "tpl_preview", s.previewOf(t))
}
