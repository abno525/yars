package web

import (
	"errors"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

func (s *Server) routesFromTemplate(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/f/{fid}/from-template", s.fromTemplatePage)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/from-template/use", s.fromTemplateUse)
	mux.HandleFunc("POST /e/{eng}/f/{fid}/from-template/dismiss", s.fromTemplateDismiss)
}

// tplChip is the head's template slot (Slug "": empty).
type tplChip struct {
	Slug, Title string
	Ver         string // "v2", "v2 → v3", the commit's first digits for a version the server does not know, "" for none recorded
	URL         string // the template, or Compare once it has a newer version; "": the template is gone
	Warn        bool   // the template changed something the finding took (tplMark)
}

// tplChipOf is the chip of l in the head of the finding at url.
func tplChipOf(l store.TemplateLink, url string) tplChip {
	if l.Slug == "" {
		return tplChip{}
	}
	c := tplChip{Slug: l.Slug, Title: l.Title, URL: "/templates/" + l.Slug}
	if l.Title == "" {
		c.Title, c.URL = l.Slug, ""
	}
	switch {
	case l.Newer():
		c.Ver = "v" + strconv.Itoa(l.N) + " → v" + strconv.Itoa(l.NowN)
		c.URL = url + "/from-template"
	case l.N > 0:
		c.Ver = "v" + strconv.Itoa(l.N)
	case l.Commit != "":
		c.Ver = l.Commit[:8]
	}
	return c
}

// tplMark reports whether ref is marked: its template l was updated, nobody
// dismissed that, and the finding is still open.
func (s *Server) tplMark(ref store.FindingRef, l store.TemplateLink) bool {
	return l.Updated && store.OpenForTemplate(ref.F.Meta) && !s.Store.Archived(ref.EngID)
}

// fromTplView is Compare: what the finding's template changed since the
// version the finding took.
type fromTplView struct {
	Title                          string // the template's
	Back, TplURL, DiffURL, FullURL string
	From, To                       int
	Full                           bool
	Parts                          diffParts
	Added, Removed                 int
	DismissURL, Commit             string        // Dismiss, for the version shown ("" URL: its slot)
	SeenN                          int           // the version last dismissed (0: none)
	SeenBy                         string        // who dismissed it
	SeenAt                         template.HTML // and the day (timeEl)
	Error                          string
}

// tplTakes tells for each section whether Use can put next's text into ref,
// and that text. Not one that is blank there, nor one that either file does
// not show as its own (finding.Unclear), nor one that neither the finding nor
// the structure knows, nor a name or a text the store refuses (a file written
// by hand can have one).
func (s *Server) tplTakes(ref store.FindingRef, next *finding.Finding) func(section string) (body string, ok bool) {
	names, theirs, ours := s.sectionNames(ref.F), next.Unclear(), ref.F.Unclear()
	return func(section string) (string, bool) {
		body, _ := next.Section(section)
		return body, strings.TrimSpace(body) != "" && !theirs[section] && !ours[section] &&
			slices.Contains(names, section) && !strings.HasPrefix(section, "#") && finding.ValidateBody(body) == nil
	}
}

// fromTplOf compares the finding's version of its template with the newest.
func (s *Server) fromTplOf(r *http.Request, ref store.FindingRef) (fromTplView, error) {
	d, err := s.Store.TemplateDiff(ref, "")
	if err != nil {
		return fromTplView{}, err
	}
	base, err := finding.Parse(d.Base)
	if err != nil {
		return fromTplView{}, err
	}
	next, err := finding.Parse(d.Next)
	if err != nil {
		return fromTplView{}, err
	}
	back := findingURL(ref.EngID, ref.Dir)
	page := back + "/from-template"
	v := fromTplView{Title: d.Link.Title, Back: back, TplURL: "/templates/" + d.Link.Slug, DiffURL: page, FullURL: page + "?view=full",
		From: d.Link.N, To: d.To.N, Full: r.URL.Query().Get("view") == "full",
		Parts: diffParts{URL: page + "/use", Verb: "Use", Key: "commit", KeyVal: d.To.Hash, Can: s.canRestore(auth.UserFrom(r.Context()), ref), Marks: true}}
	if v.Parts.Can && s.tplMark(ref, d.Link) {
		v.DismissURL, v.Commit = page+"/dismiss", d.To.Hash
	}
	if d.Link.SeenN > 0 {
		v.SeenN, v.SeenBy, v.SeenAt = d.Link.SeenN, d.Link.SeenBy, day(d.Link.SeenAt)
	}
	v.Parts.Diffs, v.Added, v.Removed = partsOf(d.Base, d.Next, v.Full)
	takes := s.tplTakes(ref, next)
	// the layout is no difference: a file can have other line ends
	text := func(body string) string { return strings.TrimSpace(store.SectionText(body)) }
	for i := range v.Parts.Diffs {
		p := &v.Parts.Diffs[i]
		if p.Section == "" {
			continue
		}
		body, ok := takes(p.Section)
		cur, _ := ref.F.Section(p.Section)
		if !ok || text(cur) == text(body) {
			continue
		}
		old, _ := base.Section(p.Section)
		p.Base, p.Button, p.Edited = store.BodyHash(cur), true, text(cur) != text(old)
	}
	return v, nil
}

func (s *Server) renderFromTemplate(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	p, err := s.base(r, r.PathValue("eng"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if p.Finding, err = s.Store.Finding(p.Eng.ID, r.PathValue("fid")); err != nil {
		s.fail(w, err)
		return
	}
	if p.FromTpl, err = s.fromTplOf(r, p.Finding); err != nil {
		s.fail(w, err)
		return
	}
	p.FromTpl.Error = errMsg
	p.TabTitle = p.Finding.F.Meta.ID + " template"
	s.renderStatus(w, status, "from_template.html", p)
}

func (s *Server) fromTemplatePage(w http.ResponseWriter, r *http.Request) {
	s.renderFromTemplate(w, r, http.StatusOK, "")
}

// fromTemplateUse puts the template's text of a section, as the version that
// the page showed (commit) has it, into the finding: a normal section edit,
// refused when the section changed since the page showed it (base).
func (s *Server) fromTemplateUse(w http.ResponseWriter, r *http.Request) {
	u := auth.UserFrom(r.Context())
	ref, err := s.Store.Finding(r.PathValue("eng"), r.PathValue("fid"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if !s.canRestore(u, ref) {
		s.fail(w, &workflow.Denied{Reason: "only the author, a director or a lead can use a template's text while the finding may be edited"})
		return
	}
	section, commit, base := r.FormValue("section"), r.FormValue("commit"), r.FormValue("base")
	if commit == "" { // the store takes it for the newest: not what a page showed
		http.NotFound(w, r)
		return
	}
	d, err := s.Store.TemplateDiff(ref, commit)
	if err != nil {
		s.fail(w, err)
		return
	}
	next, err := finding.Parse(d.Next)
	if err != nil {
		s.fail(w, err)
		return
	}
	// a section renamed since, or no longer to be read as one; and without a
	// base the store checks nothing
	body, ok := s.tplTakes(ref, next)(section)
	if ok && base != "" {
		err = s.Store.UpdateSection(ref.EngID, ref.Dir, section, body, base, u)
	} else {
		err = store.ErrConflict
	}
	if errors.Is(err, store.ErrConflict) {
		s.renderFromTemplate(w, r, http.StatusConflict, section+" changed since; reload")
		return
	}
	if errors.Is(err, store.ErrInvalidBody) {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, findingURL(ref.EngID, ref.Dir)+"/from-template", http.StatusSeeOther)
}

// fromTemplateDismiss takes the mark of the version that the page showed off
// the finding, for the whole team.
func (s *Server) fromTemplateDismiss(w http.ResponseWriter, r *http.Request) {
	ref, err := s.Store.Finding(r.PathValue("eng"), r.PathValue("fid"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if err := s.Store.DismissTemplate(ref.EngID, ref.Dir, r.FormValue("commit"), auth.UserFrom(r.Context())); err != nil {
		s.fail(w, err)
		return
	}
	http.Redirect(w, r, findingURL(ref.EngID, ref.Dir), http.StatusSeeOther)
}
