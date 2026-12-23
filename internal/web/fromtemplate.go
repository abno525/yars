package web

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/abno525/yars/internal/auth"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
)

func (s *Server) routesFromTemplate(mux *http.ServeMux) {
	mux.HandleFunc("GET /e/{eng}/f/{fid}/from-template", s.fromTemplatePage)
}

// tplChip is the head's template slot (Slug "": empty).
type tplChip struct {
	Slug, Title string
	Ver         string // "v2", "v2 → v3", the commit's first digits for a version the server does not know, "" for none recorded
	URL         string // the template, or Compare once it has a newer version; "": the template is gone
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

// fromTplView is Compare: what the finding's template changed since the
// version the finding took.
type fromTplView struct {
	Title                          string // the template's
	Back, TplURL, DiffURL, FullURL string
	From, To                       int
	Full                           bool
	Parts                          diffParts
	Added, Removed                 int
	Error                          string
}

// tplTakes tells for each section whether Use can put next's text into ref,
// and that text. Not one that is blank there, nor one that either file does
// not show as its own (finding.Unclear), nor one that neither the finding nor
// the structure knows, nor a text the store refuses (a push may have written
// it).
func (s *Server) tplTakes(ref store.FindingRef, next *finding.Finding) func(section string) (body string, ok bool) {
	names, theirs, ours := s.sectionNames(ref), next.Unclear(), ref.F.Unclear()
	return func(section string) (string, bool) {
		body, _ := next.Section(section)
		return body, strings.TrimSpace(body) != "" && !theirs[section] && !ours[section] &&
			slices.Contains(names, section) && finding.ValidateBody(body) == nil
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
	v.Parts.Diffs, v.Added, v.Removed = partsOf(d.Base, d.Next, v.Full)
	takes := s.tplTakes(ref, next)
	// the layout is no difference: a push may write other line ends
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
