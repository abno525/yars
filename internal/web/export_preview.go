package web

import (
	"fmt"
	"html/template"
	"net/http"

	"github.com/abno525/yars/internal/export"
)

// exportPreview shows the report of the chosen findings as it will be
// sent or downloaded.
func (s *Server) exportPreview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, err := s.exportPage(r, q)
	if err != nil {
		s.fail(w, err)
		return
	}
	refs, wd, msg := s.pickedReport(p.Eng.ID, ticksOf(q), false)
	if msg != "" {
		p.Error = msg
		s.renderStatus(w, http.StatusBadRequest, "export.html", p)
		return
	}
	in := s.exportInput(p.Eng, refs, wd)
	if in.BrandErr != nil { // as the PDF: never in another brand
		p.Error = in.BrandErr.Error()
		s.renderStatus(w, http.StatusConflict, "export.html", p)
		return
	}
	if err := in.Unread(); err != nil { // what a download is refused for
		p.Error = err.Error()
	}
	p.ExportV.Report = template.HTML(export.Preview(in)) // every value escaped, raw HTML in Markdown too
	p.ExportV.Picked = ticks{dirsOf(refs), dirsOf(wd)}
	// contents in the report's own order
	for i, f := range in.Ordered() {
		p.ExportV.Toc = append(p.ExportV.Toc, tocLink{No: i + 1, Anchor: "rp-" + f.Meta.ID, ID: f.Meta.ID, Title: f.Meta.Title})
	}
	p.ExportV.Chapters, p.ExportV.Appendices = in.Chapters(), in.AppendixTitles()
	s.render(w, "export_preview.html", p)
}

// brandCSS is the stylesheet of the preview's colours: the palette of the
// engagement's brand as the --rp-* variables style.css reads (a page has no
// inline style). A brand's name is in the report's bold, as in the PDF: the
// logo font is YARS's own. It is empty without a brand, and for one that does
// not open, whose preview is refused.
func (s *Server) brandCSS(w http.ResponseWriter, r *http.Request) {
	eng, err := s.Store.Engagement(r.PathValue("eng"))
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store") // a saved brand shows at once
	b, err := export.OpenBrand(s.brandsDir(), eng.Brand)
	if err != nil || b.ID == "" {
		return
	}
	p := b.Palette() // six hex digits each, whatever the file holds
	fmt.Fprintf(w, ".sheet { --rp-cover: #%s; --rp-accent: #%s; --rp-text: #%s; --rp-faint: #%s; --rp-rule: #%s; --rp-mark: #%s; --rp-ink: #%s; }\n"+
		".sheet .rp-brand { font-family: var(--sans); font-weight: 700; }\n",
		p.Cover, p.Accent, p.Text, p.Faint, p.Rule, p.Mark, p.Ink)
}
