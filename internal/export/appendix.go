package export

import (
	"fmt"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
)

// NewReportText is the report section name of cfg with its Markdown body.
func NewReportText(cfg config.Config, name, body string) ReportText {
	return ReportText{Name: name, Body: body, Appendix: cfg.Appendix(name)}
}

// appendix is a part of the report after the findings.
type appendix struct {
	Word, Letter, Title, HTML string // Word is "Appendix" in the report's language, HTML without the heading
}

func (a appendix) anchor() string { return "rp-appendix-" + strings.ToLower(a.Letter) }

func (a appendix) heading() string { return a.Word + " " + a.Letter + " · " + a.Title }

// write is the appendix in the report's structure. The filters of the PDF and
// of Word give its heading no number.
func (a appendix) write(b *strings.Builder) {
	fmt.Fprintf(b, `<h1 id="%s" class="unnumbered">%s</h1>`+"\n%s\n", a.anchor(), esc(a.heading()), a.HTML)
}

// rawOmitted is what md writes in the place of raw HTML, a comment too. Nobody
// sees it in a report.
const rawOmitted = "<!-- raw HTML omitted -->"

// appendices are the parts after the findings, with their letters: the report
// sections that are appendices, in the order of the configuration. One that is
// empty, or holds a comment alone, is left out and takes no letter.
func (in Input) appendices(confluenceMacros bool) []appendix {
	var out []appendix
	add := func(title, html string) {
		if strings.TrimSpace(strings.ReplaceAll(html, rawOmitted, "")) != "" {
			out = append(out, appendix{in.t(wAppendix), appendixLetter(len(out) + 1), title, html})
		}
	}
	for _, rt := range in.Report {
		if rt.Appendix {
			add(rt.Name, reportHTML(rt.Body, in, confluenceMacros))
		}
	}
	// a part that YARS makes itself comes here, after the team's
	return out
}

// appendixLetter names the nth appendix, from 1: A to Z, then AA, AB.
func appendixLetter(n int) string {
	s := ""
	for ; n > 0; n = (n - 1) / 26 {
		s = string(rune('A'+(n-1)%26)) + s
	}
	return s
}

// AppendixTitle is an appendix in a list of contents.
type AppendixTitle struct{ Letter, Title, Anchor string }

// AppendixTitles are the report's appendices for a list of contents. It reads
// no picture.
func (in Input) AppendixTitles() []AppendixTitle {
	in.ReportAttachment = nil
	var out []AppendixTitle
	for _, a := range in.appendices(false) {
		out = append(out, AppendixTitle{a.Letter, a.Title, a.anchor()})
	}
	return out
}

// summaryAt is the index in Report of the summary, the first section that is no
// appendix, whatever it is called; -1 when there is none.
func (in Input) summaryAt() int {
	return slices.IndexFunc(in.Report, func(rt ReportText) bool { return !rt.Appendix })
}
