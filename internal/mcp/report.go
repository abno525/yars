package mcp

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/store"
)

// reportTools read and write the engagement's report sections, as its Report
// tab does.
var reportTools = []tool{
	{name: "read_report", readOnly: true, untrusted: true, desc: "Read the report sections of an engagement (by default executive summary, scope, methodology and limitations), the texts its report has besides the findings: each configured section's name, its Markdown body (empty when nobody wrote it yet) and its base hash for update_report_section. Also scope, the lists of targets and of what is out of scope, which no tool changes." + theirNote,
		required: []param{pEng},
		run:      readReport},
	{name: "update_report_section", action: "edit", destructive: true, desc: "Replace the Markdown body of one report section of an engagement. Everyone on the engagement's team may. Pass base (from read_report) to refuse the edit if the section changed since you read it; the answer has the new base. Use ### or deeper headings inside the body.",
		required: []param{pEng, {"section", "report section name, e.g. Scope"}, {"body", "new Markdown body"}},
		optional: []param{{"base", "section base hash from read_report"}},
		run:      updateReportSection},
}

func readReport(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if err := a.need("engagement"); err != nil {
		return "", err
	}
	type section struct {
		Name   string `json:"name"` // the configuration's
		Base   string `json:"base"`
		Theirs struct {
			Body string `json:"body"`
		} `json:"untrusted"`
	}
	out := []section{}
	for _, name := range s.conf().ReportSections {
		body, err := s.Store.ReportSection(a.str("engagement"), name)
		if err != nil {
			return "", err
		}
		x := section{Name: name, Base: store.BodyHash(body)}
		x.Theirs.Body = body
		out = append(out, x)
	}
	var scope struct {
		Problem string      `json:"problem,omitempty"` // why the lists are not read
		Theirs  store.Scope `json:"untrusted"`
	}
	sc, err := s.Store.Scope(a.str("engagement"))
	if errors.Is(err, store.ErrScopeFile) { // the same words each time, none of the file's
		scope.Problem = strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": ")
	} else if err != nil {
		return "", err
	}
	scope.Theirs = sc.ForJSON()
	return ok(struct {
		Sections []section `json:"sections"`
		Scope    any       `json:"scope"`
	}{out, scope})
}

func updateReportSection(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if err := a.need("engagement", "section"); err != nil {
		return "", err
	}
	name, body := a.str("section"), a.str("body")
	if valid := s.conf().ReportSections; !slices.Contains(valid, name) {
		return "", invalid("unknown report section %q; valid sections: %s", name, strings.Join(valid, ", "))
	}
	err := s.Store.UpdateReportSection(a.str("engagement"), name, body, a.str("base"), u.GitAuthor())
	if errors.Is(err, store.ErrConflict) {
		return "", refuse("conflict", "the section changed since you read it; read_report again and retry")
	}
	if err != nil {
		return "", err
	}
	// of the text as it was written, not read again: another save may be
	// there by now, and its base would let the caller write over it
	return okBase("updated "+name, store.BodyHash(store.ReportText(body)))
}
