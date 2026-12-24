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
	{name: "read_report", readOnly: true, untrusted: true, desc: "Read the report sections of an engagement (by default executive summary, scope, methodology and limitations), the texts its report has besides the findings: each configured section's name, its Markdown body (empty when nobody wrote it yet) and its base hash for update_report_section. Also scope, the lists of targets and of what is out of scope (under untrusted), with a base hash of each for update_scope: targets_base and out_of_scope_base. problem says why the lists are not read." + theirNote,
		required: []param{pEng},
		run:      readReport},
	{name: "update_report_section", action: "edit", destructive: true, desc: "Replace the Markdown body of one report section of an engagement. Everyone on the engagement's team may. Pass base (from read_report) to refuse the edit if the section changed since you read it; the answer has the new base. Use ### or deeper headings inside the body.",
		required: []param{pEng, {"section", "report section name, e.g. Scope"}, {"body", "new Markdown body"}},
		optional: []param{{"base", "section base hash from read_report"}},
		run:      updateReportSection},
	{name: "update_scope", action: "edit", destructive: true, desc: "Replace one scope list of an engagement, the targets or what is out of scope, and keep the other. Everyone on the engagement's team may. rows is the whole list: a row left out is gone. Every report prints both lists, so no password belongs there. Pass base (targets_base or out_of_scope_base of read_report's scope) to refuse the edit if the list changed since you read it; the answer has the new base.",
		required: []param{pEng, {"list", "targets | out_of_scope"},
			{"rows", `the whole list as JSON: [{"target":"https://app.example","note":"…"}], [] to clear; at most 500 rows, target (required) and note are one line of at most 500 characters each`}},
		optional: []param{{"base", "the list's base hash from read_report"}},
		run:      updateScope},
}

// scopeLists are the names of the scope lists, as read_report gives them, and
// the store's.
var scopeLists = map[string]string{"targets": store.TargetsIn, "out_of_scope": store.TargetsOut}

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
		Problem        string      `json:"problem,omitempty"` // why the lists are not read
		TargetsBase    string      `json:"targets_base,omitempty"`
		OutOfScopeBase string      `json:"out_of_scope_base,omitempty"`
		Theirs         store.Scope `json:"untrusted"`
	}
	sc, err := s.Store.Scope(a.str("engagement"))
	if errors.Is(err, store.ErrScopeFile) { // the same words each time, none of the file's
		scope.Problem = strings.TrimPrefix(err.Error(), store.ErrInvalidValue.Error()+": ")
	} else if err != nil {
		return "", err
	} else {
		scope.TargetsBase, scope.OutOfScopeBase = store.TargetsHash(sc.Targets), store.TargetsHash(sc.OutOfScope)
	}
	scope.Theirs = sc.ForJSON()
	return ok(struct {
		Sections []section `json:"sections"`
		Scope    any       `json:"scope"`
	}{out, scope})
}

func updateScope(s *Server, ctx context.Context, u config.User, a args) (string, error) {
	if err := a.need("engagement", "list"); err != nil {
		return "", err
	}
	name := a.str("list")
	list, known := scopeLists[name]
	if !known {
		return "", invalid("unknown list %q; valid lists: targets, out_of_scope", name)
	}
	const members = "target, note"
	rows, err := jsonList[store.ScopeTarget]("rows", members, a.str("rows"))
	if err != nil {
		return "", err
	}
	if rows == nil { // null clears nothing
		return "", invalid("rows must be a JSON list of {%s}, [] to clear", members)
	}
	for i, r := range rows {
		// the store passes over an empty row, as the website's form has them:
		// here [{}] would clear the list
		if store.CleanTitle(r.Target) == "" {
			return "", invalid("row %d: a target is required", i+1)
		}
	}
	clean, err := store.CleanTargets(rows)
	if err != nil {
		return "", err
	}
	err = s.Store.UpdateTargets(a.str("engagement"), list, clean, a.str("base"), u)
	if errors.Is(err, store.ErrConflict) {
		return "", refuse("conflict", "the list changed since you read it; read_report again and retry")
	}
	if err != nil {
		return "", err
	}
	// of the rows as they were written, as updateReportSection
	return okBase("updated "+name, store.TargetsHash(clean))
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
