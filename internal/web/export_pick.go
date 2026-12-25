package web

import (
	"errors"
	"net/url"
	"slices"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
	"github.com/abno525/yars/internal/finding"
	"github.com/abno525/yars/internal/store"
	"github.com/abno525/yars/internal/workflow"
)

// ticks are what is ticked on the Export page: the folders of the findings, and
// of the withdrawn findings the report lists.
type ticks struct{ Findings, Withdrawn []string }

func ticksOf(form url.Values) ticks { return ticks{form["finding"], form["withdrawn"]} }

// form is t as a form or an address has it.
func (t ticks) form() url.Values {
	return url.Values{"finding": t.Findings, "withdrawn": t.Withdrawn}
}

// any reports whether anything is ticked.
func (t ticks) any() bool { return len(t.Findings)+len(t.Withdrawn) > 0 }

const noTicks = "select at least one finding"

// picked loads the chosen findings; each must be complete or reported
// (and in the destination's statuses, when given).
func (s *Server) picked(eng string, dirs []string, statuses []string) ([]store.FindingRef, string) {
	if len(dirs) == 0 {
		return nil, noTicks
	}
	var refs []store.FindingRef
	for _, d := range dirs {
		ref, err := s.Store.Finding(eng, d)
		if err != nil {
			return nil, "unknown finding " + d
		}
		st := ref.F.Meta.Status
		if !slices.Contains(exportable, st) || (statuses != nil && !slices.Contains(statuses, st)) {
			return nil, ref.F.Meta.ID + " is " + st
		}
		if !slices.ContainsFunc(refs, func(r store.FindingRef) bool { return r.Dir == ref.Dir }) { // named twice: once
			refs = append(refs, ref)
		}
	}
	return refs, ""
}

// pickedWithdrawn loads the ticked withdrawn findings, once each and by ID;
// each must be withdrawn. None ticked is none.
func (s *Server) pickedWithdrawn(eng string, dirs []string) ([]store.FindingRef, string) {
	var refs []store.FindingRef
	for _, d := range dirs {
		ref, err := s.Store.Finding(eng, d)
		if err != nil {
			return nil, "unknown finding " + d
		}
		if st := ref.F.Meta.Status; st != workflow.Withdrawn {
			return nil, ref.F.Meta.ID + " is " + st
		}
		if !slices.ContainsFunc(refs, func(r store.FindingRef) bool { return r.Dir == ref.Dir }) {
			refs = append(refs, ref)
		}
	}
	slices.SortFunc(refs, func(a, b store.FindingRef) int { return store.CompareIDs(a.Dir, b.Dir) })
	return refs, ""
}

// pickedTicks loads all that is ticked: picked and pickedWithdrawn.
func (s *Server) pickedTicks(eng string, t ticks, statuses []string) (refs, wd []store.FindingRef, msg string) {
	if refs, msg = s.picked(eng, t.Findings, statuses); msg == "" {
		wd, msg = s.pickedWithdrawn(eng, t.Withdrawn)
	}
	return refs, wd, msg
}

// pickedReport loads all that is ticked for a document that is not sent: the
// preview, a download, an issued version. It may have no finding when the
// engagement has none to tick; where there is a finished one, or one that
// cannot be read, a report without a tick is a mistake.
func (s *Server) pickedReport(eng string, t ticks) (refs, wd []store.FindingRef, msg string) {
	if len(t.Findings) > 0 {
		return s.pickedTicks(eng, t, nil)
	}
	dirs, err := s.Store.FindingDirs(eng)
	if err != nil {
		s.log().Error("export: the findings are not listed", "eng", eng, "err", err)
		return nil, nil, "the findings cannot be read"
	}
	for _, d := range dirs {
		ref, err := s.Store.Finding(eng, d)
		if err != nil {
			return nil, nil, store.LogID(d) + " cannot be read"
		}
		if slices.Contains(exportable, ref.F.Meta.Status) {
			return nil, nil, noTicks
		}
	}
	wd, msg = s.pickedWithdrawn(eng, t.Withdrawn)
	return nil, wd, msg
}

// appendixRows is all that a report says of the withdrawn findings wd: never why.
func appendixRows(wd []store.FindingRef) []export.AppendixRow {
	var rows []export.AppendixRow
	for _, ref := range wd {
		row := export.AppendixRow{Title: ref.F.Meta.Title}
		if w := ref.F.Meta.Withdrawn; w != nil {
			row.Type, row.DuplicateOf = w.Type, w.DuplicateOf
		}
		rows = append(rows, row)
	}
	return rows
}

// noAppendix refuses the withdrawn findings wd for a destination that has no
// place for them ("" when it has, or there are none): a service, which gets
// each finding alone, a script and a data file.
func noAppendix(ex export.Exporter, wd []store.FindingRef) string {
	if len(wd) > 0 && (ex.Service() || ex.Type == "script" || ex.Type == "data") {
		return ex.Name + " takes no withdrawn findings"
	}
	return ""
}

// maySend refuses a send to a destination when one of refs is not u's to
// send: only a finding's author, a director or a lead of the engagement eng
// sends it (and so marks it reported). One such finding refuses the whole
// send, before any key is read and anything leaves. Downloads and the preview
// are the team's.
func (s *Server) maySend(u config.User, eng string, refs []store.FindingRef) string {
	u = s.Store.In(u, eng)
	for _, ref := range refs {
		if !workflow.CanReport(u, ref.F.Meta) {
			return ref.F.Meta.ID + ": only the author, a director or a lead can send a finding"
		}
	}
	return ""
}

// fitting is what a service gets when every finding is ticked, as the page
// opens: those in its statuses that u may send. The result lists each of them.
// When none fits it is dirs, and the refusal names the first. Not for a
// file: it would lack the others without a word.
func (s *Server) fitting(u config.User, eng string, dirs, statuses []string) []string {
	u = s.Store.In(u, eng)
	var fit []string
	for _, dir := range dirs {
		ref, err := s.Store.Finding(eng, dir)
		if err != nil {
			return dirs
		}
		if slices.Contains(statuses, ref.F.Meta.Status) && workflow.CanReport(u, ref.F.Meta) {
			fit = append(fit, dir)
		}
	}
	if fit == nil {
		return dirs
	}
	return fit
}

// reportTexts reads the engagement's report-level sections (Report tab).
func reportTexts(st *store.Store, eng string, cfg config.Config) []export.ReportText {
	var out []export.ReportText
	for _, n := range cfg.ReportSections {
		body, err := st.ReportSection(eng, n)
		if err != nil {
			// the section's name is the team's text: the engagement says where
			st.Log().Error("export: a report section is not read", "eng", eng, "err", err)
			continue
		}
		out = append(out, export.NewReportText(cfg, n, body))
	}
	return out
}

// brandsDir is where the server keeps its brands.
func (s *Server) brandsDir() string { return export.BrandsDir(s.Store.Repo().Dir) }

// exportInput is the report input for refs, reading their attachments, with the
// withdrawn findings wd listed at its end. The engagement's brand is read here,
// so a job that waited in the queue prints it as it is then; one that does not
// open refuses every report. An order of the findings that is not read leaves
// them by severity, with a line in the log where there are several.
func (s *Server) exportInput(eng store.Engagement, refs, wd []store.FindingRef) export.Input {
	in := export.Input{Engagement: eng, Cfg: s.conf(), Withdrawn: appendixRows(wd)}
	in.Brand, in.BrandErr = export.OpenBrand(s.brandsDir(), eng.Brand)
	in.Report = reportTexts(s.Store, eng.ID, in.Cfg)
	in.Order, _, in.OrderErr = s.Store.ReportOrder(eng.ID)
	if in.OrderErr != nil && len(refs) > 1 {
		s.Store.Log().Error("export: the order of the findings is not read", "eng", eng.ID, "err", in.OrderErr)
	}
	if in.Scope, in.ScopeErr = s.Store.Scope(eng.ID); in.ScopeErr != nil {
		s.Store.Log().Error("export: the targets are not read", "eng", eng.ID, "err", in.ScopeErr)
	}
	if in.Coverage, in.CoverageErr = s.Store.ReportCoverage(eng.ID); in.CoverageErr != nil {
		s.Store.Log().Error("export: the coverage is not read", "eng", eng.ID, "err", in.CoverageErr)
	}
	var err error
	if in.Testers, err = s.testersOf(eng); err != nil { // the cover names the authors then
		s.Store.Log().Error("export: the testers are not read", "eng", eng.ID, "err", err)
	}
	for _, ref := range refs {
		in.Findings = append(in.Findings, ref.F)
	}
	in.Attachment = s.attachments(eng.ID, refs, nil)
	in.ReportAttachment = s.reportAttachments(eng.ID, nil)
	return in
}

// reportAttachments reads the pictures of eng's report sections for a report.
// unread, when not nil, is called for one that is there and cannot be read, as
// for attachments.
func (s *Server) reportAttachments(eng string, unread func()) func(string) ([]byte, bool) {
	return func(rel string) ([]byte, bool) {
		b, err := s.Store.ReadReportAttachment(eng, rel)
		if err != nil && unread != nil && !errors.Is(err, store.ErrNotFound) {
			unread()
		}
		return b, err == nil
	}
}

// attachments reads the attachments of refs, findings of eng, for a report.
// unread, when not nil, is told the ID of a finding with a file that is there
// and cannot be read; one that is not there is the finding's own gap.
func (s *Server) attachments(eng string, refs []store.FindingRef, unread func(id string)) func(*finding.Finding, string) ([]byte, bool) {
	dirOf := map[*finding.Finding]string{}
	for _, ref := range refs {
		dirOf[ref.F] = ref.Dir
	}
	return func(f *finding.Finding, rel string) ([]byte, bool) {
		b, err := s.Store.ReadAttachment(eng, dirOf[f], rel)
		if err != nil && unread != nil && !errors.Is(err, store.ErrNotFound) {
			unread(f.Meta.ID)
		}
		return b, err == nil
	}
}
