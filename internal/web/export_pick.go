package web

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/abno525/yars/internal/config"
	"github.com/abno525/yars/internal/export"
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

// notRead is why the finding in the folder dir is refused when reading it ended
// with err.
func notRead(dir string, err error) string {
	if errors.Is(err, store.ErrNotFound) {
		return "unknown finding " + dir
	}
	return store.LogID(dir) + " cannot be read"
}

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
			return nil, notRead(d, err)
		}
		st := ref.F.Meta.Status
		if !slices.Contains(exportable, st) {
			return nil, ref.F.Meta.ID + " is " + st
		}
		if statuses != nil && !slices.Contains(statuses, st) {
			return nil, ref.F.Meta.ID + " is " + st + "; the destination takes " + strings.Join(statuses, ", ")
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
			return nil, notRead(d, err)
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

// pickedFor loads all that is ticked for a send to ex: what its statuses take,
// no withdrawn finding where it has no place for one (noAppendix), and for a file
// what lacks asks. A service gets each finding alone, so none is missing in what
// it gets.
func (s *Server) pickedFor(ex export.Exporter, eng string, t ticks) (refs, wd []store.FindingRef, msg string) {
	if refs, wd, msg = s.pickedTicks(eng, t, ex.Statuses); msg == "" {
		msg = noAppendix(ex, wd)
	}
	if msg == "" && !ex.Service() {
		msg = s.lacks(eng, refs, ex.Statuses, false)
	}
	return refs, wd, msg
}

// lacks refuses a file of refs when a finding of eng cannot be read: it cannot be
// ticked, may be a finished one, and nothing in the file says that it is missing.
// With one left out that could be ticked too (it has one of statuses), refs is a
// choice, and the file is made. An issued version is the whole report and is
// never made then.
func (s *Server) lacks(eng string, refs []store.FindingRef, statuses []string, issue bool) string {
	dirs, err := s.Store.FindingDirs(eng)
	if err != nil {
		return s.notListed(eng, err)
	}
	msg := ""
	for _, d := range dirs {
		if slices.ContainsFunc(refs, func(r store.FindingRef) bool { return r.Dir == d }) {
			continue
		}
		ref, err := s.Store.Finding(eng, d)
		switch {
		case errors.Is(err, store.ErrNotFound): // it went meanwhile
		case err != nil:
			if msg == "" {
				msg = notRead(d, err)
			}
		case !issue && slices.Contains(statuses, ref.F.Meta.Status):
			return ""
		}
	}
	return msg
}

// unreadable are the IDs of the findings of eng whose file cannot be read, nil
// for none.
func (s *Server) unreadable(eng string) []string {
	dirs, err := s.Store.FindingDirs(eng)
	if err != nil {
		s.notListed(eng, err)
		return nil
	}
	var ids []string
	for _, d := range dirs {
		if _, err := s.Store.Finding(eng, d); err != nil && !errors.Is(err, store.ErrNotFound) {
			ids = append(ids, store.LogID(d))
		}
	}
	return ids
}

// notListed logs that the findings of eng are not listed, and is what a page
// says of it.
func (s *Server) notListed(eng string, err error) string {
	s.log().Error("export: the findings are not listed", "eng", eng, "err", err)
	return "the findings cannot be read"
}

// pickedReport loads all that is ticked for a document that is not sent: the
// preview, a download, or with issue an issued version (lacks). It may have no
// finding when the engagement has none to tick; where there is a finished one, or
// one that cannot be read, a report without a tick is a mistake.
func (s *Server) pickedReport(eng string, t ticks, issue bool) (refs, wd []store.FindingRef, msg string) {
	if len(t.Findings) > 0 {
		if refs, wd, msg = s.pickedTicks(eng, t, nil); msg == "" {
			msg = s.lacks(eng, refs, exportable, issue)
		}
		return refs, wd, msg
	}
	dirs, err := s.Store.FindingDirs(eng)
	if err != nil {
		return nil, nil, s.notListed(eng, err)
	}
	for _, d := range dirs {
		ref, err := s.Store.Finding(eng, d)
		if err != nil {
			return nil, nil, notRead(d, err)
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

// brandsDir is where the server keeps its brands.
func (s *Server) brandsDir() string { return export.BrandsDir(s.Store.Repo().Dir) }

// exportInput is the report input for refs (export.ReadInput), with the
// withdrawn findings wd listed at its end. It is read here, so a job that waited
// in the queue prints it as it is then. A part that is not read has a line in the
// log, the order of the findings only where there are several.
func (s *Server) exportInput(eng store.Engagement, refs, wd []store.FindingRef) export.Input {
	in := export.ReadInput(s.Store, s.conf(), eng, refs)
	in.Withdrawn = appendixRows(wd)
	log := s.Store.Log()
	for _, e := range in.ReportErrs { // the section's name is the team's text: the engagement says where
		log.Error("export: a report section is not read", "eng", eng.ID, "err", e.Err)
	}
	if in.OrderErr != nil && len(refs) > 1 {
		log.Error("export: the order of the findings is not read", "eng", eng.ID, "err", in.OrderErr)
	}
	if in.ScopeErr != nil {
		log.Error("export: the targets are not read", "eng", eng.ID, "err", in.ScopeErr)
	}
	if in.CoverageErr != nil {
		log.Error("export: the coverage is not read", "eng", eng.ID, "err", in.CoverageErr)
	}
	if in.Testers, in.TestersErr = s.testersOf(eng); in.TestersErr != nil { // the cover names the authors then
		log.Error("export: the testers are not read", "eng", eng.ID, "err", in.TestersErr)
	}
	return in
}
